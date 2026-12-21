#!/usr/bin/env bash
# End-to-end test: real packets through a real kernel.
#
# Builds this topology out of network namespaces on one Linux bridge:
#
#   client 10.10.0.2 ─┐
#   lb     10.10.0.10 ├── br-lb      VIP 10.10.0.100 is owned by lb (answers ARP)
#   be1    10.10.0.11 │              and configured on every backend's loopback
#   be2    10.10.0.12 │              so backends answer the client directly (DSR)
#   be3    10.10.0.13 ┘
#
# Then attaches the XDP program to lb's eth0 with lbctl and checks balancing,
# flow affinity, DSR, backend removal, non-VIP traffic, and detach.
#
# usage: tests/e2e.sh [generic|native]     (run as root, needs ip, curl, python3)
set -euo pipefail

MODE=${1:-generic}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
LBCTL=${LBCTL:-$ROOT/build/lbctl}
VIP=10.10.0.100
PIN=/sys/fs/bpf/xdp_lb_e2e
WORK=$(mktemp -d)
NAMESPACES=(client lb be1 be2 be3)
PIDS=()
FAILS=0

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mok\033[0m   %s\n' "$*"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; FAILS=$((FAILS + 1)); }
check(){ local desc=$1; shift; if "$@"; then ok "$desc"; else bad "$desc"; fi; }
quiet(){ "$@" >/dev/null 2>&1; }

in_ns() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
# nsenter keeps our mounts (ip netns exec remounts /sys, hiding /sys/fs/bpf).
lbctl() { nsenter --net=/var/run/netns/lb "$LBCTL" --pin-root "$PIN" "$@"; }

cleanup() {
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
	wait 2>/dev/null || true
	nsenter --net=/var/run/netns/lb "$LBCTL" --pin-root "$PIN" detach eth0 --purge \
		>/dev/null 2>&1 || true
	for ns in "${NAMESPACES[@]}"; do
		# Deleting the veth is synchronous; netns teardown alone is not.
		ip link del "v-$ns" 2>/dev/null || true
		ip netns del "$ns" 2>/dev/null || true
	done
	ip link del br-lb 2>/dev/null || true
	rm -rf "$WORK"
}
trap cleanup EXIT

[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
[[ -x $LBCTL ]] || { echo "build first: make tests (missing $LBCTL)" >&2; exit 1; }
[[ $MODE != native || -f $ROOT/build/xdp_pass.o ]] || { echo "build first: make tests" >&2; exit 1; }
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
cleanup 2>/dev/null; WORK=$(mktemp -d)

say "topology ($MODE XDP)"
ip link add br-lb type bridge
ip link set br-lb up
add_node() { # name ip
	ip netns add "$1"
	ip link add "v-$1" type veth peer name eth0 netns "$1"
	ip link set "v-$1" master br-lb up
	ip -n "$1" link set lo up
	ip -n "$1" addr add "$2/24" dev eth0
	ip -n "$1" link set eth0 up
}
add_node client 10.10.0.2
add_node lb     10.10.0.10
ip -n lb addr add "$VIP/32" dev eth0
for i in 1 2 3; do
	add_node "be$i" "10.10.0.1$i"
	ip -n "be$i" addr add "$VIP/32" dev lo
	# Do not answer ARP for the VIP: only the load balancer may.
	in_ns "be$i" sysctl -qw net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2
	in_ns "be$i" python3 "$ROOT/tests/backend_server.py" "be$i" >/dev/null 2>&1 &
	PIDS+=($!)
done
for i in 1 2 3; do # wait for servers
	for _ in $(seq 50); do
		in_ns "be$i" python3 -c 'import socket;socket.create_connection(("127.0.0.1",80),1)' \
			2>/dev/null && break
		sleep 0.1
	done
done
ok "client, lb, be1..be3 up; VIP $VIP"

say "attach load balancer"
if [[ $MODE == native ]]; then
	# Two veth-only quirks of native XDP (real NICs need neither):
	#  - a veth delivers natively XDP_TX'ed frames to its peer only if the
	#    peer runs an XDP program too;
	#  - veth senders leave TCP/UDP checksums to "offload"; native XDP drops
	#    that metadata, so the backend would see bad checksums.
	ip link set dev v-lb xdpdrv obj "$ROOT/build/xdp_pass.o" sec xdp
	in_ns client ethtool -K eth0 tx off >/dev/null
fi
lbctl attach eth0 --mode "$MODE"
lbctl service add "$VIP:80/tcp"
lbctl service add "$VIP:5353/udp"
for i in 1 2 3; do
	lbctl backend add "$VIP:80/tcp" "10.10.0.1$i"   # MAC resolved via ARP
	lbctl backend add "$VIP:5353/udp" "10.10.0.1$i"
done
lbctl list

http_round() { # n -> one backend name (or FAIL) per line
	for _ in $(seq "$1"); do
		in_ns client curl -s --max-time 2 "http://$VIP/" || echo FAIL
	done
}

say "TCP: connections are spread across all backends"
http_round 90 >"$WORK/r1"
sort "$WORK/r1" | uniq -c | sed 's/^/        /'
check "all 90 requests answered" bash -c "! grep -q FAIL '$WORK/r1'"
for i in 1 2 3; do
	n=$(grep -cx "be$i" "$WORK/r1" || true)
	check "be$i served $n requests (>= 10)" test "$n" -ge 10
done

say "TCP: one connection sticks to one backend"
in_ns client curl -s --max-time 5 "http://$VIP/" "http://$VIP/" "http://$VIP/" "http://$VIP/" \
	>"$WORK/r2" || true
check "4 keep-alive requests on one connection, all same backend: $(sort -u "$WORK/r2" | xargs)" \
	test "$(sort -u "$WORK/r2" | wc -l)" -eq 1 -a "$(wc -l <"$WORK/r2")" -eq 4

say "DSR: responses go straight to the client, not back through the LB"
read -r rx0 tx0 < <(in_ns lb cat /sys/class/net/eth0/statistics/{rx,tx}_bytes | xargs)
for _ in 1 2 3 4; do in_ns client curl -s --max-time 5 -o /dev/null "http://$VIP/big" || true; done
read -r rx1 tx1 < <(in_ns lb cat /sys/class/net/eth0/statistics/{rx,tx}_bytes | xargs)
lb_bytes=$(( (rx1 - rx0) + (tx1 - tx0) ))
check "client downloaded 2 MiB, LB moved only $lb_bytes bytes (< 512 KiB)" \
	test "$lb_bytes" -lt 524288

say "UDP: per-flow affinity and spreading"
in_ns client python3 "$ROOT/tests/udp_probe.py" "$VIP" 5353 10 --sport 40000 >"$WORK/u1"
check "10 datagrams from one source port -> one backend: $(sort -u "$WORK/u1" | xargs)" \
	test "$(sort -u "$WORK/u1" | wc -l)" -eq 1 -a "$(grep -c TIMEOUT "$WORK/u1" || true)" -eq 0
in_ns client python3 "$ROOT/tests/udp_probe.py" "$VIP" 5353 60 >"$WORK/u2"
check "60 datagrams from new source ports reach all 3 backends: $(sort -u "$WORK/u2" | xargs)" \
	test "$(grep -c TIMEOUT "$WORK/u2" || true)" -eq 0 -a "$(sort -u "$WORK/u2" | wc -l)" -eq 3

say "non-service traffic is untouched"
check "client can ping the LB host" quiet in_ns client ping -c1 -W1 10.10.0.10
check "client can ping the VIP (ICMP is not balanced, LB answers)" \
	quiet in_ns client ping -c1 -W1 "$VIP"
check "LB host can still reach a backend" quiet in_ns lb ping -c1 -W1 10.10.0.11

say "remove be2"
lbctl backend del "$VIP:80/tcp" 10.10.0.12
http_round 45 >"$WORK/r3"
sort "$WORK/r3" | uniq -c | sed 's/^/        /'
check "all 45 requests answered" bash -c "! grep -q FAIL '$WORK/r3'"
check "be2 receives no new connections" bash -c "! grep -qx be2 '$WORK/r3'"
check "be1 and be3 both still used" bash -c "grep -qx be1 '$WORK/r3' && grep -qx be3 '$WORK/r3'"

say "counters"
lbctl stats | tee "$WORK/stats"
tx=$(awk '/^tx: forwarded/ {print $3}' "$WORK/stats")
check "forwarded packet counter is non-zero ($tx)" test "${tx:-0}" -gt 0
lbctl list

say "detach"
lbctl detach eth0
check "VIP:80 no longer served once the XDP program is gone (LB has no listener)" \
	bash -c "! ip netns exec client curl -s --max-time 2 http://$VIP/ >/dev/null"

echo
if [[ $FAILS -eq 0 ]]; then
	printf '\033[32me2e (%s): all checks passed\033[0m\n' "$MODE"
else
	printf '\033[31me2e (%s): %d check(s) failed\033[0m\n' "$MODE" "$FAILS"
	exit 1
fi
