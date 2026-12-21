#!/usr/bin/env bash
# Entry point of the `lb` container in docker-compose.yml.
#
# Takes ownership of the VIP, attaches the XDP program to eth0 and registers
# the backends, then idles. On stop it detaches and removes all state.
#
# Env: VIP (e.g. 172.28.0.100), PORT (80), PROTO (tcp), BACKENDS ("ip ip ...")
set -euo pipefail

: "${VIP:?}" "${BACKENDS:?}"
PORT=${PORT:-80}
PROTO=${PROTO:-tcp}
IFACE=${IFACE:-eth0}
SVC="$VIP:$PORT/$PROTO"

shutdown() {
	echo "stopping: detaching XDP program"
	lbctl detach "$IFACE" --purge || true
	exit 0
}
trap shutdown TERM INT

mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf

# The LB owns the VIP: it answers ARP for it, so clients send VIP traffic here.
ip addr replace "$VIP/32" dev "$IFACE"

lbctl attach "$IFACE"            # auto mode: generic XDP on veth
lbctl service add "$SVC"
for be in $BACKENDS; do
	# MAC is resolved via ARP; retry while the backend container starts.
	for try in $(seq 30); do
		lbctl backend add "$SVC" "$be" && break
		[[ $try -eq 30 ]] && { echo "backend $be unreachable" >&2; exit 1; }
		sleep 1
	done
done
lbctl list
touch /run/lb-ready
echo "load balancer ready: $SVC -> $BACKENDS"

sleep infinity &
wait $!
