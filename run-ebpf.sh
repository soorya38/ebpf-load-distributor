#!/usr/bin/env bash
# Build and run the XDP load balancer demo, or its test suite, in Docker.
#
#   ./run-ebpf.sh          start the compose demo and send traffic through it
#   ./run-ebpf.sh test     build and run all tests (unit, kernel, end-to-end)
#   ./run-ebpf.sh down     stop and remove the demo
#
# Works on Linux and on macOS/Windows with Docker Desktop (eBPF then runs in
# Docker's Linux VM kernel).
set -euo pipefail
cd "$(dirname "$0")"

VIP=172.28.0.100
REQUESTS=${REQUESTS:-60}

banner() { printf '\n\033[1m=== %s ===\033[0m\n' "$*"; }

docker info >/dev/null 2>&1 || { echo "Docker daemon is not running" >&2; exit 1; }

case "${1:-demo}" in
test)
	banner "building image"
	docker build -q -t xdp-lb:latest . >/dev/null
	banner "running tests in a privileged container"
	docker run --rm --privileged xdp-lb:latest make test
	;;
down)
	docker compose down --remove-orphans
	;;
demo)
	banner "building and starting: client, lb, backend1..3"
	docker compose up -d --build --wait

	banner "load balancer configuration"
	docker compose exec -T lb lbctl list

	banner "$REQUESTS HTTP requests from client to VIP $VIP"
	docker compose exec -T client sh -c \
		"for i in \$(seq $REQUESTS); do curl -s --max-time 2 http://$VIP/ || echo FAILED; done" \
		| sort | uniq -c

	banner "one keep-alive connection = one backend"
	docker compose exec -T client curl -s "http://$VIP/" "http://$VIP/" "http://$VIP/"

	banner "XDP counters"
	docker compose exec -T lb lbctl stats

	cat <<EOF

Try it yourself:
  docker compose exec client curl -s http://$VIP/
  docker compose exec lb lbctl list
  docker compose exec lb lbctl backend del $VIP:80/tcp 172.28.0.12
  docker compose exec lb lbctl backend add $VIP:80/tcp 172.28.0.12
  ./run-ebpf.sh down
EOF
	;;
*)
	sed -n '2,9p' "$0"
	exit 2
	;;
esac
