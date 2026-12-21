## Project description:

**eBPF Load Distributor** is a **Linux kernel-level Layer-4 load balancer built on eBPF/XDP**.
Packets addressed to a virtual service IP (VIP) are intercepted in the NIC driver's XDP hook, assigned to a backend, and sent straight back out of the interface. They never reach the kernel network stack or a user-space proxy. Backends reply **directly to the client** (direct server return), so the load balancer only handles the request direction.

The project focuses on:
* Kernel-level packet processing using **eBPF** (XDP hook, native or generic mode)
* **Load distribution** across backend nodes with **Maglev consistent hashing**
* **Connection affinity:** every TCP/UDP flow stays on one backend, even while backends are added or removed
* Leaving all other traffic alone: only configured `VIP:port/proto` services are balanced, everything else goes to the normal stack
* Observability through per-backend and global packet counters

---

## Dependencies:

Requirements to build/run this project:

* Linux kernel with eBPF/XDP support (5.10+ recommended; tested on 7.0)
* Clang/LLVM (compiles the eBPF program)
* libbpf, libelf, zlib and kernel headers (builds `lbctl`)
* Docker & Docker Compose (optional: builds and runs everything, including on macOS/Windows through Docker Desktop's Linux VM)
* Root privileges (required to load eBPF programs)

On Debian/Ubuntu: `apt install clang llvm make gcc libbpf-dev libelf-dev zlib1g-dev iproute2`

---

## Flow:

```mermaid
sequenceDiagram
    participant Client
    participant NIC/XDP as LB NIC (XDP hook)
    participant eBPF as eBPF Program
    participant Backend as Backend Server

    Client->>NIC/XDP: TCP/UDP packet to VIP:port
    NIC/XDP->>eBPF: Packet intercepted (before kernel stack)
    eBPF->>eBPF: Is dst VIP:port/proto a service? (no → XDP_PASS to kernel stack)
    eBPF->>eBPF: Known flow? → conntrack backend, else 5-tuple hash → Maglev table
    eBPF->>eBPF: Rewrite Ethernet header (dst MAC = backend, src MAC = LB)
    eBPF->>Backend: XDP_TX: frame leaves the same NIC
    Backend-->>Client: Response from VIP, directly (normal network path, bypasses LB)
```

**Why only the MAC is rewritten (DSR):** the IP header still says `dst = VIP`. Each backend has the VIP on its loopback interface and is set not to answer ARP for it (`arp_ignore=1`, `arp_announce=2`). The backend therefore accepts the packet as its own and replies from the VIP straight to the client. No IP rewrite means no checksum updates and no reverse translation on the way back. The response, usually the bulk of the traffic, never passes through the load balancer. The cost is that the load balancer and the backends must share an L2 segment.

**How a backend is chosen:**

| Step | Map | Purpose |
|---|---|---|
| 1 | `services` (hash) | `VIP:port/proto` → service id. A miss means `XDP_PASS`, so the host keeps working normally |
| 2 | `conntrack` (LRU hash) | 5-tuple → backend for established flows. A TCP SYN always takes a fresh decision |
| 3 | `maglev` (array) | 4093-slot consistent-hashing table per service, built by `lbctl`. Each backend gets an equal share (±1 slot), and adding or removing one backend moves less than 1% of the other slots |
| 4 | `backends` (array) | backend id → MAC; inactive or removed backends are skipped |

---

## How to run:

### 1. Clone repository

```bash
git clone https://github.com/soorya38/ebpf-load-distributor.git
cd ebpf-load-distributor
```

### 2. Run the demo (Docker)

```bash
./run-ebpf.sh
```

This starts one client, the XDP load balancer and three backends on a Docker network, then sends traffic through the VIP:

```
=== 60 HTTP requests from client to VIP 172.28.0.100 ===
  21 backend1
  21 backend2
  18 backend3
```

Experiment with it while it's running:

```bash
docker compose exec client curl -s http://172.28.0.100/                    # which backend answered
docker compose exec lb lbctl list                                          # services, backends, ring share
docker compose exec lb lbctl stats                                         # XDP counters
docker compose exec lb lbctl backend del 172.28.0.100:80/tcp 172.28.0.12   # drain a backend
./run-ebpf.sh down
```

### 3. Run the tests

```bash
./run-ebpf.sh test        # in Docker
# or on a Linux host:
make tests && sudo make test
```

| Suite | What it proves |
|---|---|
| `test_maglev` | Maglev table: fully filled, balanced to ±1 slot, deterministic, minimal disruption when backends change |
| `test_xdp` | Loads the program into the kernel and uses `BPF_PROG_TEST_RUN` to feed it crafted packets. Checks: verdicts for non-IP, non-VIP, ICMP, fragments, truncated packets and IP options; only the MAC is rewritten; even spread; flow affinity; conntrack keeps flows when a backend is added; only the removed backend's flows move; drop when a service has no backends; counters |
| `tests/e2e.sh` | Real topology (client, LB, 3 backends in network namespaces on a bridge) with real HTTP/UDP servers, run in **generic and native** XDP mode. Checks: spread across all backends, keep-alive affinity, DSR (2 MiB downloaded while the LB moves only ~10 KB), UDP affinity, non-service traffic untouched, backend removal, and that the VIP stops working after detach |

### 4. Use it on a Linux host

```bash
make && sudo make install                       # lbctl + /usr/local/lib/xdp_lb/xdp_lb.o
sudo mount -t bpf bpf /sys/fs/bpf 2>/dev/null   # usually already mounted

# Load balancer: owns the VIP
sudo ip addr add 10.0.0.100/32 dev eth0
sudo lbctl attach eth0                          # --mode native|generic (auto by default)
sudo lbctl service add 10.0.0.100:80/tcp
sudo lbctl backend add 10.0.0.100:80/tcp 10.0.0.11     # MAC resolved via ARP
sudo lbctl backend add 10.0.0.100:80/tcp 10.0.0.12 --mac 52:54:00:12:34:56

# Each backend (same L2 network)
sudo ip addr add 10.0.0.100/32 dev lo
sudo sysctl -w net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2
```

### 5. Verify

```bash
ip link show eth0                 # shows "xdp" / "xdpgeneric" with the program id
sudo bpftool prog show name xdp_load_balancer
sudo lbctl list
sudo lbctl stats
```

Configuration is kept in maps pinned under `/sys/fs/bpf/xdp_lb`. It survives `lbctl` exiting and re-attaching the program. `sudo lbctl detach eth0 --purge` removes the program and all of that state.

For per-packet kernel traces, build with `make debug`, re-attach with `--obj build/xdp_lb.o`, and read `/sys/kernel/tracing/trace_pipe`.

---

## Project layout

```
ebpf/xdp_lb.c        XDP program (data plane)
ebpf/lb_common.h     map key/value layouts shared with user space
user/lb.c, lb.h      control-plane library: services, backends, Maglev, counters
user/lbctl.c         CLI: attach/detach, service/backend add/del, list, stats
tests/               Maglev unit test, BPF_PROG_TEST_RUN kernel test, e2e script
demo/                entrypoint for the compose demo's load balancer
```

## Notes & limitations

* IPv4 TCP/UDP only. IP fragments to a VIP are passed to the stack, not balanced (they carry no ports to hash).
* No active health checks. Remove failed backends with `lbctl backend del`; their flows are re-balanced automatically.
* **veth in native mode** (only matters for container/namespace testing): a veth delivers natively `XDP_TX`'ed frames only if its peer also runs an XDP program. Its senders also rely on checksum offload, which native XDP doesn't preserve. `lbctl attach` therefore picks generic mode on veth by default. Physical NICs have neither issue.
