# eBPF Load Distributor

A load balancer that runs **inside the Linux kernel**.

You have several servers running the same app. Clients connect to one shared address, the **VIP** (virtual IP). This program decides which server gets each connection and sends it there. Because it runs in the kernel (using eBPF/XDP), packets are handled as soon as they reach the network card. That makes it very fast.

---

## How it works

```
                   ┌──────────────────┐
 client ──request──►  load balancer   ├──request──► server 1
   ▲               │  (picks server)  │             server 2  ◄── picked
   │               └──────────────────┘             server 3
   │                                                   │
   └─────────────────── reply ─────────────────────────┘
          (servers reply directly, skipping the load balancer)
```

1. A client sends a request to the VIP.
2. The load balancer checks whether the packet is for a service it manages. If not, the packet is left alone.
3. It picks a server. Packets from the same connection always go to the same server.
4. It sends the packet on to that server.
5. The server replies **directly** to the client. Replies are usually the big part (web pages, files), and they don't pass through the load balancer, so it stays light.

**Good to know**
- **Fair:** connections are spread evenly across servers.
- **Stable:** adding or removing a server only moves the connections that have to move.
- **Safe:** other traffic on the machine (SSH, ping, etc.) is untouched.

---

## Try it (Docker)

You only need Docker. It also works on Mac/Windows with Docker Desktop.

```bash
git clone https://github.com/soorya38/ebpf-load-distributor.git
cd ebpf-load-distributor
./run-ebpf.sh
```

This starts 1 client, 1 load balancer and 3 servers, then sends 60 requests:

```
  21 backend1
  21 backend2
  18 backend3
```

Play with it:

```bash
docker compose exec client curl -s http://172.28.0.100/    # which server answered?
docker compose exec lb lbctl list                          # see servers
docker compose exec lb lbctl stats                         # see packet counts
docker compose exec lb lbctl backend del 172.28.0.100:80/tcp 172.28.0.12   # remove a server
./run-ebpf.sh down                                         # stop everything
```

---

## Run the tests

```bash
./run-ebpf.sh test
```

| Test | Checks that... |
|---|---|
| `test_maglev` | servers get equal shares, and changes move very little traffic |
| `test_xdp` | the kernel program handles every kind of packet correctly |
| `e2e.sh` | a real client, load balancer and 3 servers work together end to end |

---

## Use it on a real Linux machine

Needs Linux, root, and: `clang llvm make gcc libbpf-dev libelf-dev zlib1g-dev iproute2`

**On the load balancer:**

```bash
make && sudo make install
sudo ip addr add 10.0.0.100/32 dev eth0                   # give it the VIP
sudo lbctl attach eth0                                    # start the load balancer
sudo lbctl service add 10.0.0.100:80/tcp                  # balance port 80
sudo lbctl backend add 10.0.0.100:80/tcp 10.0.0.11        # add servers
sudo lbctl backend add 10.0.0.100:80/tcp 10.0.0.12
```

**On each server** (same local network as the load balancer):

```bash
sudo ip addr add 10.0.0.100/32 dev lo                     # accept traffic for the VIP
sudo sysctl -w net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2
```

The second line stops servers from claiming the VIP on the network, so clients always reach the load balancer first.

To stop: `sudo lbctl detach eth0 --purge`

---

## Project layout

| Path | What's inside |
|---|---|
| `ebpf/` | the program that runs in the kernel |
| `user/` | `lbctl`, the command-line tool to control it |
| `tests/` | all tests |
| `demo/`, `docker-compose.yml` | the Docker demo |

## Limits

- IPv4 TCP/UDP only.
- The load balancer and servers must be on the same local network.
- Dead servers aren't detected automatically. Remove them with `lbctl backend del`.
