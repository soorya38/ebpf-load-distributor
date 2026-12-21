#!/usr/bin/env python3
"""Send UDP probes to a service and print which backend answered each one.

usage: udp_probe.py HOST PORT COUNT [--sport N]
  --sport N   reuse one source port for every probe (one flow);
              default: a new socket (new source port, new flow) per probe.
"""
import argparse
import socket


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host")
    ap.add_argument("port", type=int)
    ap.add_argument("count", type=int)
    ap.add_argument("--sport", type=int, default=0)
    args = ap.parse_args()

    shared = None
    if args.sport:
        shared = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        shared.bind(("0.0.0.0", args.sport))
        shared.settimeout(2)
    for _ in range(args.count):
        s = shared or socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        try:
            s.sendto(b"ping", (args.host, args.port))
            data, _ = s.recvfrom(2048)
            print(data.decode())
        except socket.timeout:
            print("TIMEOUT")
        finally:
            if s is not shared:
                s.close()


if __name__ == "__main__":
    main()
