# Toolchain + runtime image for building, testing and demoing the XDP load
# balancer. eBPF runs in the host kernel (on macOS/Windows: Docker Desktop's
# Linux VM), so containers using it must be --privileged.
FROM debian:trixie-slim

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      clang llvm make gcc libc6-dev linux-libc-dev \
      libbpf-dev libelf-dev zlib1g-dev \
      iproute2 iputils-ping ethtool bpftool curl python3 procps \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .
RUN make clean && make tests && make install

CMD ["sleep", "infinity"]
