# Image of the measurement bench: amneziawg-tools, netem, tcpdump.
# The cores (official amneziawg-go and the fork) are mounted at run time.
FROM ubuntu:24.04
# behind a TLS-inspecting proxy bench.sh puts its CA here (else empty)
COPY extra-ca/ /usr/local/share/ca-certificates/
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
	ca-certificates git build-essential iproute2 iptables tcpdump iputils-ping curl python3 \
	iperf3 procps ethtool >/dev/null && update-ca-certificates >/dev/null 2>&1 \
	&& git clone -q --depth 1 https://github.com/amnezia-vpn/amneziawg-tools /tmp/tools \
	&& make -s -C /tmp/tools/src >/dev/null && make -s -C /tmp/tools/src install WITH_WGQUICK=yes >/dev/null \
	&& rm -rf /tmp/tools /var/lib/apt/lists/*
