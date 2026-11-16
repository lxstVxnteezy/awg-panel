#!/usr/bin/env bash
# Measurement bench: client -> router -> server in Docker. The router
# degrades each direction (loss, delay, reordering, duplicates, MTU) and captures both of its sides with
# tcpdump, so every run leaves pcaps of what was sent and what arrived.
#
#   test/bench/bench.sh matrix [condition...]   bad networks x {official, fork} client
#   test/bench/bench.sh capture [rounds]        flows for the classifier: HTTP/3 (Chromium -> Caddy) and the tunnel
#   test/bench/bench.sh speed [repeats]         speed and CPU: server {official, fork} x client {official, fork}
#   test/bench/bench.sh down                    remove the containers and networks
#
# Results go to test/bench/out/<time>/ (results.md, results.json, pcaps).
# Behind a TLS-inspecting proxy set BENCH_CA=<ca.crt> (used to build the
# image: amneziawg-tools come from GitHub).
#
# Topology (fixed addresses, so pcaps and host routes are predictable):
#   10.99.1.0/24  client side: cli-official .11, cli-fork .12, router .254, host .1
#   10.99.2.0/24  server side: server .10 (AWG on UDP 443, fork core), caddy .20, router .254
# The router does not NAT: the server sees the clients' real addresses.
set -euo pipefail
export MSYS_NO_PATHCONV=1

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BENCH=$ROOT/test/bench
FORK_SRC=${FORK_SRC:-$ROOT/../amneziawg-go}
IMAGE=awg-bench:2 # bump when the Dockerfile changes
P=awgb # container and network prefix
OUT=${OUT:-$BENCH/out/$(date -u +%Y%m%d-%H%M%S)}
# binaries and configs (throwaway keys) mounted into the containers; kept
# with the results, so a run can be inspected and repeated by hand
WORK=$OUT/work

# ip on the host itself, which may not have iproute2: from a container in
# the host's network namespace
hostip() { docker run --rm --network host --cap-add NET_ADMIN "$IMAGE" ip "$@"; }

log() { printf '\033[1;32m==>\033[0m %s\n' "$*" >&2; }
x() { docker exec "$P-$1" "${@:2}"; }

down() {
	docker rm -f "$P-router" "$P-server" "$P-caddy" "$P-sink" "$P-cli-official" "$P-cli-fork" >/dev/null 2>&1 || true
	docker network rm "$P-cli" "$P-srv" >/dev/null 2>&1 || true
	hostip route del 10.99.2.20/32 >/dev/null 2>&1 || true
}

build() {
	log "building the cores and the configs"
	mkdir -p "$WORK"
	(cd "$FORK_SRC" && CGO_ENABLED=0 go build -o "$WORK/amneziawg-go-fork" .)
	(cd "$ROOT" && CGO_ENABLED=0 go build -o "$WORK/amneziawg-go-official" github.com/amnezia-vpn/amneziawg-go/v3)
	(cd "$ROOT" && go run ./test/bench/benchconf -out "$WORK" -endpoint 10.99.2.10:443 -sni bench.example -jc "${BENCH_JC:--1}")
	(cd "$BENCH/impair" && CGO_ENABLED=0 go build -o "$WORK/impair" .)
	cp "$BENCH/pcapstat.py" "$BENCH/sink.py" "$WORK/"
	# what is fetched, the same through the tunnel and from the HTTP/3
	# site: a page with assets, a big file, and a file to upload
	mkdir -p "$WORK/www" "$WORK/up"
	if [ ! -f "$WORK/www/20m" ]; then
		head -c 1048576 /dev/urandom >"$WORK/www/1m"
		head -c 20971520 /dev/urandom >"$WORK/www/20m"
		head -c 10485760 /dev/urandom >"$WORK/up/10m"
		local i links=""
		for i in 1 2 3 4 5 6; do
			head -c $((8000 * i * i)) /dev/urandom | base64 >"$WORK/www/asset$i.js"
			links="$links<script src=\"asset$i.js\"></script>"
		done
		printf '<!doctype html><html><head><title>bench</title>%s</head><body>%s</body></html>\n' \
			"$links" "$(head -c 20000 /dev/urandom | base64 -w 100 | sed 's/.*/<p>&<\/p>/')" >"$WORK/www/page.html"
	fi
	FORK_REV=$(cd "$FORK_SRC" && git rev-parse --short HEAD 2>/dev/null || echo local)
	PANEL_REV=$(cd "$ROOT" && git rev-parse --short HEAD 2>/dev/null || echo local)

	if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
		log "building the $IMAGE image"
		local ctx="$WORK/ctx"
		mkdir -p "$ctx/extra-ca"
		cp "$BENCH/Dockerfile" "$ctx/"
		[ -n "${BENCH_CA:-}" ] && cp "$BENCH_CA" "$ctx/extra-ca/bench-proxy.crt"
		docker build -q -t "$IMAGE" "$ctx" >/dev/null
	fi
}

container() { # name net ip [image]
	docker run -d --name "$P-$1" --hostname "$1" --network "$P-$2" --ip "$3" \
		--cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 \
		-v "$WORK:/mnt/bench:ro" -v "$OUT:/out" "${4:-$IMAGE}" sleep infinity >/dev/null
}

up() {
	down
	mkdir -p "$OUT"
	docker network create -o com.docker.network.bridge.gateway_mode_ipv4=nat-unprotected --subnet 10.99.1.0/24 --gateway 10.99.1.1 "$P-cli" >/dev/null
	docker network create -o com.docker.network.bridge.gateway_mode_ipv4=nat-unprotected --subnet 10.99.2.0/24 --gateway 10.99.2.1 "$P-srv" >/dev/null
	container router cli 10.99.1.254
	docker network connect --ip 10.99.2.254 "$P-srv" "$P-router"
	container server srv 10.99.2.10
	container cli-official cli 10.99.1.11
	container cli-fork cli 10.99.1.12
	for c in server; do x "$c" ip route add 10.99.1.0/24 via 10.99.2.254; done
	for c in cli-official cli-fork; do x "$c" ip route add 10.99.2.0/24 via 10.99.1.254; done
	# the router's interface on each side
	CLI_IF=$(x router ip -o -4 addr show | awk '/10\.99\.1\.254/{print $2}')
	SRV_IF=$(x router ip -o -4 addr show | awk '/10\.99\.2\.254/{print $2}')
	# No offloads anywhere: the cores send with UDP GSO, and over veth a
	# 64 KB super-packet would cross the router whole. On a real link it
	# is cut into datagrams; that is what the impairment and the pcaps
	# must see.
	for c in router server cli-official cli-fork; do
		x "$c" bash -c 'for i in $(ls /sys/class/net | grep -v lo); do
			ethtool -K $i gso off tso off gro off tx-udp-segmentation off rx-gro-list off rx-udp-gro-forwarding off >/dev/null 2>&1 || true; done'
	done

	# what install.sh --domain sets up: everything that is not AWG (the
	# clients' QUIC Initials, probes) goes to the HTTP/3 site, whose answer
	# leaves from the AWG port. BENCH_FALLBACK=off for the bare server.
	local fallback=${BENCH_FALLBACK:-10.99.2.20:443}
	[ "$fallback" = off ] && fallback=
	FALLBACK_INFO=${fallback:-off}
	log "server: fork core, AWG on 10.99.2.10:443, fallback ${FALLBACK_INFO}"
	x server bash -c "mkdir -p /etc/amnezia/amneziawg && cp /mnt/bench/server.conf /etc/amnezia/amneziawg/awg0.conf && chmod 600 /etc/amnezia/amneziawg/awg0.conf
		AWG_FALLBACK='$fallback' WG_QUICK_USERSPACE_IMPLEMENTATION=/mnt/bench/amneziawg-go-fork awg-quick up awg0 >/dev/null 2>&1"
	# what the clients fetch through the tunnel
	docker exec -d "$P-server" python3 /mnt/bench/sink.py 10.66.66.1 8000 /mnt/bench/www
	for k in official fork; do
		x "cli-$k" bash -c "mkdir -p /etc/amnezia/amneziawg && cp /mnt/bench/client-$k.conf /etc/amnezia/amneziawg/awg$k.conf && chmod 600 /etc/amnezia/amneziawg/awg$k.conf"
	done
}

# ---- network conditions on the router ----
# netem is not in every kernel (it is missing in some sandboxes), so the
# router degrades the path with impair (test/bench/impair): NFQUEUE, per
# direction, netem's semantics. Path MTU is the MTU of the router's routes.

clear_net() {
	x router pkill -x impair 2>/dev/null || true
	x router iptables -F FORWARD
	x router ip route replace 10.99.1.0/24 dev "$CLI_IF"
	x router ip route replace 10.99.2.0/24 dev "$SRV_IF"
}

# impair_both args...: the same degradation client -> server (queue 1)
# and server -> client (queue 2)
impair_both() {
	x router iptables -A FORWARD -s 10.99.1.0/24 -d 10.99.2.0/24 -j NFQUEUE --queue-num 1 --queue-bypass
	x router iptables -A FORWARD -s 10.99.2.0/24 -d 10.99.1.0/24 -j NFQUEUE --queue-num 2 --queue-bypass
	for q in 1 2; do
		docker exec -d "$P-router" bash -c "exec /mnt/bench/impair -queue $q $* 2>/tmp/impair-$q.log"
	done
	for _ in $(seq 1 50); do
		x router bash -c 'grep -q ready /tmp/impair-1.log 2>/dev/null && grep -q ready /tmp/impair-2.log 2>/dev/null' && return
		sleep 0.1
	done
	echo "impair did not start" >&2
	return 1
}

apply() { # condition
	clear_net
	case "$1" in
	baseline) ;;
	delay) impair_both -delay 100ms -jitter 20ms ;;
	loss5) impair_both -loss 0.05 ;;
	loss20) impair_both -loss 0.2 ;;
	reorder) impair_both -delay 30ms -reorder 0.25 ;;
	dup) impair_both -dup 0.05 ;;
	# the path MTU of a router hop, not of the link: the interfaces keep
	# 1500 (a veth drops bigger frames silently, which no router does);
	# the routes have 1300, so the router answers DF packets with ICMP
	# "fragmentation needed" and fragments the others
	rtt40) impair_both -delay 20ms ;;
	mtu1300)
		x router ip route replace 10.99.1.0/24 dev "$CLI_IF" mtu lock 1300
		x router ip route replace 10.99.2.0/24 dev "$SRV_IF" mtu lock 1300
		;;
	*) echo "unknown condition $1" >&2; return 1 ;;
	esac
}

# block one direction of the AWG flow on the router
block() { # up|down
	case "$1" in
	up) x router iptables -I FORWARD -p udp -d 10.99.2.10 --dport 443 -j DROP ;;
	down) x router iptables -I FORWARD -p udp -s 10.99.2.10 --sport 443 -j DROP ;;
	esac
}

# ---- one client ----

client_up() { # kind
	local impl=/mnt/bench/amneziawg-go-$1
	x "cli-$1" bash -c "WG_QUICK_USERSPACE_IMPLEMENTATION=$impl awg-quick up awg$1 >/dev/null 2>&1"
}
client_down() { x "cli-$1" bash -c "WG_QUICK_USERSPACE_IMPLEMENTATION=x awg-quick down awg$1 >/dev/null 2>&1" || true; }

# wait_ping kind limit: seconds until the server answers through the tunnel, or "-"
wait_ping() {
	local start now
	start=$(date +%s.%N)
	while :; do
		if x "cli-$1" ping -c 1 -W 0.25 10.66.66.1 >/dev/null 2>&1; then
			now=$(date +%s.%N)
			awk -v a="$start" -v b="$now" 'BEGIN{printf "%.1f", b-a}'
			return
		fi
		now=$(date +%s.%N)
		if awk -v a="$start" -v b="$now" -v l="$2" 'BEGIN{exit !(b-a>l)}'; then echo "-"; return; fi
	done
}

# fetch kind file: Mbit/s of a download through the tunnel, or "-"
fetch() {
	local r
	r=$(x "cli-$1" curl -s -o /dev/null --max-time 60 -w '%{http_code} %{speed_download}' "http://10.66.66.1:8000/$2" 2>/dev/null || true)
	case "$r" in
	200\ *) awk -v s="${r#200 }" 'BEGIN{printf "%.1f", s*8/1e6}' ;;
	*) echo "-" ;;
	esac
}

# capture_start name container...: tcpdump of UDP 443 on eth0 of each
# container, /out/<name>.<container>.pcap. The endpoints are where "sent"
# and "arrived" are defined; a capture on the router after NFQUEUE missed
# packets that did pass.
capture_start() {
	local name=$1 c
	shift
	CAPTURING=("$@")
	for c in "$@"; do
		x "$c" rm -f /tmp/td.log
		docker exec -d "$P-$c" bash -c "exec tcpdump -i eth0 -s 200 -U -w /out/$name.$c.pcap udp port 443 2>/tmp/td.log"
	done
	# a fixed pause is not enough: tcpdump can take over a second to start
	for c in "$@"; do
		for _ in $(seq 1 50); do
			x "$c" grep -q "listening on" /tmp/td.log 2>/dev/null && continue 2
			sleep 0.2
		done
		echo "tcpdump did not start in $c" >&2
		return 1
	done
}

capture_stop() {
	local c
	for c in "${CAPTURING[@]}"; do
		x "$c" bash -c 'pkill -INT -x tcpdump; for i in $(seq 1 25); do pgrep -x tcpdump >/dev/null || break; sleep 0.2; done' || true
	done
}

# packets tcpdump itself lost: a run where it lost any cannot be trusted
capture_drops() {
	local c n=0 d
	for c in "${CAPTURING[@]}"; do
		d=$(x "$c" cat /tmp/td.log 2>/dev/null | awk '/dropped by kernel/ {print $1}')
		n=$((n + ${d:-0}))
	done
	echo "$n"
}

# ---- matrix ----

CONDITIONS=(baseline delay loss5 loss20 reorder dup mtu1300 blackout-start outage-down outage-up)

run_case() { # kind condition -> one JSON line
	local k=$1 c=$2 name="$1-$2" connect="-" mbps="-" recover="-" ok=1
	client_down "$k"
	clear_net
	capture_start "$name" "cli-$k" server
	case "$c" in
	blackout-start)
		# nothing gets through for 20 s while the client starts: the
		# handshake retries, then the path opens
		block up
		block down
		client_up "$k"
		sleep 20
		clear_net
		connect=$(wait_ping "$k" 90)
		mbps=$(fetch "$k" 1m)
		;;
	outage-down | outage-up)
		# a working tunnel loses one direction for 40 s
		client_up "$k"
		connect=$(wait_ping "$k" 30)
		x "cli-$k" curl -s -o /dev/null --max-time 20 http://10.66.66.1:8000/1m || true
		block "${c#outage-}"
		x "cli-$k" bash -c 'ping -c 1 -W 1 10.66.66.1 >/dev/null 2>&1' || true
		sleep 40
		clear_net
		recover=$(wait_ping "$k" 120)
		mbps=$(fetch "$k" 1m)
		;;
	*)
		apply "$c"
		client_up "$k"
		connect=$(wait_ping "$k" 90)
		[ "$connect" != "-" ] && mbps=$(fetch "$k" 1m)
		;;
	esac
	# the tunnel goes down first and what is in flight drains: a capture
	# that stops while TCP still closes counts the tail on one side only
	client_down "$k"
	sleep 1
	capture_stop
	local drops
	drops=$(capture_drops)
	clear_net
	[ "$connect" = "-" ] || [ "$mbps" = "-" ] && ok=0
	case "$c" in outage-*) [ "$recover" = "-" ] && ok=0 ;; esac
	local stat
	stat=$(python3 "$BENCH/pcapstat.py" --server 10.99.2.10 --client "10.99.1.$([ "$k" = official ] && echo 11 || echo 12)" \
		"$OUT/$name.cli-$k.pcap" "$OUT/$name.server.pcap")
	printf '{"client":"%s","condition":"%s","connect_s":"%s","mbps_1m":"%s","recover_s":"%s","ok":%d,"capture_drops":%d,"wire":%s}\n' \
		"$k" "$c" "$connect" "$mbps" "$recover" "$ok" "$drops" "$stat"
}

matrix() {
	local conds=("$@")
	[ ${#conds[@]} -gt 0 ] || conds=("${CONDITIONS[@]}")
	build
	up
	log "matrix: ${conds[*]}"
	: >"$OUT/results.json"
	for c in "${conds[@]}"; do
		for k in official fork; do
			log "$k / $c"
			run_case "$k" "$c" | tee -a "$OUT/results.json" >&2
		done
	done
	python3 "$BENCH/report.py" matrix "$OUT/results.json" "fork $FORK_REV, panel $PANEL_REV, fallback $FALLBACK_INFO" >"$OUT/results.md"
	log "results: $OUT/results.md"
	cat "$OUT/results.md"
}

# ---- flows for the classifier ----

# the HTTP/3 site: Caddy at 10.99.2.20 (h3, an internal certificate),
# uploads go to a sink next to it; the host's Chromium reaches it through
# the router (a host route), like the clients
caddy_up() {
	cat >"$WORK/Caddyfile" <<-'EOF'
	{
		local_certs
		skip_install_trust
		auto_https disable_redirects
		servers {
			protocols h1 h2 h3
		}
	}
	https://bench.example {
		tls internal
		handle /upload {
			reverse_proxy 10.99.2.21:9000
		}
		handle {
			root * /www
			file_server
		}
	}
	EOF
	docker run -d --name "$P-caddy" --network "$P-srv" --ip 10.99.2.20 --cap-add NET_ADMIN \
		-v "$WORK/Caddyfile:/etc/caddy/Caddyfile:ro" -v "$WORK/www:/www:ro" caddy:2 >/dev/null
	x caddy ip route add 10.99.1.0/24 via 10.99.2.254
	container sink srv 10.99.2.21
	docker exec -d "$P-sink" python3 /mnt/bench/sink.py 10.99.2.21 9000 /mnt/bench/www
	hostip route replace 10.99.2.20/32 via 10.99.1.254
	local i
	for i in $(seq 1 30); do
		SPKI=$(echo | timeout 3 openssl s_client -connect 10.99.2.20:443 -servername bench.example 2>/dev/null |
			openssl x509 -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform der 2>/dev/null |
			openssl dgst -sha256 -binary | base64) && [ "$SPKI" != "$(printf '' | openssl dgst -sha256 -binary | base64)" ] && return
		sleep 1
	done
	echo "Caddy did not come up" >&2
	return 1
}

session_quic() { # workload
	env -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy -u ALL_PROXY -u all_proxy \
		node "$BENCH/browse.js" "$1" 10.99.2.20 "$SPKI" >/dev/null
}

session_tunnel() { # kind workload
	local k=$1 u=http://10.66.66.1:8000
	client_up "$k"
	wait_ping "$k" 30 >/dev/null
	case "$2" in
	page) x "cli-$k" curl -fsS -o /dev/null -o /dev/null -o /dev/null -o /dev/null -o /dev/null -o /dev/null -o /dev/null \
		"$u/page.html" "$u/asset1.js" "$u/asset2.js" "$u/asset3.js" "$u/asset4.js" "$u/asset5.js" "$u/asset6.js" ;;
	download) x "cli-$k" curl -fsS -o /dev/null "$u/20m" ;;
	upload) x "cli-$k" curl -fsS -o /dev/null --data-binary @/mnt/bench/up/10m "$u/upload" ;;
	esac
	client_down "$k"
}

capture() { # rounds
	local rounds=${1:-8} r w k
	build
	up
	caddy_up
	log "capture: $rounds rounds of page, download, upload; HTTP/3 (Chromium), official client, fork client"
	# a plausible path for everyone: 20 ms each way, without jitter (the
	# jitter of impair reorders packets, which real QUIC takes as loss)
	impair_both -delay 20ms
	mkdir -p "$OUT/flows"
	for r in $(seq 1 "$rounds"); do
		for w in page download upload; do
			capture_start "flows/quic-$w-$r" router
			session_quic "$w" || { echo "HTTP/3 session failed" >&2; capture_stop; return 1; }
			sleep 1
			capture_stop
			for k in official fork; do
				capture_start "flows/$k-$w-$r" router
				session_tunnel "$k" "$w"
				sleep 1
				capture_stop
			done
		done
		log "round $r done"
	done
	clear_net
	echo "fork $FORK_REV, panel $PANEL_REV; $rounds rounds; 20 ms each way; fallback $FALLBACK_INFO" >"$OUT/flows/BUILD"
	log "flows in $OUT/flows; classify: python3 $BENCH/classify.py $OUT/flows"
}

# ---- speed ----

# server_core official|fork: the server's interface on that core (the
# fallback stays configured; the official core ignores it)
server_core() {
	x server bash -c "awg-quick down awg0 >/dev/null 2>&1; AWG_FALLBACK='${FALLBACK_TARGET:-}' WG_QUICK_USERSPACE_IMPLEMENTATION=/mnt/bench/amneziawg-go-$1 awg-quick up awg0 >/dev/null 2>&1"
}

# cpu container pattern: CPU seconds used so far by the core process
cpu() {
	# summed over every process of the core (the daemonized core and its
	# parent, whatever pgrep finds); /proc/<pid>/stat counts all threads
	x "$1" bash -c 'hz=$(getconf CLK_TCK); t=0; for pid in $(pgrep -f "'"$2"'"); do
		v=$(awk "{print \$14+\$15}" /proc/$pid/stat 2>/dev/null || echo 0); t=$((t + ${v:-0})); done
		awk -v t=$t -v hz=$hz "BEGIN{printf \"%.3f\", t/hz}"'
}

# speed_case condition server client -> one JSON line
speed_case() {
	local c=$1 s=$2 k=$3 connect down="-" upl="-" r
	client_down "$k"
	client_up "$k"
	connect=$(wait_ping "$k" 30)
	local s0 c0 s1 c1
	s0=$(cpu server "[a]mneziawg-go-"); c0=$(cpu "cli-$k" "[a]mneziawg-go-$k")
	if [ "$connect" != "-" ]; then
		down=$(fetch "$k" 20m)
		r=$(x "cli-$k" curl -s -o /dev/null --max-time 120 -w '%{http_code} %{speed_upload}' --data-binary @/mnt/bench/up/10m "http://10.66.66.1:8000/upload" 2>/dev/null || true)
		case "$r" in 200\ *) upl=$(awk -v v="${r#200 }" 'BEGIN{printf "%.1f", v*8/1e6}') ;; esac
	fi
	s1=$(cpu server "[a]mneziawg-go-"); c1=$(cpu "cli-$k" "[a]mneziawg-go-$k")
	client_down "$k"
	printf '{"condition":"%s","server":"%s","client":"%s","connect_s":"%s","down_mbps":"%s","up_mbps":"%s","server_cpu_s":%s,"client_cpu_s":%s}\n' \
		"$c" "$s" "$k" "$connect" "$down" "$upl" "$(awk -v a="$s0" -v b="$s1" 'BEGIN{printf "%.3f", b-a}')" "$(awk -v a="$c0" -v b="$c1" 'BEGIN{printf "%.3f", b-a}')"
}

speed() { # repeats
	local n=${1:-5} c s k i
	build
	up
	caddy_up
	FALLBACK_TARGET=${BENCH_FALLBACK:-10.99.2.20:443}
	[ "$FALLBACK_TARGET" = off ] && FALLBACK_TARGET=
	log "speed: $n repeats of 20 MB down and 10 MB up; servers and clients official and fork"
	: >"$OUT/speed.json"
	for c in baseline rtt40 loss5; do
		for s in official fork; do
			server_core "$s"
			for k in official fork; do
				apply "$c"
				for i in $(seq 1 "$n"); do
					speed_case "$c" "$s" "$k" | tee -a "$OUT/speed.json" >&2
				done
				clear_net
			done
		done
		log "$c done"
	done
	python3 "$BENCH/report.py" speed "$OUT/speed.json" "fork $FORK_REV, panel $PANEL_REV, fallback ${FALLBACK_TARGET:-off}" >"$OUT/speed.md"
	cat "$OUT/speed.md"
}

case "${1:-}" in
matrix) shift; matrix "$@" ;;
speed) shift; speed "$@" ;;
capture) shift; capture "$@" ;;
down) down ;;
*) sed -n '2,20p' "$0"; exit 2 ;;
esac
