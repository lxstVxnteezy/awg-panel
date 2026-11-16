#!/usr/bin/env bash
# End-to-end test in Docker: install a server with scripts/install.sh, drive
# the panel over HTTP, connect a real client with the generated config and
# check traffic and stats.
#
#   test/e2e.sh [go-fork|go]      (the kernel core needs a real VM)
set -euo pipefail
export MSYS_NO_PATHCONV=1

CORE=${1:-go-fork}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
NET=awg-e2e
SRV=awg-e2e-server
SRV2=awg-e2e-server2
CLI=awg-e2e-client
IMAGE=ubuntu:24.04

cleanup() {
	docker rm -f "$SRV" "$SRV2" "$CLI" >/dev/null 2>&1 || true
	docker network rm "$NET" >/dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap cleanup EXIT
cleanup
WORK=$(mktemp -d)

# Docker and Go on Windows need the native path of the work directory
WIN_WORK=$(cd "$WORK" && pwd -W 2>/dev/null || pwd)

echo "== building awg-panel for linux"
(cd "$ROOT" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$WIN_WORK/awg-panel" ./cmd/awg-panel)
cp "$ROOT/scripts/install.sh" "$WORK/install.sh"
# the fork core from a local checkout (FORK_SRC), so unpushed changes are tested
FORK_SRC=${FORK_SRC:-$ROOT/../amneziawg-go}
CORE_ARGS=()
if [ "$CORE" = go-fork ] && [ -d "$FORK_SRC" ]; then
	echo "== building the fork core from $FORK_SRC"
	(cd "$FORK_SRC" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$WIN_WORK/amneziawg-go" .)
	CORE_ARGS=(--core-binary /mnt/e2e/amneziawg-go)
fi
# the official core, the version the panel's tests pin, built here: the
# containers then need no Go toolchain download
echo "== building the official core"
(cd "$ROOT" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$WIN_WORK/amneziawg-go-official" github.com/amnezia-vpn/amneziawg-go/v3)
if [ "$CORE" = go ]; then
	CORE_ARGS=(--core-binary /mnt/e2e/amneziawg-go-official)
fi

docker network create "$NET" >/dev/null
run() { # name
	docker run -d --name "$1" --hostname "$1" --network "$NET" \
		--cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 \
		-v "$WIN_WORK:/mnt/e2e:ro" "$IMAGE" sleep infinity >/dev/null
	# behind a TLS-inspecting proxy: E2E_CA=<ca.crt> is trusted in the
	# containers (ca-certificates, installed by install.sh, picks it up)
	if [ -n "${E2E_CA:-}" ]; then
		docker exec "$1" mkdir -p /usr/local/share/ca-certificates
		docker cp "$E2E_CA" "$1:/usr/local/share/ca-certificates/e2e-proxy.crt" >/dev/null
	fi
}
run "$SRV"
run "$CLI"

echo "== installing server (core: $CORE)"
docker exec "$SRV" bash /mnt/e2e/install.sh --core "$CORE" "${CORE_ARGS[@]}" --panel-binary /mnt/e2e/awg-panel --panel-public --panel-port 8080 | tee "$WORK/install.log"
PASS=$(sed -n 's/^Password: //p' "$WORK/install.log")
BASE=$(sed -n 's#^Panel: *https://[^/]*\(/.*\)#\1#p' "$WORK/install.log")
grep -q '^TLS: .*SHA-256' "$WORK/install.log" || { echo "no TLS fingerprint in installer output"; exit 1; }
[ -n "$PASS" ] && [ -n "$BASE" ] || { echo "no credentials in installer output"; exit 1; }

echo "== starting the panel"
# poll the core every 3 s instead of 30 s, so diagnostics react quickly
docker exec "$SRV" bash -c "jq '.stats_interval_sec = 3' /etc/awg-panel/panel.json >/tmp/p && mv /tmp/p /etc/awg-panel/panel.json"
docker exec -d "$SRV" bash -c 'set -a; . /etc/default/awg-panel; exec awg-panel serve >/var/log/awg-panel.log 2>&1'
sleep 2

P="https://127.0.0.1:8080$BASE"
# -k: the installer's certificate is self-signed
curlp() { docker exec "$SRV" curl -fsSk -b /tmp/jar -c /tmp/jar -H "Origin: https://127.0.0.1:8080" "$@"; }

# has PATTERN: grep -q that reads its input to the end. With pipefail a
# plain "cmd | grep -q" fails when grep exits at the first match and cmd
# (curl, docker exec) gets SIGPIPE on the rest of the page.
has() { grep -e "$1" >/dev/null; }

echo "== login, setup, add client"
curlp -o /dev/null -d "username=admin" --data-urlencode "password=$PASS" "${P}login"
curlp -L -d "endpoint=$SRV&listen_port=443&subnet=10.66.66.0/24&dns=&mtu=1280&level=3.1&interface=awg0" "${P}setup" >"$WORK/setup.html"
grep -q 'Сервер настроен' "$WORK/setup.html" || { echo "setup failed:"; grep -o 'class="msg err">[^<]*' "$WORK/setup.html"; docker exec "$SRV" cat /var/log/awg-panel.log; exit 1; }
docker exec "$SRV" awg show awg0 | head -3

curlp -L -o /dev/null -d "name=e2e-phone" "${P}clients"
curlp "${P}clients/1/config" >"$WORK/client.conf"
grep -q '^I1 = <b 0x' "$WORK/client.conf" || { echo "client config has no I-packets"; exit 1; }
grep -q '^Jc = 0$' "$WORK/client.conf" || { echo "junk next to QUIC I-packets"; exit 1; }
docker exec "$SRV" awg show awg0 peers | has . || { echo "client not added to the running interface"; exit 1; }

echo "== installing client core"
docker exec "$CLI" bash /mnt/e2e/install.sh --core go --core-binary /mnt/e2e/amneziawg-go-official --no-panel >/dev/null
docker exec "$CLI" apt-get install -y -qq iputils-ping >/dev/null

echo "== connecting"
# route only the tunnel subnet: 0.0.0.0/0 would take over the container
sed -e 's#^AllowedIPs = .*#AllowedIPs = 10.66.66.0/24#' -e '/^DNS = /d' "$WORK/client.conf" >"$WORK/e2e0.conf"
docker exec "$CLI" mkdir -p /etc/amnezia/amneziawg
docker cp "$WIN_WORK/e2e0.conf" "$CLI:/etc/amnezia/amneziawg/e2e0.conf"
docker exec "$CLI" bash -c 'chmod 600 /etc/amnezia/amneziawg/e2e0.conf && WG_QUICK_USERSPACE_IMPLEMENTATION=/usr/local/bin/amneziawg-go awg-quick up e2e0'
docker exec "$CLI" ping -c 3 -W 3 10.66.66.1

echo "== stats in the panel"
sleep 35 # the panel polls every 30 s
STATS=$(curlp "${P}api/clients")
echo "$STATS"
echo "$STATS" | has '"online":true' || { echo "client not shown online"; exit 1; }

echo "== disable client: the tunnel must stop"
curlp -L -o /dev/null -d "" "${P}clients/1/disable"
if docker exec "$CLI" ping -c 2 -W 2 10.66.66.1 >/dev/null 2>&1; then
	echo "disabled client still reaches the server"; exit 1
fi
curlp -L -o /dev/null -d "" "${P}clients/1/enable"
# The client still holds the session the server dropped; WireGuard starts a
# new handshake once its packets go unanswered (KeepaliveTimeout +
# RekeyTimeout, ~15-20 s).
back=0
for i in $(seq 1 20); do
	if docker exec "$CLI" ping -c 1 -W 2 10.66.66.1 >/dev/null 2>&1; then back=1; break; fi
done
[ "$back" = 1 ] || { echo "re-enabled client cannot connect"; exit 1; }
echo "reconnected after ~$((i * 2)) s"

# wait_stage <client id> <text>: the client page shows the stage within 60 s
wait_stage() {
	for i in $(seq 1 30); do
		if curlp "${P}clients/$1" | has "$2"; then echo "client $1: $2"; return 0; fi
		sleep 2
	done
	echo "client $1: stage '$2' not shown; page says:"
	curlp "${P}clients/$1" | sed -n 's#.*<div class="stage [a-z]*">\s*##p;s#.*<b>\(.*\)</b>#\1#p' | head -3
	return 1
}

if [ "$CORE" = go-fork ]; then
	echo "== diagnostics: healthy client"
	docker exec "$CLI" ping -c 2 -W 2 10.66.66.1 >/dev/null
	wait_stage 1 "Соединение работает"

	echo "== diagnostics: the server's answers do not reach a new client"
	curlp -L -o /dev/null -d "name=e2e-blocked" "${P}clients"
	CLI_IP=$(docker exec "$CLI" hostname -I | awk '{print $1}')
	docker exec "$SRV" iptables -I OUTPUT -p udp -d "$CLI_IP" -j DROP
	curlp "${P}clients/2/config" | sed -e '/^DNS = /d' -e 's#^AllowedIPs = .*#AllowedIPs = 10.66.66.1/32#' -e '/^\[Interface\]/a Table = off' >"$WORK/e2e1.conf"
	docker cp "$WIN_WORK/e2e1.conf" "$CLI:/etc/amnezia/amneziawg/e2e1.conf"
	docker exec "$CLI" bash -c 'chmod 600 /etc/amnezia/amneziawg/e2e1.conf && WG_QUICK_USERSPACE_IMPLEMENTATION=/usr/local/bin/amneziawg-go awg-quick up e2e1 >/dev/null 2>&1'
	wait_stage 2 "Ответ сервера не доходит до клиента"
	docker exec "$CLI" bash -c 'WG_QUICK_USERSPACE_IMPLEMENTATION=/usr/local/bin/amneziawg-go awg-quick down e2e1 >/dev/null 2>&1'
	docker exec "$SRV" iptables -D OUTPUT -p udp -d "$CLI_IP" -j DROP

	echo "== diagnostics: a client keeps an outdated config"
	curlp -L -o /dev/null -d "" "${P}clients/1/reissue"
	docker exec -d "$CLI" ping -i 1 -c 60 10.66.66.1
	wait_stage 1 "но с чужими ключами"
	curlp "${P}diagnostics" | has "неизвестным ключом\|Неопознанные источники" || { echo "diagnostics page broken"; exit 1; }

	# give client 1 its new config back for the steps below
	curlp "${P}clients/1/config" | sed -e 's#^AllowedIPs = .*#AllowedIPs = 10.66.66.0/24#' -e '/^DNS = /d' >"$WORK/e2e0.conf"
	docker cp "$WIN_WORK/e2e0.conf" "$CLI:/etc/amnezia/amneziawg/e2e0.conf"
	docker exec "$CLI" bash -c 'export WG_QUICK_USERSPACE_IMPLEMENTATION=/usr/local/bin/amneziawg-go; awg-quick down e2e0 >/dev/null 2>&1; awg-quick up e2e0 >/dev/null 2>&1'
	docker exec "$CLI" ping -c 3 -W 3 10.66.66.1 >/dev/null || { echo "client 1 does not work with the reissued config"; exit 1; }

	echo "== server page: answer to probes, what listens on the IP"
	SERVER_PAGE=$(curlp "${P}server")
	# no --domain here: no site behind the port, and no systemd for the switch
	echo "$SERVER_PAGE" | has "Маскировка под QUIC без fallback" || { echo "no warning about QUIC without a fallback"; exit 1; }
	echo "$SERVER_PAGE" | has "AmneziaWG — этот сервер" || { echo "the VPN port is not among the listeners (/proc/net)"; exit 1; }
	echo "$SERVER_PAGE" | has "8080/tcp" || { echo "the public panel port is not among the listeners"; exit 1; }
fi

echo "== subscription link: a stranger downloads the config"
LINK=$(curlp -L -d "" "${P}clients/1/sub-new" | sed -n 's#.*<textarea class="sublink" readonly hidden>\([^<]*\)<.*#\1#p' | tr -d ' ')
[ -n "$LINK" ] || { echo "no link on the client page"; exit 1; }
case "$LINK" in *"$BASE"*) echo "link reveals the admin path"; exit 1 ;; esac
docker exec "$SRV" curl -fsSk "$LINK/config" | has '^\[Interface\]' || { echo "link does not give the config"; exit 1; }

echo "== long transfer test through the tunnel"
docker exec "$CLI" curl -fsS -o /dev/null --max-time 60 "http://10.66.66.1:8088/test?mb=20" ||
	{ echo "probe download failed"; docker exec "$SRV" tail -5 /var/log/awg-panel.log; exit 1; }
wait_stage 1 "Загрузка на устройство: дошло всё: 20.0 МБ"

echo "== long transfer test: the path freezes after 64 KB"
# like the throttling the TSPU review describes: the server's data stop
# arriving after some volume; the panel must say where it stalled
FREEZE=(OUTPUT -o awg0 -p tcp --sport 8088 -m connbytes --connbytes 65536: --connbytes-dir reply --connbytes-mode bytes -j DROP)
if docker exec "$SRV" iptables -I "${FREEZE[@]}" 2>/dev/null; then
	docker exec "$CLI" curl -sS -o /dev/null --max-time 45 "http://10.66.66.1:8088/test?mb=20" || true
	wait_stage 1 "Загрузка на устройство: встала на"
	docker exec "$SRV" iptables -D "${FREEZE[@]}"
else
	echo "no connbytes match in this kernel: stall case skipped"
fi

echo "== update: backup, new binary, data kept"
docker exec "$SRV" bash /mnt/e2e/install.sh --update --core "$CORE" "${CORE_ARGS[@]}" --panel-binary /mnt/e2e/awg-panel >/dev/null
docker exec "$SRV" bash -c 'ls /var/lib/awg-panel/backups/panel-*.db' >/dev/null || { echo "no backup after update"; exit 1; }
docker exec "$SRV" pkill -x awg-panel || true
sleep 1
docker exec -d "$SRV" bash -c 'set -a; . /etc/default/awg-panel; exec awg-panel serve >>/var/log/awg-panel.log 2>&1'
sleep 2
docker exec "$SRV" rm -f /tmp/jar
curlp -o /dev/null -d "username=admin" --data-urlencode "password=$PASS" "${P}login"
curlp "${P}api/clients" | has '"id":1' || { echo "client lost in the update"; exit 1; }

echo "== move: the IP is blocked, the panel moves to a new server with every key"
curlp -o "/tmp/move.db" "${P}server/backup.db"
docker cp "$SRV:/tmp/move.db" "$WIN_WORK/move.db"
run "$SRV2"
docker exec "$SRV2" bash /mnt/e2e/install.sh --restore /mnt/e2e/move.db --core "$CORE" "${CORE_ARGS[@]}" \
	--panel-binary /mnt/e2e/awg-panel --panel-public --panel-port 8080 --no-auto-updates | tee "$WORK/move.log"
grep -q 'Login:    as on the old server' "$WORK/move.log" || { echo "restore output unexpected"; exit 1; }
docker exec -d "$SRV2" bash -c 'set -a; . /etc/default/awg-panel; exec awg-panel serve >/var/log/awg-panel.log 2>&1'
sleep 3
docker exec "$SRV2" awg show awg0 peers | has . || { echo "restored interface did not come up"; docker exec "$SRV2" cat /var/log/awg-panel.log; exit 1; }
docker exec "$SRV" bash -c 'pkill -x awg-panel; awg-quick down awg0' >/dev/null 2>&1 || true
# the client changes only the address: its keys are still valid
docker exec "$CLI" bash -c "sed -i 's#^Endpoint = .*#Endpoint = $SRV2:443#' /etc/amnezia/amneziawg/e2e0.conf"
docker exec "$CLI" bash -c 'export WG_QUICK_USERSPACE_IMPLEMENTATION=/usr/local/bin/amneziawg-go; awg-quick down e2e0 >/dev/null 2>&1; awg-quick up e2e0 >/dev/null 2>&1'
docker exec "$CLI" ping -c 3 -W 3 10.66.66.1 >/dev/null || { echo "client cannot reach the moved server with its old keys"; exit 1; }
P2="https://127.0.0.1:8080$(sed -n 's#^Panel: *https://[^/]*\(/.*\)#\1#p' "$WORK/move.log")"
docker exec "$SRV2" curl -fsSk -c /tmp/jar -o /dev/null -H "Origin: https://127.0.0.1:8080" -d "username=admin" --data-urlencode "password=$PASS" "${P2}login"
docker exec "$SRV2" curl -fsSk -b /tmp/jar "${P2}api/clients" | has '"id":1' || { echo "old admin login or clients lost in the move"; exit 1; }

echo "== PASS ($CORE)"
