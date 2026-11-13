#!/usr/bin/env bash
# Local demo: a real AmneziaWG server with the panel and test clients in
# Docker, plus one connected client that keeps generating traffic.
#
#   test/demo.sh          start (prints the URL; login data in test/demo/credentials.txt)
#   test/demo.sh stop     remove everything
#
# The panel listens on 127.0.0.1 only.
set -euo pipefail
export MSYS_NO_PATHCONV=1

ROOT=$(cd "$(dirname "$0")/.." && pwd)
NET=awg-demo
SRV=awg-demo-server
CLI=awg-demo-client
PORT=${DEMO_PORT:-18443}
BASE=/demo/
USER=admin
CRED_DIR="$ROOT/test/demo"

stop() {
	docker rm -f "$SRV" "$CLI" >/dev/null 2>&1 || true
	docker network rm "$NET" >/dev/null 2>&1 || true
}
if [ "${1:-}" = stop ]; then
	stop
	echo "demo removed"
	exit 0
fi
stop

mkdir -p "$CRED_DIR"
PASS=$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 16)
printf 'URL:      http://127.0.0.1:%s%s\nLogin:    %s\nPassword: %s\n' "$PORT" "$BASE" "$USER" "$PASS" >"$CRED_DIR/credentials.txt"

WORK=$(mktemp -d)
WIN_WORK=$(cd "$WORK" && pwd -W 2>/dev/null || pwd)
echo "== building awg-panel"
(cd "$ROOT" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$WIN_WORK/awg-panel" ./cmd/awg-panel)
cp "$ROOT/scripts/install.sh" "$WORK/install.sh"
FORK_SRC=${FORK_SRC:-$ROOT/../amneziawg-go}
CORE_ARGS=()
if [ -d "$FORK_SRC" ]; then
	(cd "$FORK_SRC" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$WIN_WORK/amneziawg-go" .)
	CORE_ARGS=(--core-binary /opt/demo/amneziawg-go)
fi

docker network create "$NET" >/dev/null
docker run -d --name "$SRV" --hostname "$SRV" --network "$NET" -p "127.0.0.1:$PORT:8080" \
	--cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 \
	--restart unless-stopped ubuntu:24.04 sleep infinity >/dev/null
docker run -d --name "$CLI" --hostname "$CLI" --network "$NET" \
	--cap-add NET_ADMIN --device /dev/net/tun \
	--restart unless-stopped ubuntu:24.04 sleep infinity >/dev/null
docker cp "$WIN_WORK/." "$SRV:/opt/demo/"
docker cp "$WIN_WORK/install.sh" "$CLI:/opt/install.sh"
rm -rf "$WORK"

echo "== installing the server (a few minutes)"
docker exec "$SRV" bash /opt/demo/install.sh --core go-fork "${CORE_ARGS[@]}" --panel-binary /opt/demo/awg-panel --panel-public --panel-port 8080 --panel-no-tls >/dev/null
# fixed path and the demo password
docker exec "$SRV" bash -c "jq '.base_path = \"$BASE\" | .listen = \"0.0.0.0:8080\"' /etc/awg-panel/panel.json >/tmp/p && mv /tmp/p /etc/awg-panel/panel.json"
printf '%s\n' "$PASS" | docker exec -i "$SRV" awg-panel passwd -stdin >/dev/null
docker exec -d "$SRV" bash -c 'set -a; . /etc/default/awg-panel; exec awg-panel serve >/var/log/awg-panel.log 2>&1'

echo "== installing the client core (in parallel)"
docker exec "$CLI" bash -c 'bash /opt/install.sh --core go --no-panel >/dev/null && apt-get install -y -qq iputils-ping >/dev/null' &
CLI_PID=$!

sleep 2
P="http://127.0.0.1:8080$BASE"
curlp() { docker exec "$SRV" curl -fsS -b /tmp/jar -c /tmp/jar -H "Origin: http://127.0.0.1:8080" "$@"; }

echo "== filling in test data"
curlp -o /dev/null -d "username=$USER" --data-urlencode "password=$PASS" "${P}login"
curlp -L -o /dev/null -d "endpoint=$SRV&listen_port=443&subnet=10.66.66.0/24&dns=1.1.1.1, 1.0.0.1&mtu=1280&level=3.1&interface=awg0" "${P}setup"
for name in phone laptop tablet router grandma-tv; do
	curlp -L -o /dev/null -d "name=$name" "${P}clients"
done
curlp -L -o /dev/null -d "" "${P}clients/3/disable" # tablet: disabled
curlp -L -o /dev/null -d "fork=on&interval=120-300" "${P}clients/2/port-rotation" # laptop: on the fork
curlp "${P}clients/1/config" >"$CRED_DIR/phone.conf"
curlp "${P}clients/4/config" >"$CRED_DIR/router.conf"

echo "== connecting the demo client as 'phone'"
wait "$CLI_PID"
sed -e 's#^AllowedIPs = .*#AllowedIPs = 10.66.66.0/24#' -e '/^DNS = /d' "$CRED_DIR/phone.conf" >"$CRED_DIR/demo0.conf"
docker exec "$CLI" mkdir -p /etc/amnezia/amneziawg
docker cp "$(cd "$CRED_DIR" && pwd -W 2>/dev/null || pwd)/demo0.conf" "$CLI:/etc/amnezia/amneziawg/demo0.conf"
rm -f "$CRED_DIR/demo0.conf"
docker exec "$CLI" bash -c 'chmod 600 /etc/amnezia/amneziawg/demo0.conf && WG_QUICK_USERSPACE_IMPLEMENTATION=/usr/local/bin/amneziawg-go awg-quick up demo0 >/dev/null 2>&1'
# steady background traffic: a ping every second with a 1 KB payload
docker exec -d "$CLI" bash -c 'exec ping -i 1 -s 1000 10.66.66.1 >/dev/null'

echo "== 'router' keeps an outdated config (diagnostics demo)"
sed -e 's#^AllowedIPs = .*#AllowedIPs = 10.66.66.1/32#' -e '/^DNS = /d' -e '/^\[Interface\]/a Table = off' "$CRED_DIR/router.conf" >"$CRED_DIR/demo1.conf"
docker cp "$(cd "$CRED_DIR" && pwd -W 2>/dev/null || pwd)/demo1.conf" "$CLI:/etc/amnezia/amneziawg/demo1.conf"
rm -f "$CRED_DIR/demo1.conf" "$CRED_DIR/router.conf"
docker exec "$CLI" bash -c 'chmod 600 /etc/amnezia/amneziawg/demo1.conf && WG_QUICK_USERSPACE_IMPLEMENTATION=/usr/local/bin/amneziawg-go awg-quick up demo1 >/dev/null 2>&1'
sleep 3
curlp -L -o /dev/null -d "" "${P}clients/4/reissue"
docker exec "$CLI" ping -c 2 -W 3 10.66.66.1 >/dev/null && echo "tunnel up"

echo
cat "$CRED_DIR/credentials.txt"
echo "Stop with: bash test/demo.sh stop"
