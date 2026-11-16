#!/usr/bin/env bash
# awg-panel installer for Ubuntu 22.04/24.04 and Debian 12.
#
#   sudo bash install.sh [--core kernel|go|go-fork] [--panel-binary PATH]
#                        [--domain DOMAIN [--email E-MAIL]] [--panel-port N]
#                        [--panel-public [--panel-no-tls]] [--panel-local]
#                        [--no-panel] [--update] [--no-auto-updates]
#                        [--restore BACKUP.db]
#
#   --domain DOMAIN  your own domain for this server: Caddy serves a cover
#              site on TCP 443 with a Let's Encrypt certificate, the
#              subscription links under their secret path, and (go-fork
#              core) HTTP/3 of the same site on 127.0.0.1:8443, where the
#              AWG port relays whatever is not AWG (AWG_FALLBACK): a probe
#              of the VPN port sees a website. The domain needs an A record
#              with exactly this server's IP, DNS only (no Cloudflare
#              proxy), and TCP 80 and 443 open. Use the same domain as the
#              server address in the panel: it becomes the SNI of the
#              I-packets. After a move, change the A record right away.
#              Works with --update and --restore too
#   --email E-MAIL  Let's Encrypt account e-mail (optional)
#   --panel-public  the panel listens on all interfaces on a random port
#              (HTTPS, self-signed). Default: 127.0.0.1 only, opened
#              through an SSH tunnel; nothing of the panel is reachable
#              from outside except the subscription links via --domain
#   --panel-local  on an installed server (--update): move a public panel
#              to 127.0.0.1 (plain HTTP inside the SSH tunnel)
#   --panel-no-tls  with --panel-public: plain HTTP (behind a TLS proxy)
#   --core-binary PATH  install this amneziawg-go build instead of building
#              one (go / go-fork cores; for development and offline servers)
#   --update   on an installed server: back up the database, rebuild tools
#              and core, replace the panel, restart the panel and the
#              interface (clients reconnect within seconds)
#   --restore BACKUP.db  move a panel to this server: install as usual,
#              then put the backup (Сервер → Скачать копию, or awg-panel
#              backup) in place. Server and client keys, settings and the
#              admin login stay the same; the interface comes up on start
#   --no-auto-updates  do not turn on unattended-upgrades (security
#              updates are installed automatically by default; the server
#              is never rebooted automatically, the panel shows when a
#              reboot is needed)
#
# Cores:
#   kernel   official amneziawg kernel module (DKMS, from the Amnezia PPA)
#   go       official userspace amneziawg-go, built from source
#   go-fork  lxstVxnteezy/amneziawg-go fork (fixes, client port rotation)
#
# amneziawg-tools (awg, awg-quick) are always built from source: distro and
# PPA packages lag behind the protocol.
set -euo pipefail

CORE=go-fork
PANEL_BINARY=""
CORE_BINARY=""
PANEL_PORT=""
INSTALL_PANEL=1
UPDATE=0
PANEL_NO_TLS=0
AUTO_UPDATES=1
RESTORE=""
DOMAIN=""
ACME_EMAIL=""
PANEL_PUBLIC=0
PANEL_LOCAL=0
SITE_ROOT=/var/www/awg-site
FALLBACK_H3=127.0.0.1:8443
TOOLS_REPO=https://github.com/amnezia-vpn/amneziawg-tools
GO_REPO_OFFICIAL=https://github.com/amnezia-vpn/amneziawg-go
GO_REPO_FORK=https://github.com/lxstVxnteezy/amneziawg-go
PANEL_RELEASE=https://github.com/lxstVxnteezy/awg-panel/releases/latest/download
SRC=/usr/local/src/awg-panel-build
PANEL_JSON=/etc/awg-panel/panel.json
# environment of `awg-panel serve` and of the awg-quick it runs without systemd
DEFAULT_ENV=/etc/default/awg-panel

log()  { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mxx\033[0m %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
	case "$1" in
	--core) CORE="$2"; shift 2 ;;
	--panel-binary) PANEL_BINARY="$2"; shift 2 ;;
	--core-binary) CORE_BINARY="$2"; shift 2 ;;
	--panel-port) PANEL_PORT="$2"; shift 2 ;;
	--no-panel) INSTALL_PANEL=0; shift ;;
	--panel-no-tls) PANEL_NO_TLS=1; shift ;;
	--update) UPDATE=1; shift ;;
	--no-auto-updates) AUTO_UPDATES=0; shift ;;
	--restore) RESTORE="$2"; shift 2 ;;
	--domain) DOMAIN=$(printf '%s' "$2" | tr 'A-Z' 'a-z'); DOMAIN=${DOMAIN%.}; shift 2 ;;
	--email) ACME_EMAIL="$2"; shift 2 ;;
	--panel-public) PANEL_PUBLIC=1; shift ;;
	--panel-local) PANEL_LOCAL=1; shift ;;
	-h|--help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;;
	*) die "unknown option $1" ;;
	esac
done

case "$CORE" in kernel|go|go-fork) ;; *) die "--core must be kernel, go or go-fork" ;; esac
if [ -n "$RESTORE" ]; then
	[ -f "$RESTORE" ] || die "--restore: no such file $RESTORE"
	[ "$UPDATE" = 0 ] && [ "$INSTALL_PANEL" = 1 ] || die "--restore cannot be combined with --update or --no-panel"
	RESTORE=$(cd "$(dirname "$RESTORE")" && pwd)/$(basename "$RESTORE")
fi
if [ -n "$DOMAIN" ]; then
	[[ "$DOMAIN" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$ ]] && ! [[ "$DOMAIN" =~ ^[0-9.]+$ ]] ||
		die "--domain $DOMAIN: a domain name like vpn.example.com (punycode for non-ASCII names)"
	[ "$INSTALL_PANEL" = 1 ] || die "--domain needs the panel: it serves the subscription links behind the site"
	case "$PANEL_PORT" in 80|443|8443) die "--panel-port $PANEL_PORT is taken by the site" ;; esac
fi
[ "$PANEL_PUBLIC" = 1 ] && [ "$PANEL_LOCAL" = 1 ] && die "--panel-public and --panel-local exclude each other"
[ "$PANEL_NO_TLS" = 1 ] && [ "$PANEL_PUBLIC" = 0 ] && warn "--panel-no-tls: a local panel is plain HTTP inside the SSH tunnel anyway"
[ "$(id -u)" -eq 0 ] || die "run as root"
. /etc/os-release
case "$ID" in ubuntu|debian) ;; *) die "unsupported OS $ID: Ubuntu or Debian only" ;; esac

case "$(uname -m)" in
x86_64) ARCH=amd64 ;;
aarch64) ARCH=arm64 ;;
*) die "unsupported architecture $(uname -m)" ;;
esac

export DEBIAN_FRONTEND=noninteractive
HAVE_SYSTEMD=0
[ -d /run/systemd/system ] && HAVE_SYSTEMD=1

install_packages() {
	log "Installing packages"
	apt-get update -qq
	apt-get install -y -qq curl git ca-certificates build-essential iptables iproute2 jq >/dev/null
}

# Security updates install themselves; reboots stay manual (the panel
# shows "reboot required" and has a button). A 20auto-upgrades the admin
# already has is respected, whatever it says.
enable_auto_updates() {
	log "Enabling automatic security updates (unattended-upgrades)"
	apt-get install -y -qq unattended-upgrades >/dev/null
	local conf=/etc/apt/apt.conf.d/20auto-upgrades
	if [ -f "$conf" ]; then
		if ! apt-config dump | grep -q '^APT::Periodic::Unattended-Upgrade "[1-9]'; then
			warn "$conf turns automatic updates off; leaving it (enable: dpkg-reconfigure -plow unattended-upgrades)"
		fi
		return
	fi
	cat >"$conf" <<-'EOF'
	APT::Periodic::Update-Package-Lists "1";
	APT::Periodic::Unattended-Upgrade "1";
	EOF
}

install_go() {
	if command -v go >/dev/null && go version | grep -qE 'go1\.(2[5-9]|[3-9][0-9])'; then
		return
	fi
	log "Installing Go"
	local meta ver file sum
	meta=$(curl -fsSL 'https://go.dev/dl/?mode=json')
	ver=$(echo "$meta" | jq -r '.[0].version')
	file=$(echo "$meta" | jq -r --arg a "$ARCH" '.[0].files[] | select(.os=="linux" and .arch==$a and .kind=="archive") | .filename')
	sum=$(echo "$meta" | jq -r --arg a "$ARCH" '.[0].files[] | select(.os=="linux" and .arch==$a and .kind=="archive") | .sha256')
	[ -n "$file" ] || die "no Go archive for $ARCH"
	curl -fsSL "https://go.dev/dl/$file" -o "$download_dir/go.tar.gz"
	echo "$sum  $download_dir/go.tar.gz" | sha256sum -c - >/dev/null || die "Go archive checksum mismatch"
	rm -rf /usr/local/go
	tar -C /usr/local -xzf "$download_dir/go.tar.gz"
	log "Go $ver installed"
}

fetch() { # repo dir
	if [ -d "$2/.git" ]; then
		git -C "$2" fetch -q --depth 1 origin HEAD && git -C "$2" reset -q --hard FETCH_HEAD
	else
		git clone -q --depth 1 "$1" "$2"
	fi
}

install_tools() {
	log "Building amneziawg-tools"
	mkdir -p "$SRC"
	fetch "$TOOLS_REPO" "$SRC/amneziawg-tools"
	make -s -C "$SRC/amneziawg-tools/src" >/dev/null
	make -s -C "$SRC/amneziawg-tools/src" install WITH_WGQUICK=yes WITH_SYSTEMDUNITS=yes WITH_BASHCOMPLETION=yes >/dev/null
	awg --version
}

install_kernel_core() {
	log "Installing the amneziawg kernel module (DKMS)"
	apt-get install -y -qq software-properties-common python3-launchpadlib gnupg2 "linux-headers-$(uname -r)" dkms >/dev/null ||
		die "kernel headers for $(uname -r) are not available; upgrade the kernel and reboot, or use --core go-fork"
	if [ "$ID" = ubuntu ]; then
		add-apt-repository -y ppa:amnezia/ppa >/dev/null
	else
		install -d -m 0755 /etc/apt/keyrings
		local fingerprint=75C9DD72C799870E310542E24166F2C257290828
		curl -fsSL "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$fingerprint" -o "$download_dir/ppa.asc"
		local primary_keys
		primary_keys=$(gpg --batch --with-colons --show-keys "$download_dir/ppa.asc" | awk -F: '$1 == "pub" { primary = 1 } $1 == "fpr" && primary { print $10; primary = 0 }')
		[ "$primary_keys" = "$fingerprint" ] || die "unexpected Amnezia PPA signing key"
		gpg --batch --dearmor -o "$download_dir/ppa.gpg" "$download_dir/ppa.asc"
		install -m 0644 "$download_dir/ppa.gpg" /etc/apt/keyrings/amnezia-ppa.gpg
		cat >/etc/apt/sources.list.d/amnezia-ppa.list <<-EOF
		deb [signed-by=/etc/apt/keyrings/amnezia-ppa.gpg] https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu focal main
		EOF
	fi
	apt-get update -qq
	apt-get install -y -qq amneziawg >/dev/null
	modprobe amneziawg
	echo amneziawg >/etc/modules-load.d/amneziawg.conf
	rm -f /etc/systemd/system/awg-quick@.service.d/userspace.conf
}

install_go_core() {
	local repo=$1 name=$2
	if [ -n "$CORE_BINARY" ]; then
		log "Installing $name from $CORE_BINARY"
		install -m 0755 "$CORE_BINARY" /usr/local/bin/amneziawg-go
	else
		install_go
		log "Building $name"
		fetch "$repo" "$SRC/$name"
		(cd "$SRC/$name" && PATH=/usr/local/go/bin:$PATH CGO_ENABLED=0 go build -trimpath -o /usr/local/bin/amneziawg-go .)
	fi
	# awg-quick tries the kernel module first; make it use userspace
	install -d /etc/systemd/system/awg-quick@.service.d
	cat >/etc/systemd/system/awg-quick@.service.d/userspace.conf <<-EOF
	[Service]
	Environment=WG_QUICK_USERSPACE_IMPLEMENTATION=/usr/local/bin/amneziawg-go
	EOF
	if [ -d /sys/module/amneziawg ]; then
		warn "the amneziawg kernel module is loaded: awg-quick will prefer it over amneziawg-go"
		warn "remove it (apt purge amneziawg; rmmod amneziawg) to use the userspace core"
	fi
}

# set_default_env KEY [VALUE] sets KEY in $DEFAULT_ENV, or removes it when
# no value is given. Other lines stay: an update without --domain must not
# lose AWG_FALLBACK, which an earlier run with --domain wrote.
set_default_env() {
	install -d "$(dirname "$DEFAULT_ENV")"
	touch "$DEFAULT_ENV"
	sed -i "/^$1=/d" "$DEFAULT_ENV"
	if [ $# -ge 2 ]; then
		echo "$1=$2" >>"$DEFAULT_ENV"
	fi
}

backup_panel() {
	if [ -x /usr/local/bin/awg-panel ] && [ -f /etc/awg-panel/panel.json ]; then
		log "Backing up the panel database"
		/usr/local/bin/awg-panel backup -config /etc/awg-panel/panel.json ||
			die "backup failed; nothing was changed"
	fi
}

install_panel() {
	log "Installing awg-panel"
	if [ -n "$PANEL_BINARY" ]; then
		install -m 0755 "$PANEL_BINARY" /usr/local/bin/awg-panel
	else
		curl -fsSL "$PANEL_RELEASE/awg-panel-linux-$ARCH" -o "$download_dir/awg-panel" ||
			die "cannot download awg-panel (private repository?). Copy the binary to the server and pass --panel-binary PATH"
		install -m 0755 "$download_dir/awg-panel" /usr/local/bin/awg-panel
	fi

	if [ ! -f /etc/awg-panel/panel.json ]; then
		local args=()
		if [ "$PANEL_PUBLIC" = 1 ]; then
			[ -n "$PANEL_PORT" ] && args+=(-listen ":$PANEL_PORT")
			[ "$PANEL_NO_TLS" = 1 ] && args+=(-no-tls)
		else
			# reachable through an SSH tunnel only: plain HTTP inside it
			args+=(-listen "127.0.0.1:${PANEL_PORT:-$((20000 + RANDOM % 20000))}" -no-tls)
		fi
		CREDS=$(/usr/local/bin/awg-panel init -config /etc/awg-panel/panel.json "${args[@]}")
	else
		warn "/etc/awg-panel/panel.json exists, keeping it (reset the password with: awg-panel passwd)"
	fi

	cat >/etc/systemd/system/awg-panel.service <<-'EOF'
	[Unit]
	Description=AmneziaWG web panel
	After=network-online.target
	Wants=network-online.target

	[Service]
	ExecStart=/usr/local/bin/awg-panel serve -config /etc/awg-panel/panel.json
	Restart=on-failure
	RestartSec=3
	# userspace core for awg-quick runs started by the panel without systemd
	EnvironmentFile=-/etc/default/awg-panel
	NoNewPrivileges=true
	PrivateTmp=true
	ProtectHome=true
	ProtectSystem=full
	ReadWritePaths=/etc/amnezia /var/lib/awg-panel

	[Install]
	WantedBy=multi-user.target
	EOF
	install -d -m 0700 /etc/amnezia/amneziawg
	# for `awg-panel serve` started by hand (no systemd): pick the core
	if [ -x /usr/local/bin/amneziawg-go ] && [ "$CORE" != kernel ]; then
		set_default_env WG_QUICK_USERSPACE_IMPLEMENTATION /usr/local/bin/amneziawg-go
	else
		set_default_env WG_QUICK_USERSPACE_IMPLEMENTATION
	fi
	if [ -n "$RESTORE" ]; then
		log "Restoring the panel from $RESTORE"
		[ "$HAVE_SYSTEMD" = 1 ] && systemctl stop awg-panel 2>/dev/null || true
		/usr/local/bin/awg-panel restore -config /etc/awg-panel/panel.json "$RESTORE" ||
			die "restore failed; the panel was not started"
		CREDS=$(printf 'Panel:    %s://<server-ip>:%s%s\nLogin:    as on the old server\n' \
			"$(jq -r 'if .tls_cert then "https" else "http" end' /etc/awg-panel/panel.json)" \
			"$(jq -r '.listen' /etc/awg-panel/panel.json | sed 's/.*://')" \
			"$(jq -r '.base_path' /etc/awg-panel/panel.json)")
	fi
	if [ "$HAVE_SYSTEMD" = 1 ]; then
		systemctl daemon-reload
		systemctl enable --now awg-panel >/dev/null
	else
		warn "no systemd: start the panel with: set -a; . /etc/default/awg-panel; awg-panel serve"
	fi
}

panel_is_local() { jq -r '.listen' "$PANEL_JSON" | grep -qE '^(127\.|localhost:|\[::1\]:)'; }

open_firewall() {
	if command -v ufw >/dev/null && ufw status | grep -q 'Status: active'; then
		local port
		port=$(jq -r '.listen' /etc/awg-panel/panel.json | sed 's/.*://')
		if ! panel_is_local; then
			ufw allow "$port/tcp" >/dev/null
			warn "ufw: opened panel port $port/tcp"
		fi
		if [ -n "$DOMAIN" ]; then
			ufw allow 80/tcp >/dev/null
			ufw allow 443/tcp >/dev/null
			warn "ufw: opened 80/tcp and 443/tcp for the site"
		fi
		# the VPN UDP port is let in by the interface itself (PostUp)
	fi
}

# --panel-local on an installed server: the panel leaves the public
# interfaces; its TLS is pointless inside the SSH tunnel
make_panel_local() {
	if panel_is_local; then
		return 0
	fi
	local port
	port=$(jq -r '.listen' "$PANEL_JSON" | sed 's/.*://')
	log "Moving the panel to 127.0.0.1:$port"
	jq --arg l "127.0.0.1:$port" '.listen = $l | del(.tls_cert, .tls_key)' "$PANEL_JSON" >"$PANEL_JSON.new"
	chmod 600 "$PANEL_JSON.new"
	mv "$PANEL_JSON.new" "$PANEL_JSON"
	if command -v ufw >/dev/null && ufw status | grep -q 'Status: active'; then
		ufw delete allow "$port/tcp" >/dev/null 2>&1 || true
	fi
	# an if, not `[ ... ] && ...`: as the last command of the function a
	# false test would be its status and stop the script (set -e)
	if [ "$HAVE_SYSTEMD" = 1 ]; then
		systemctl restart awg-panel
	fi
}

# The domain must point at this server, DNS only: Let's Encrypt checks it
# over TCP 80/443, and a probe compares the certificate and the SNI with
# the IP it connected to.
check_domain() {
	local resolved local_ips ip ok=0
	# getent fails for a name that does not resolve: not fatal here
	resolved=$({ getent ahostsv4 "$DOMAIN" || true; } | awk '{print $1}' | sort -u)
	if [ -z "$resolved" ]; then
		warn "$DOMAIN does not resolve yet: add an A record with this server's IP (DNS only)."
		warn "Caddy keeps trying to get the certificate and succeeds once the record is visible."
		return
	fi
	local_ips=$(ip -4 -o addr show | awk '{split($4, a, "/"); print a[1]}')
	for ip in $resolved; do
		echo "$local_ips" | grep -qxF "$ip" && ok=1
	done
	if [ "$ok" = 1 ]; then
		log "$DOMAIN -> $(echo $resolved) is this server"
	else
		warn "$DOMAIN -> $(echo $resolved), but this server has $(echo $local_ips)."
		warn "Fine behind NAT. Otherwise fix the A record; with Cloudflare, turn the proxy off (grey cloud): "
		warn "the domain must resolve to this server's own IP."
	fi
	if ss -ltnH 2>/dev/null | awk '{print $4}' | grep -qE ':(80|443)$' &&
		! ss -ltnpH 2>/dev/null | grep -E ':(80|443) ' | grep -q caddy; then
		die "TCP 80 or 443 is taken by another program (ss -ltnp): stop it, or install without --domain"
	fi
}

install_caddy() {
	log "Installing Caddy"
	apt-get install -y -qq debian-keyring debian-archive-keyring apt-transport-https gnupg >/dev/null
	curl -fsSL 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' |
		gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
	curl -fsSL 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' -o /etc/apt/sources.list.d/caddy-stable.list
	apt-get update -qq
	apt-get install -y -qq caddy >/dev/null
	caddy version
}

# A plain page, so the site is not empty. Replace it with your own content:
# the files in $SITE_ROOT are never overwritten.
write_site() {
	[ -d "$SITE_ROOT" ] && [ -n "$(ls -A "$SITE_ROOT" 2>/dev/null)" ] && return
	install -d -m 0755 "$SITE_ROOT"
	cat >"$SITE_ROOT/index.html" <<-EOF
	<!doctype html>
	<html lang="ru">
	<head>
	<meta charset="utf-8">
	<meta name="viewport" content="width=device-width, initial-scale=1">
	<title>$DOMAIN</title>
	<style>body{font:16px/1.6 system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem;color:#222}h1{font-weight:600}</style>
	</head>
	<body>
	<h1>$DOMAIN</h1>
	<p>Сайт в разработке. Скоро здесь появится содержимое.</p>
	</body>
	</html>
	EOF
	chmod 644 "$SITE_ROOT/index.html"
}

# Caddy in front: the cover site, the subscription links and, with the
# fork core, HTTP/3 of the site for the AWG fallback.
setup_site() {
	local h3="" iface caddyfile=/etc/caddy/Caddyfile
	install_caddy
	write_site
	[ "$CORE" = go-fork ] && h3=$FALLBACK_H3
	iface=$(jq -r '.interface' /etc/awg-panel/panel.json)

	log "Writing $caddyfile for $DOMAIN"
	install -d /etc/caddy
	/usr/local/bin/awg-panel caddyfile -config /etc/awg-panel/panel.json -domain "$DOMAIN" \
		-site "$SITE_ROOT" -h3 "$h3" ${ACME_EMAIL:+-email "$ACME_EMAIL"} >"$caddyfile.new" ||
		die "awg-panel caddyfile failed"
	caddy adapt --config "$caddyfile.new" --adapter caddyfile --validate >/dev/null 2>&1 ||
		die "the generated Caddyfile does not validate: caddy adapt --config $caddyfile.new"
	if [ -f "$caddyfile" ] && ! grep -q 'Written by awg-panel caddyfile' "$caddyfile"; then
		cp "$caddyfile" "$caddyfile.bak.$(date +%Y%m%d%H%M%S)"
		warn "the previous $caddyfile is saved next to it (.bak.*)"
	fi
	mv "$caddyfile.new" "$caddyfile"
	chmod 644 "$caddyfile"

	# subscription links point at the site, not at the SSH tunnel
	jq --arg u "https://$DOMAIN" '.public_url = $u' /etc/awg-panel/panel.json >/etc/awg-panel/panel.json.new
	chmod 600 /etc/awg-panel/panel.json.new
	mv /etc/awg-panel/panel.json.new /etc/awg-panel/panel.json

	local dropin=/etc/systemd/system/awg-quick@$iface.service.d/fallback.conf
	if [ -n "$h3" ]; then
		install -d "$(dirname "$dropin")"
		cat >"$dropin" <<-EOF
		# awg-panel install.sh --domain: whatever is not AWG goes to the site
		[Service]
		Environment=AWG_FALLBACK=$h3
		EOF
		# awg-quick run by the panel itself (no systemd)
		set_default_env AWG_FALLBACK "$h3"
	else
		rm -f "$dropin"
		set_default_env AWG_FALLBACK
		warn "core $CORE has no fallback: the VPN port stays silent to probes (the site works on TCP 443)"
	fi

	if [ "$HAVE_SYSTEMD" = 1 ]; then
		systemctl daemon-reload
		systemctl enable caddy >/dev/null 2>&1 || true
		systemctl restart caddy
		systemctl restart awg-panel
		if [ "$UPDATE" = 0 ] && systemctl -q is-active "awg-quick@$iface"; then
			systemctl restart "awg-quick@$iface" # pick up AWG_FALLBACK
		fi
	else
		warn "no systemd: start Caddy with: caddy start --config $caddyfile"
	fi
}

if [ "$UPDATE" = 1 ]; then
	[ -f /etc/awg-panel/panel.json ] || [ "$INSTALL_PANEL" = 0 ] || die "--update: no installed panel found"
fi
# before anything is installed: a taken port 80/443 stops here
[ -n "$DOMAIN" ] && check_domain
[ "$UPDATE" = 1 ] && backup_panel
download_dir=$(mktemp -d /tmp/awg-install.XXXXXXXX)
trap 'rm -rf -- "$download_dir"' EXIT
install_packages
[ "$AUTO_UPDATES" = 1 ] && enable_auto_updates
install_tools
case "$CORE" in
kernel) install_kernel_core ;;
go) install_go_core "$GO_REPO_OFFICIAL" amneziawg-go ;;
go-fork) install_go_core "$GO_REPO_FORK" amneziawg-go-fork ;;
esac
[ "$HAVE_SYSTEMD" = 1 ] && systemctl daemon-reload

if [ "$INSTALL_PANEL" = 1 ]; then
	CREDS=""
	install_panel
	[ "$PANEL_LOCAL" = 1 ] && make_panel_local
	[ -n "$DOMAIN" ] && setup_site
	open_firewall
	if [ "$UPDATE" = 1 ] && [ "$HAVE_SYSTEMD" = 1 ]; then
		log "Restarting the panel and the interface"
		systemctl restart awg-panel
		for unit in $(systemctl list-units --state=active --plain --no-legend 'awg-quick@*' | awk '{print $1}'); do
			systemctl restart "$unit" # load the new core; clients reconnect by themselves
		done
	fi
	IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
	PANEL_HOST=${IP:-<server-ip>}
	panel_is_local && PANEL_HOST=127.0.0.1
	echo
	log "Done. Core: $CORE"
	if [ -n "$CREDS" ]; then
		echo "$CREDS" | sed "s/<server-ip>/$PANEL_HOST/"
	fi
	if [ -n "$RESTORE" ]; then
		echo
		echo "Restored from $RESTORE: same server and client keys. Next:"
		echo "  - open the VPN UDP port in the hoster's cloud firewall, if it has one (ufw and iptables are handled by the interface)"
		echo "  - point the server's domain (A record) to ${IP:-this server}; clients reconnect by themselves"
		echo "  - with an IP address as the endpoint, change it on the Сервер page and re-send the configs"
		echo "  - turn the old server off: two servers with the same keys get in each other's way"
	fi
	if [ -n "$DOMAIN" ]; then
		echo
		echo "Site: https://$DOMAIN (Caddy, Let's Encrypt; content in $SITE_ROOT)"
		echo "  - in the panel, use $DOMAIN as the server address: it also becomes the SNI of the I-packets"
		[ "$CORE" = go-fork ] && echo "  - VPN port 443/UDP: probes of it get this site over HTTP/3 (AWG_FALLBACK=$FALLBACK_H3)"
		echo "  - subscription links go through https://$DOMAIN under their secret path"
		echo "  - the A record must stay on this server's IP (DNS only); after a move, change it right away"
		echo "  - a cloud firewall must let TCP 80 and 443 in for the certificate"
	fi
	echo
	PORT_=$(jq -r '.listen' /etc/awg-panel/panel.json | sed 's/.*://')
	if panel_is_local; then
		echo "The panel listens on 127.0.0.1 only. Open it through an SSH tunnel:"
		echo "  ssh -L $PORT_:127.0.0.1:$PORT_ root@${IP:-server}"
		echo "  then http://127.0.0.1:$PORT_$(jq -r '.base_path' /etc/awg-panel/panel.json)"
		[ -n "$DOMAIN" ] || [ -n "$(jq -r '.public_url // ""' /etc/awg-panel/panel.json)" ] ||
			echo "Subscription links need --domain (or --panel-public): until then send configs and QR codes yourself."
	else
		if [ "$(jq -r '.tls_cert // ""' /etc/awg-panel/panel.json)" = "" ]; then
			echo "The panel speaks plain HTTP on a public port. Use it through an SSH tunnel only:"
		else
			echo "The panel uses HTTPS with a self-signed certificate on a public port. An SSH tunnel hides it completely:"
		fi
		echo "  ssh -L $PORT_:127.0.0.1:$PORT_ root@${IP:-server}"
		echo "A public panel port is one more thing a scan finds. Close it: bash install.sh --update --panel-local"
	fi
fi
