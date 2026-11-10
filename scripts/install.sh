#!/usr/bin/env bash
# awg-panel installer for Ubuntu 22.04/24.04 and Debian 12.
#
#   sudo bash install.sh [--core kernel|go|go-fork] [--panel-binary PATH]
#                        [--panel-port N] [--panel-no-tls] [--no-panel] [--update]
#                        [--no-auto-updates] [--restore BACKUP.db]
#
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
TOOLS_REPO=https://github.com/amnezia-vpn/amneziawg-tools
GO_REPO_OFFICIAL=https://github.com/amnezia-vpn/amneziawg-go
GO_REPO_FORK=https://github.com/lxstVxnteezy/amneziawg-go
PANEL_RELEASE=https://github.com/lxstVxnteezy/awg-panel/releases/latest/download
SRC=/usr/local/src/awg-panel-build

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
	-h|--help) sed -n '2,29p' "$0"; exit 0 ;;
	*) die "unknown option $1" ;;
	esac
done

case "$CORE" in kernel|go|go-fork) ;; *) die "--core must be kernel, go or go-fork" ;; esac
if [ -n "$RESTORE" ]; then
	[ -f "$RESTORE" ] || die "--restore: no such file $RESTORE"
	[ "$UPDATE" = 0 ] && [ "$INSTALL_PANEL" = 1 ] || die "--restore cannot be combined with --update or --no-panel"
	RESTORE=$(cd "$(dirname "$RESTORE")" && pwd)/$(basename "$RESTORE")
fi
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
	curl -fsSL "https://go.dev/dl/$file" -o "/tmp/$file"
	echo "$sum  /tmp/$file" | sha256sum -c - >/dev/null || die "Go archive checksum mismatch"
	rm -rf /usr/local/go
	tar -C /usr/local -xzf "/tmp/$file"
	rm -f "/tmp/$file"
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
		curl -fsSL 'https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x57290828' | gpg --dearmor -o /etc/apt/keyrings/amnezia-ppa.gpg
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
		curl -fsSL "$PANEL_RELEASE/awg-panel-linux-$ARCH" -o /tmp/awg-panel ||
			die "cannot download awg-panel (private repository?). Copy the binary to the server and pass --panel-binary PATH"
		install -m 0755 /tmp/awg-panel /usr/local/bin/awg-panel
		rm -f /tmp/awg-panel
	fi

	if [ ! -f /etc/awg-panel/panel.json ]; then
		local args=()
		[ -n "$PANEL_PORT" ] && args+=(-listen ":$PANEL_PORT")
		[ "$PANEL_NO_TLS" = 1 ] && args+=(-no-tls)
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
		echo "WG_QUICK_USERSPACE_IMPLEMENTATION=/usr/local/bin/amneziawg-go" >/etc/default/awg-panel
	else
		: >/etc/default/awg-panel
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

open_firewall() {
	if command -v ufw >/dev/null && ufw status | grep -q 'Status: active'; then
		local port
		port=$(jq -r '.listen' /etc/awg-panel/panel.json | sed 's/.*://')
		ufw allow "$port/tcp" >/dev/null
		warn "ufw: opened panel port $port/tcp. Open the VPN UDP port too once you choose it: ufw allow <port>/udp"
	fi
}

if [ "$UPDATE" = 1 ]; then
	[ -f /etc/awg-panel/panel.json ] || [ "$INSTALL_PANEL" = 0 ] || die "--update: no installed panel found"
	backup_panel
fi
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
	open_firewall
	if [ "$UPDATE" = 1 ] && [ "$HAVE_SYSTEMD" = 1 ]; then
		log "Restarting the panel and the interface"
		systemctl restart awg-panel
		for unit in $(systemctl list-units --state=active --plain --no-legend 'awg-quick@*' | awk '{print $1}'); do
			systemctl restart "$unit" # load the new core; clients reconnect by themselves
		done
	fi
	IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
	echo
	log "Done. Core: $CORE"
	if [ -n "$CREDS" ]; then
		echo "$CREDS" | sed "s/<server-ip>/${IP:-<server-ip>}/"
	fi
	if [ -n "$RESTORE" ]; then
		echo
		echo "Restored from $RESTORE: same server and client keys. Next:"
		echo "  - open the VPN UDP port if a firewall is on (ufw allow <port>/udp)"
		echo "  - point the server's domain (A record) to ${IP:-this server}; clients reconnect by themselves"
		echo "  - with an IP address as the endpoint, change it on the Сервер page and re-send the configs"
		echo "  - turn the old server off: two servers with the same keys get in each other's way"
	fi
	echo
	PORT_=$(jq -r '.listen' /etc/awg-panel/panel.json | sed 's/.*://')
	if [ "$(jq -r '.tls_cert // ""' /etc/awg-panel/panel.json)" = "" ]; then
		echo "The panel speaks plain HTTP. Use it through an SSH tunnel only:"
	else
		echo "The panel uses HTTPS with a self-signed certificate. An SSH tunnel hides it completely:"
	fi
	echo "  ssh -L $PORT_:127.0.0.1:$PORT_ root@${IP:-server}"
fi
