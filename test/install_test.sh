#!/usr/bin/env bash
# Unit tests for the parts of scripts/install.sh that can run without a
# server: the functions are taken out of the script and run against stubs
# in a temporary directory, under the script's own `set -euo pipefail`.
#
#   test/install_test.sh [path/to/install.sh]
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SCRIPT=${1:-$ROOT/scripts/install.sh}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
FAILED=0

fail() { printf 'FAIL: %s\n' "$*" >&2; FAILED=1; }
ok() { printf 'ok: %s\n' "$*"; }

bash -n "$SCRIPT" || { echo "FAIL: $SCRIPT does not parse" >&2; exit 1; }

# fn NAME prints the definition of a function of the script
fn() {
	awk -v name="$1" '
		$0 ~ "^" name "\\(\\) \\{.*\\}[ \t]*$" { print; found = 1; exit }
		$0 ~ "^" name "\\(\\) \\{" { p = 1 }
		p { print }
		p && /^}/ { found = 1; exit }
		END { if (!found) exit 1 }
	' "$SCRIPT"
}

# run BODY runs a snippet the way the script would: its options, the named
# functions from the script, stubs for everything that touches the system
run() {
	local body=$1
	shift
	local defs="" f
	for f in "$@"; do
		defs+=$(fn "$f" || true)$'\n'
		[ -n "$(fn "$f" || true)" ] || { echo "no function $f in $SCRIPT" >&2; return 99; }
	done
	WORK=$WORK bash -c '
		set -euo pipefail
		PANEL_JSON=$WORK/etc/awg-panel/panel.json
		DEFAULT_ENV=$WORK/etc/default/awg-panel
		HAVE_SYSTEMD=${HAVE_SYSTEMD:-0}
		log() { :; }
		warn() { :; }
		systemctl() { echo "systemctl $*" >>"$WORK/calls"; }
		ufw() {
			if [ "$1" = status ]; then echo "Status: ${UFW_STATUS:-inactive}"; else echo "ufw $*" >>"$WORK/calls"; fi
		}
		'"$defs"'
		'"$body"'
	'
}

reset() {
	rm -rf "$WORK/etc" "$WORK/calls"
	mkdir -p "$WORK/etc/awg-panel"
	: >"$WORK/calls"
}

# ---- set_default_env: /etc/default/awg-panel keeps what other runs wrote ----

if ! fn set_default_env >/dev/null; then
	fail "install.sh has no set_default_env: the env file is rewritten from scratch on every run"
else
	reset
	env=$WORK/etc/default/awg-panel
	# first install with --domain: core, then the fallback
	run 'set_default_env WG_QUICK_USERSPACE_IMPLEMENTATION /usr/local/bin/amneziawg-go
	     set_default_env AWG_FALLBACK 127.0.0.1:8443' set_default_env
	want=$'WG_QUICK_USERSPACE_IMPLEMENTATION=/usr/local/bin/amneziawg-go\nAWG_FALLBACK=127.0.0.1:8443'
	[ "$(cat "$env")" = "$want" ] && ok "env file written on a fresh server (the directory did not exist)" ||
		fail "fresh env file: $(cat "$env")"

	# --update without --domain: only the core line is written again
	run 'set_default_env WG_QUICK_USERSPACE_IMPLEMENTATION /usr/local/bin/amneziawg-go' set_default_env
	grep -qx 'AWG_FALLBACK=127.0.0.1:8443' "$env" && ok "AWG_FALLBACK survives an update without --domain" ||
		fail "an update without --domain lost AWG_FALLBACK: $(cat "$env")"
	[ "$(grep -c '^WG_QUICK_USERSPACE_IMPLEMENTATION=' "$env")" = 1 ] && [ "$(wc -l <"$env")" = 2 ] &&
		ok "a repeated run does not duplicate lines" || fail "duplicated lines: $(cat "$env")"

	# a new value replaces the old one
	run 'set_default_env AWG_FALLBACK 127.0.0.1:9443' set_default_env
	[ "$(grep '^AWG_FALLBACK=' "$env")" = 'AWG_FALLBACK=127.0.0.1:9443' ] && ok "a value is replaced" ||
		fail "value not replaced: $(cat "$env")"

	# kernel core: the userspace line goes, the rest stays
	run 'set_default_env WG_QUICK_USERSPACE_IMPLEMENTATION' set_default_env
	[ "$(cat "$env")" = 'AWG_FALLBACK=127.0.0.1:9443' ] && ok "a key is removed, other lines stay" ||
		fail "after removing a key: $(cat "$env")"
	run 'set_default_env AWG_FALLBACK; set_default_env AWG_FALLBACK' set_default_env
	[ -f "$env" ] && [ ! -s "$env" ] && ok "removing the last key leaves an empty file (systemd reads it)" ||
		fail "after removing every key: $(cat "$env" 2>&1)"

	# a key that is a prefix of another must not take it along
	run 'set_default_env AWG_FALLBACK_EXTRA x; set_default_env AWG_FALLBACK y; set_default_env AWG_FALLBACK' set_default_env
	[ "$(cat "$env")" = 'AWG_FALLBACK_EXTRA=x' ] && ok "keys are matched whole" || fail "prefix key: $(cat "$env")"
fi

# nothing else may truncate the env file
if grep -nE '>[[:space:]]*("?\$DEFAULT_ENV"?|/etc/default/awg-panel)' "$SCRIPT" | grep -vE '>>|^[0-9]+:[[:space:]]*#' | grep -q .; then
	fail "install.sh overwrites the env file: $(grep -nE '>[[:space:]]*("?\$DEFAULT_ENV"?|/etc/default/awg-panel)' "$SCRIPT" | grep -vE '>>' | head -3)"
else
	ok "the env file is never overwritten as a whole"
fi

# ---- make_panel_local ----

if ! command -v jq >/dev/null; then
	echo "skip: make_panel_local needs jq"
elif ! grep -q 'PANEL_JSON' "$SCRIPT"; then
	fail "install.sh has no PANEL_JSON: make_panel_local cannot be run in a test directory"
else
	public='{"listen": ":31337", "base_path": "/x/", "db": "/var/lib/awg-panel/panel.db", "tls_cert": "/etc/awg-panel/tls.crt", "tls_key": "/etc/awg-panel/tls.key", "interface": "awg0"}'
	json=$WORK/etc/awg-panel/panel.json

	# without systemd (a container): the script must go on after the function
	reset
	echo "$public" >"$json"
	out=$(HAVE_SYSTEMD=0 run '[ 1 = 1 ] && make_panel_local; echo reached' make_panel_local panel_is_local) || true
	[ "$out" = reached ] && ok "--panel-local without systemd: the script continues" ||
		fail "--panel-local without systemd stops the script (set -e) right after moving the panel"
	[ "$(jq -r '.listen' "$json")" = 127.0.0.1:31337 ] && [ "$(jq -r 'has("tls_cert") or has("tls_key")' "$json")" = false ] &&
		[ "$(jq -r '.base_path + " " + .db + " " + .interface' "$json")" = "/x/ /var/lib/awg-panel/panel.db awg0" ] &&
		ok "the panel moved to 127.0.0.1, TLS dropped, the rest kept" || fail "panel.json after the move: $(cat "$json")"
	[ "$(stat -c %a "$json")" = 600 ] && ok "panel.json stays 0600" || fail "panel.json mode $(stat -c %a "$json")"
	[ ! -s "$WORK/calls" ] && ok "no systemctl without systemd" || fail "without systemd: $(cat "$WORK/calls")"

	# with systemd and an active ufw
	reset
	echo "$public" >"$json"
	out=$(HAVE_SYSTEMD=1 UFW_STATUS=active run 'make_panel_local; echo reached' make_panel_local panel_is_local) || true
	[ "$out" = reached ] && [ "$(cat "$WORK/calls")" = $'ufw delete allow 31337/tcp\nsystemctl restart awg-panel' ] &&
		ok "with systemd: the firewall rule goes, the panel restarts" || fail "with systemd: out=$out calls=$(cat "$WORK/calls")"

	# already local: nothing to do, and not a failure
	reset
	echo '{"listen": "127.0.0.1:20001", "base_path": "/x/"}' >"$json"
	before=$(cat "$json")
	out=$(HAVE_SYSTEMD=1 run 'make_panel_local; echo reached' make_panel_local panel_is_local) || true
	[ "$out" = reached ] && [ "$(cat "$json")" = "$before" ] && [ ! -s "$WORK/calls" ] &&
		ok "a local panel is left alone" || fail "local panel: out=$out calls=$(cat "$WORK/calls")"
fi

# ---- no function may end with `[ ... ] && command` ----
# Under set -e such a function returns 1 when the test is false, and a
# caller of the form `[ cond ] && function` then stops the whole script.
bad=$(awk '
	/^[a-z_]+\(\) \{$/ { name = $1; last = ""; next }
	/^}$/ && name != "" { if (last ~ /^[ \t]*\[.*\][ \t]*&&/ && last !~ /\|\|/) print name ": " last; name = ""; next }
	name != "" && $0 !~ /^[ \t]*(#.*)?$/ { last = $0 }
' "$SCRIPT")
[ -z "$bad" ] && ok "no function ends with a bare '[ ... ] && command'" || fail "functions that return 1 when their last test is false: $bad"

[ "$FAILED" = 0 ] && echo "install.sh: all checks passed" || exit 1
