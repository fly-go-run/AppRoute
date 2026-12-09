#!/bin/sh
# Crash-safe supervisor wrapper for approuted under OpenWrt procd.
# Guarantees that if approuted crashes (panic, SIGSEGV, OOM SIGKILL) or exhausts procd respawns,
# nftables interception rules and the dnsmasq drop-in are torn down immediately so the LAN
# falls back to direct internet instead of blackholing traffic. Also re-activates the data plane
# automatically whenever procd respawns approuted after a crash.

set -u

PROG="${APPROUTED_PROG:-/usr/bin/approuted}"
CONF="${APPROUTED_CONF:-/etc/approuted/config.yaml}"
NFT_SCRIPT="${APPROUTED_NFT_SCRIPT:-/usr/share/approuted/nftables.sh}"
ENABLE_TPROXY="${APPROUTED_ENABLE_TPROXY:-1}"
DNS_PORT="${APPROUTED_DNS_PORT:-1053}"
CTRL_PORT="${APPROUTED_CTRL_PORT:-9091}"
READY_STAMP="/tmp/approuted.ready"

detect_dnsmasq_conf_dir() {
	local cfgid conf_file dir
	cfgid="$(uci -q show "dhcp.@dnsmasq[0]" 2>/dev/null | awk 'NR==1 {split($0, a, /[.=]/); print a[2]}')"
	conf_file="/var/etc/dnsmasq.conf.${cfgid}"
	if [ -n "$cfgid" ] && [ -f "$conf_file" ]; then
		dir="$(awk -F '=' '/^conf-dir=/ {print $2; exit}' "$conf_file")"
		dir="${dir%/}"
		if [ -n "$dir" ]; then
			echo "$dir"
			return
		fi
	fi
	echo "/tmp/dnsmasq.d"
}

setup_dnsmasq() {
	local conf_dir dropin probe
	conf_dir="$(detect_dnsmasq_conf_dir)"
	dropin="${conf_dir}/99-approuted.conf"
	mkdir -p "$conf_dir"
	cat > "$dropin" <<EOF
# Managed by approuted
no-resolv
server=127.0.0.1#${DNS_PORT}
EOF
	probe="/tmp/approuted-dnsmasq-ecs.conf"
	printf 'add-subnet=32,128\n' > "$probe"
	if dnsmasq --test -C "$probe" >/dev/null 2>&1; then
		printf 'add-subnet=32,128\n' >> "$dropin"
	fi
	rm -f "$probe"
	/etc/init.d/dnsmasq restart >/dev/null 2>&1 || true
	# Wait until restarted dnsmasq is actually accepting queries on 127.0.0.1:53.
	local j
	for j in 1 2 3 4 5 6 7 8 9 10; do
		if nslookup localhost 127.0.0.1 >/dev/null 2>&1; then
			break
		fi
		sleep 1
	done
}

cleanup_dnsmasq() {
	local conf_dir dropin changed=0
	conf_dir="$(detect_dnsmasq_conf_dir)"
	for dropin in "${conf_dir}/99-approuted.conf" "/tmp/dnsmasq.d/99-approuted.conf"; do
		if [ -f "$dropin" ]; then
			rm -f "$dropin"
			changed=1
		fi
	done
	if [ "$changed" = "1" ]; then
		/etc/init.d/dnsmasq restart >/dev/null 2>&1 || true
	fi
}

cleanup_dataplane() {
	rm -f "$READY_STAMP"
	[ -x "$NFT_SCRIPT" ] && "$NFT_SCRIPT" stop >/dev/null 2>&1 || true
	cleanup_dnsmasq
}

activate_when_ready() {
	local child_pid="$1" i code
	rm -f "$READY_STAMP"
	for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
		kill -0 "$child_pid" 2>/dev/null || return 1
		code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 1 "http://127.0.0.1:${CTRL_PORT}/version" 2>/dev/null || true)"
		case "$code" in
		2??|401)
			if "$NFT_SCRIPT" start; then
				setup_dnsmasq
				touch "$READY_STAMP"
				return 0
			fi
			logger -t approuted "nftables installation failed; stopping approuted and rolling back data plane"
			cleanup_dataplane
			kill -TERM "$child_pid" 2>/dev/null || true
			return 1
			;;
		esac
		sleep 1
	done
	logger -t approuted "approuted did not become ready in time; leaving nftables/dnsmasq inactive"
	return 1
}

"$PROG" -config "$CONF" &
CHILD=$!

ACTIVATE_PID=""
if [ "$ENABLE_TPROXY" = "1" ]; then
	activate_when_ready "$CHILD" &
	ACTIVATE_PID=$!
fi

trap 'kill -HUP "$CHILD" 2>/dev/null || true' HUP
trap 'kill -TERM "$CHILD" 2>/dev/null || true' TERM INT

rc=0
while :; do
	wait "$CHILD"
	rc=$?
	# A trapped signal (e.g. HUP for config reload) interrupts wait while child is still alive.
	if ! kill -0 "$CHILD" 2>/dev/null; then
		break
	fi
done

# Stop activator first so it cannot race and re-install rules after teardown.
if [ -n "$ACTIVATE_PID" ]; then
	kill "$ACTIVATE_PID" 2>/dev/null || true
	wait "$ACTIVATE_PID" 2>/dev/null || true
fi

if [ "$ENABLE_TPROXY" = "1" ]; then
	logger -t approuted "approuted exited (rc=${rc}); tearing down nftables and dnsmasq drop-in to preserve LAN connectivity"
	cleanup_dataplane
fi

exit "$rc"
