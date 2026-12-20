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
CTRL_PORT="${APPROUTED_CTRL_PORT:-9091}"
READY_STAMP="/tmp/approuted.ready"

cleanup_dataplane() {
	rm -f "$READY_STAMP"
	"$NFT_SCRIPT" deactivate
}

activate_when_ready() {
	local child_pid="$1" i code mode
	rm -f "$READY_STAMP"
	for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
		kill -0 "$child_pid" 2>/dev/null || return 1
		code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 1 "http://127.0.0.1:${CTRL_PORT}/version" 2>/dev/null || true)"
		case "$code" in
		2??|401)
			mode="$(cat "$runtime_dir/dns-mode")" || return 1
			case "$mode" in real-ip|fake-ip) ;; *) return 1 ;; esac
			APPROUTED_DNS_MODE="$mode" "$NFT_SCRIPT" activate || return 1
			kill -0 "$child_pid" 2>/dev/null || return 1
			touch "$READY_STAMP" || return 1
			return 0
			;;
		esac
		sleep 1
	done
	return 1
}

# Keep activation synchronous so no orphan activator can re-install rules
# after cleanup. Forward signals during startup and normal operation.
set -- -config "$CONF"
if [ "$ENABLE_TPROXY" = "1" ]; then
	runtime_dir="$(mktemp -d /tmp/approuted.XXXXXX)" || exit 1
	set -- "$@" -dns-mode-file "$runtime_dir/dns-mode"
fi
"$PROG" "$@" &
CHILD=$!
trap 'kill -HUP "$CHILD" 2>/dev/null || true' HUP
trap 'kill -TERM "$CHILD" 2>/dev/null || true' TERM INT

failed=0
if [ "$ENABLE_TPROXY" = "1" ]; then
	if ! activate_when_ready "$CHILD"; then
		logger -t approuted "activation failed; rolling back nftables and DNS"
		failed=1
		cleanup_dataplane
		kill -TERM "$CHILD" 2>/dev/null || true
	fi
	rm -f "$runtime_dir/dns-mode"
	rmdir "$runtime_dir"
fi

rc=0
while :; do
	wait "$CHILD"
	rc=$?
	# A trapped signal (e.g. HUP for config reload) interrupts wait while child is still alive.
	if ! kill -0 "$CHILD" 2>/dev/null; then
		break
	fi
done

if [ "$failed" = 1 ]; then
	exit 1
fi
if [ "$ENABLE_TPROXY" = "1" ]; then
	logger -t approuted "approuted exited (rc=${rc}); tearing down nftables and dnsmasq drop-in to preserve LAN connectivity"
	cleanup_dataplane
fi

exit "$rc"
