#!/bin/sh
# Minimal, Tailscale-safe & FullCone-NAT-safe nftables ruleset for approuted on OpenWrt / iStoreOS.
#   - TCP: NAT REDIRECT -> :7894 (zero policy-routing / FullCone conflicts, matches proven OpenWrt pattern)
#   - UDP: TPROXY       -> :7893 (dual-mark + ct direction reply + Tailscale 0x00ff0000 mask exemption)
#   - DNS: Hijacks BOTH IPv4 and IPv6 LAN port-53 -> :1053 (prevents ISP IPv6 DNS leaks & AAAA bypass)
# Usage: nftables.sh start|stop|status

set -eu

TABLE="inet approuted"
REDIR_PORT="${APPROUTED_REDIR_PORT:-7894}"
TPROXY_PORT="${APPROUTED_TPROXY_PORT:-7893}"
# Dual marks — BOTH keep 0x00ff0000 clear for Tailscale connmark and avoid PassWall2 (0x50005732):
OUTBOUND_MARK="${APPROUTED_FWMARK:-0x50005733}"
TPROXY_MARK="${APPROUTED_TPROXY_MARK:-0x50005734}"
ROUTE_TABLE="${APPROUTED_ROUTE_TABLE:-100}"
LAN_IFACE="${APPROUTED_LAN_IFACE:-br-lan}"
DNS_PORT="${APPROUTED_DNS_PORT:-1053}"
HIJACK_LAN_DNS="${APPROUTED_HIJACK_LAN_DNS:-1}"
PROXY_LOCAL="${APPROUTED_PROXY_LOCAL:-1}"
# Reject LAN-to-WAN public IPv6 TCP/UDP while running IPv4-only proxy so clients with cached AAAA,
# DoH, or literal IPv6 addresses fall back immediately (Happy Eyeballs) to IPv4 instead of bypassing rules.
BLOCK_IPV6_LEAK="${APPROUTED_BLOCK_IPV6_LEAK:-1}"

set_tproxy_sysctl() {
	sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
	sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
	# Tailscale may enable src_valid_mark=1, which drops TPROXY return packets.
	sysctl -w net.ipv4.conf.all.src_valid_mark=0 >/dev/null 2>&1 || true
	sysctl -w net.ipv4.conf.default.src_valid_mark=0 >/dev/null 2>&1 || true
	for f in /proc/sys/net/ipv4/conf/*/rp_filter /proc/sys/net/ipv4/conf/*/src_valid_mark; do
		[ -w "$f" ] && echo 0 > "$f" 2>/dev/null || true
	done
}

start_rules() {
	stop_rules >/dev/null 2>&1 || true
	set_tproxy_sysctl

	ip rule add fwmark "${TPROXY_MARK}" table "${ROUTE_TABLE}" priority 100
	ip route replace local 0.0.0.0/0 dev lo table "${ROUTE_TABLE}"

	nft -f - <<EOF
table ${TABLE} {
	set bypass_v4 {
		type ipv4_addr
		flags interval
		elements = {
			0.0.0.0/8,
			10.0.0.0/8,
			100.64.0.0/10,
			127.0.0.0/8,
			169.254.0.0/16,
			172.16.0.0/12,
			192.168.0.0/16,
			224.0.0.0/4,
			240.0.0.0/4
		}
	}

	# Dynamically populated and refreshed by approuted (NodeBypassManager) with all active
	# proxy node server IPv4s (manual nodes, resolved domain nodes, and subscription nodes).
	set node_bypass_v4 {
		type ipv4_addr
		flags interval
	}

	set bypass_v6 {
		type ipv6_addr
		flags interval
		elements = {
			::/128,
			::1/128,
			::ffff:0:0/96,
			fc00::/7,
			fe80::/10,
			ff00::/8
		}
	}

	# 1. LAN TCP -> REDIRECT :${REDIR_PORT}, plus IPv4 & IPv6 LAN DNS hijack -> :${DNS_PORT}
	chain dstnat {
		type nat hook prerouting priority dstnat - 1; policy accept;
		iifname != "${LAN_IFACE}" return
		meta mark ${OUTBOUND_MARK} return
		meta mark & 0x00ff0000 != 0 return
		# Hijack ALL IPv6 port-53 DNS from LAN (stops ISP IPv6 RDNSS leaking poisoned IPv4 / unfiltered AAAA).
		meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 redirect to :${DNS_PORT}
		# Hijack non-router IPv4 port-53 DNS from LAN (e.g. hardcoded 8.8.8.8:53); router :53 stays on dnsmasq.
		ip daddr != @bypass_v4 meta l4proto { tcp, udp } th dport 53 redirect to :${DNS_PORT}
		# Bypass private / LAN / Tailscale ranges, active proxy node servers, and router-local addresses.
		ip daddr @bypass_v4 return
		ip daddr @node_bypass_v4 return
		fib daddr type local return
		ip protocol tcp tcp dport != 53 redirect to :${REDIR_PORT}
	}

	# 2. LAN & Local UDP -> TPROXY :${TPROXY_PORT}
	# IMPORTANT: Must run at priority mangle + 1 (-149), AFTER OpenWrt/iStoreOS's legacy
	# ip mangle PREROUTING (priority mangle = -150) which runs:
	#   ct state established,related meta mark set ct mark & 0x0000ff00
	# Running at mangle - 1 (-151) caused packet #2+ of every UDP flow (once conntrack
	# became ESTABLISHED) to have our TPROXY_MARK wiped to 0, dropping the tproxied skb.
	chain mangle_prerouting {
		type filter hook prerouting priority mangle + 1; policy accept;
		meta mark ${OUTBOUND_MARK} return
		meta mark & 0x00ff0000 != 0 return
		iifname "tailscale0" return
		iifname != { "${LAN_IFACE}", "lo" } return
		ct direction reply return
		ip daddr @bypass_v4 return
		ip daddr @node_bypass_v4 return
		iifname "${LAN_IFACE}" fib daddr type local return
		ip protocol udp udp dport 53 return
		ip protocol udp tproxy ip to :${TPROXY_PORT} meta mark set ${TPROXY_MARK} accept
	}
}
EOF

	if [ "${PROXY_LOCAL}" = "1" ]; then
		nft -f - <<EOF
table ${TABLE} {
	# 3. Local router TCP -> REDIRECT :${REDIR_PORT} (never touches Tailscale or approuted sockets)
	chain nat_output {
		type nat hook output priority filter - 1; policy accept;
		meta mark ${OUTBOUND_MARK} return
		meta mark & 0x00ff0000 != 0 return
		oifname { "lo", "tailscale0" } return
		ip daddr @bypass_v4 return
		ip daddr @node_bypass_v4 return
		ip protocol tcp tcp dport != 53 redirect to :${REDIR_PORT}
	}

	# 4. Local router UDP -> reroute to mangle_prerouting TPROXY (never touches Tailscale, replies, or approuted)
	# Priority mangle + 1 (-149) keeps TPROXY_MARK after ip mangle OUTPUT (-150).
	chain mangle_output {
		type route hook output priority mangle + 1; policy accept;
		meta mark ${OUTBOUND_MARK} return
		meta mark & 0x00ff0000 != 0 return
		oifname { "lo", "tailscale0" } return
		ct direction reply return
		ip daddr @bypass_v4 return
		ip daddr @node_bypass_v4 return
		ip protocol udp udp dport 53 return
		ip protocol udp meta mark set ${TPROXY_MARK}
	}
}
EOF
	fi

	if [ "${BLOCK_IPV6_LEAK}" = "1" ]; then
		nft -f - <<EOF
table ${TABLE} {
	# 5. Prevent LAN public IPv6 TCP/UDP from bypassing IPv4 transparent proxy rules.
	# Uses immediate ICMPv6 admin-prohibited so Happy Eyeballs falls back to IPv4 without stalling.
	chain forward_ipv6_guard {
		type filter hook forward priority filter; policy accept;
		meta nfproto != ipv6 return
		iifname != "${LAN_IFACE}" return
		oifname { "${LAN_IFACE}", "tailscale0" } return
		meta mark ${OUTBOUND_MARK} return
		meta mark & 0x00ff0000 != 0 return
		ip6 daddr @bypass_v6 return
		meta l4proto { tcp, udp } reject with icmpv6 type admin-prohibited
	}
}
EOF
	fi
}

stop_rules() {
	nft delete table ${TABLE} 2>/dev/null || true
	ip rule del fwmark "${TPROXY_MARK}" table "${ROUTE_TABLE}" 2>/dev/null || true
	ip rule del fwmark "${OUTBOUND_MARK}" table "${ROUTE_TABLE}" 2>/dev/null || true
	ip route del local 0.0.0.0/0 dev lo table "${ROUTE_TABLE}" 2>/dev/null || true
}

status_rules() {
	nft list table ${TABLE} 2>/dev/null || echo "table ${TABLE} not loaded"
	ip rule show | grep -iE "${TPROXY_MARK}|${OUTBOUND_MARK}" || true
}

case "${1:-}" in
	start)  start_rules ;;
	stop)   stop_rules ;;
	status) status_rules ;;
	*)
		echo "Usage: $0 {start|stop|status}" >&2
		exit 1
		;;
esac
