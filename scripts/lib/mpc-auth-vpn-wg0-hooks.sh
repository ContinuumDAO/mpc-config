#!/usr/bin/env bash
# Shared WireGuard wg0.conf hook logic for VPS systemd and WSL VPN enable scripts.
# PostUp/PostDown must live under [Interface] (before [Peer]); never append after [Peer].
# Admin VPN is full tunnel only. Node attach stays on the SSH tunnel.

# mpc_auth_vpn_mgmt_proxy_py — leftover path; enable no longer starts the proxy.
mpc_auth_vpn_mgmt_proxy_py() {
	local src
	src="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/mpc-auth-vpn-mgmt-proxy.py"
	if [[ -f "$src" ]]; then
		printf '%s' "$src"
		return 0
	fi
	return 1
}

# mpc_auth_vpn_ufw_active — exit 0 when UFW is enabled.
mpc_auth_vpn_ufw_active() {
	command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"
}

mpc_auth_vpn_dns_filter_needed() {
	local engine="${1:-${MPC_AUTH_VPN_DNS_FILTER:-none}}"
	engine="${engine,,}"
	[[ "$engine" == "blocky" || "$engine" == "dnsmasq" ]]
}

# Published node ports a VPN peer must not reach on this host.
mpc_auth_vpn_node_service_ports() {
	printf '%s\n' 22 3333 8080 8443 8445 8446 18080 18081 18090
}

mpc_auth_vpn_host_public_ipv4s() {
	local iface cidr ip
	command -v ip >/dev/null 2>&1 || return 0
	while read -r iface cidr; do
		[[ -z "$iface" || -z "$cidr" ]] && continue
		case "$iface" in
		wg0 | wg-egress | lo) continue ;;
		esac
		ip="${cidr%%/*}"
		[[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
		printf '%s\n' "$ip"
	done < <(ip -4 -o addr show scope global 2>/dev/null | awk '{print $2, $4}')
}

# mpc_auth_vpn_close_unused_admin_transports OBFUSCATION LISTEN_PORT TRANSPORT_PORT
mpc_auth_vpn_close_unused_admin_transports() {
	local obfuscation="${1:-none}"
	local listen_port="${2:-51820}"
	local transport_port="${3:-0}"
	local ss_port="${MPC_AUTH_SHADOWSOCKS_LISTEN_PORT:-8388}"
	local wo_port="${MPC_AUTH_WG_OBFUSCATOR_LISTEN_PORT:-51822}"
	local lwo_port="${MPC_AUTH_LWO_LISTEN_PORT:-51824}"
	local u2_port="${MPC_AUTH_UDP2RAW_LISTEN_PORT:-443}"
	if ! mpc_auth_vpn_ufw_active; then
		return 0
	fi
	if [[ "$obfuscation" != "none" ]]; then
		ufw delete allow "${listen_port}/udp" 2>/dev/null || true
	fi
	if [[ "$obfuscation" != "shadowsocks" ]]; then
		ufw delete allow "${ss_port}/tcp" 2>/dev/null || true
		ufw delete allow "${ss_port}/udp" 2>/dev/null || true
	fi
	if [[ "$obfuscation" != "wg_obfuscator" ]]; then
		ufw delete allow "${wo_port}/udp" 2>/dev/null || true
	fi
	if [[ "$obfuscation" != "lwo" ]]; then
		ufw delete allow "${lwo_port}/udp" 2>/dev/null || true
	fi
	if [[ "$obfuscation" != "udp2raw" ]]; then
		ufw delete allow "${u2_port}/tcp" 2>/dev/null || true
	fi
	if [[ "$transport_port" -gt 0 && "$obfuscation" == "shadowsocks" && "$transport_port" != "$ss_port" ]]; then
		ufw delete allow "${ss_port}/tcp" 2>/dev/null || true
		ufw delete allow "${ss_port}/udp" 2>/dev/null || true
	fi
}

# mpc_auth_vpn_apply_ufw_rules LISTEN_PORT VPN_CIDR MGMT_PORT [OBFUSCATION] [TRANSPORT_PORT] [DNS_FILTER]
mpc_auth_vpn_apply_ufw_rules() {
	local listen_port="${1:-51820}"
	local vpn_cidr="${2:-10.8.0.0/24}"
	local mgmt_port="${3:-8080}"
	local obfuscation="${4:-none}"
	local transport_port="${5:-8388}"
	local dns_filter="${6:-${MPC_AUTH_VPN_DNS_FILTER:-none}}"
	if ! mpc_auth_vpn_ufw_active; then
		return 0
	fi
	mpc_auth_vpn_close_unused_admin_transports "$obfuscation" "$listen_port" "$transport_port"
	case "$obfuscation" in
	shadowsocks)
		ufw allow "${transport_port}/tcp" comment 'Continuum Shadowsocks obfuscation' || true
		ufw allow "${transport_port}/udp" comment 'Continuum Shadowsocks obfuscation' || true
		;;
	wg_obfuscator | lwo)
		ufw allow "${transport_port}/udp" comment "Continuum ${obfuscation} obfuscation" || true
		;;
	udp2raw)
		ufw allow "${transport_port}/tcp" comment 'Continuum udp2raw obfuscation' || true
		;;
	*)
		ufw allow "${listen_port}/udp" comment 'Continuum WireGuard VPN' || true
		;;
	esac
	local _i
	for _i in 1 2 3 4; do
		ufw --force delete allow in on wg0 >/dev/null 2>&1 || true
	done
	# Leftover from the retired management-via-VPN path.
	ufw delete allow from "${vpn_cidr}" to any port "${mgmt_port}" proto tcp 2>/dev/null || true
	if mpc_auth_vpn_dns_filter_needed "$dns_filter"; then
		ufw allow from "${vpn_cidr}" to any port 53 proto udp comment 'Continuum VPN DNS' || true
		ufw allow from "${vpn_cidr}" to any port 53 proto tcp comment 'Continuum VPN DNS' || true
	else
		ufw delete allow from "${vpn_cidr}" to any port 53 proto udp 2>/dev/null || true
		ufw delete allow from "${vpn_cidr}" to any port 53 proto tcp 2>/dev/null || true
	fi
}

# mpc_auth_vpn_insert_wg0_hooks WG0_CONF POST_UP POST_DOWN
# Removes stray PostUp/PostDown lines and inserts hooks immediately before [Peer],
# or after [Interface] keys when the config has no peers yet (wg-egress at enable time).
mpc_auth_vpn_insert_wg0_hooks() {
	local wg0_conf="$1"
	local post_up="$2"
	local post_down="$3"
	if [[ -z "$wg0_conf" || -z "$post_up" || -z "$post_down" ]]; then
		echo "mpc-auth-vpn-wg0-hooks: wg0 conf path and PostUp/PostDown required" >&2
		return 1
	fi
	if ! command -v python3 >/dev/null 2>&1; then
		echo "mpc-auth-vpn-wg0-hooks: python3 required to insert wg0 hooks" >&2
		return 1
	fi
	export WG0_CONF="$wg0_conf" WG0_POST_UP="$post_up" WG0_POST_DOWN="$post_down"
	python3 - <<'PY'
import os
import sys

path = os.environ["WG0_CONF"]
post_up_cmds = [ln.strip() for ln in os.environ.get("WG0_POST_UP", "").splitlines() if ln.strip()]
post_down_cmds = [ln.strip() for ln in os.environ.get("WG0_POST_DOWN", "").splitlines() if ln.strip()]

with open(path, encoding="utf-8") as f:
    lines = f.readlines()

def is_hook(line: str) -> bool:
    s = line.strip()
    # PreUp/PreDown are never written by this installer. Drop them so a planted
    # startup command cannot survive the next enable.
    return s.startswith(("PostUp", "PostDown", "PreUp", "PreDown"))

def hook_lines():
    out = []
    for cmd in post_up_cmds:
        out.append(f"PostUp = {cmd}\n")
    for cmd in post_down_cmds:
        out.append(f"PostDown = {cmd}\n")
    return out

cleaned = [ln for ln in lines if not is_hook(ln)]
hooks = hook_lines()

out = []
inserted = False
for line in cleaned:
    if not inserted and line.strip() == "[Peer]":
        out.extend(hooks)
        if hooks:
            out.append("\n")
        inserted = True
    out.append(line)

if not inserted:
    if not hooks:
        out = cleaned
    else:
        out = []
        i = 0
        while i < len(cleaned):
            line = cleaned[i]
            out.append(line)
            if line.strip() == "[Interface]":
                i += 1
                while i < len(cleaned):
                    nxt = cleaned[i]
                    if nxt.strip().startswith("["):
                        break
                    out.append(nxt)
                    i += 1
                out.extend(hooks)
                out.append("\n")
                inserted = True
                continue
            i += 1
        if not inserted:
            sys.stderr.write(f"{path}: missing [Interface] section\n")
            sys.exit(1)

with open(path, "w", encoding="utf-8") as f:
    f.writelines(out)
PY
}

# Append INPUT/FORWARD isolation for a VPN iface. DNS is allowed only when the filter needs it.
# post_up_parts / post_down_parts are namerefs via the caller arrays.
mpc_auth_vpn_append_iface_isolation() {
	local iface="$1"
	local vpn_cidr="$2"
	local dns_filter="$3"
	local mgmt_port="${4:-8080}"
	local ip port

	post_up_parts+=("while iptables -D INPUT -i ${iface} -j ACCEPT 2>/dev/null; do :; done || true")
	post_up_parts+=("while iptables -D INPUT -i ${iface} -p tcp -s ${vpn_cidr} --dport ${mgmt_port} -j ACCEPT 2>/dev/null; do :; done || true")
	post_up_parts+=("while iptables -D INPUT -i ${iface} -j DROP 2>/dev/null; do :; done || true")
	post_up_parts+=("iptables -I INPUT -i ${iface} -j DROP")
	post_down_parts+=("iptables -D INPUT -i ${iface} -j DROP || true")

	if mpc_auth_vpn_dns_filter_needed "$dns_filter"; then
		post_up_parts+=("iptables -C INPUT -i ${iface} -p udp -s ${vpn_cidr} --dport 53 -j ACCEPT 2>/dev/null || iptables -I INPUT -i ${iface} -p udp -s ${vpn_cidr} --dport 53 -j ACCEPT")
		post_up_parts+=("iptables -C INPUT -i ${iface} -p tcp -s ${vpn_cidr} --dport 53 -j ACCEPT 2>/dev/null || iptables -I INPUT -i ${iface} -p tcp -s ${vpn_cidr} --dport 53 -j ACCEPT")
		post_down_parts+=("iptables -D INPUT -i ${iface} -p udp -s ${vpn_cidr} --dport 53 -j ACCEPT || true")
		post_down_parts+=("iptables -D INPUT -i ${iface} -p tcp -s ${vpn_cidr} --dport 53 -j ACCEPT || true")
	else
		post_up_parts+=("while iptables -D INPUT -i ${iface} -p udp -s ${vpn_cidr} --dport 53 -j ACCEPT 2>/dev/null; do :; done || true")
		post_up_parts+=("while iptables -D INPUT -i ${iface} -p tcp -s ${vpn_cidr} --dport 53 -j ACCEPT 2>/dev/null; do :; done || true")
	fi

	while read -r port; do
		[[ -z "$port" ]] && continue
		post_up_parts+=("iptables -C INPUT -i ${iface} -p tcp --dport ${port} -j DROP 2>/dev/null || iptables -I INPUT -i ${iface} -p tcp --dport ${port} -j DROP")
		post_down_parts+=("iptables -D INPUT -i ${iface} -p tcp --dport ${port} -j DROP || true")
	done < <(mpc_auth_vpn_node_service_ports)

	while read -r ip; do
		[[ -z "$ip" ]] && continue
		post_up_parts+=("iptables -C FORWARD -i ${iface} -d ${ip} -j DROP 2>/dev/null || iptables -I FORWARD -i ${iface} -d ${ip} -j DROP")
		post_down_parts+=("iptables -D FORWARD -i ${iface} -d ${ip} -j DROP || true")
		while read -r port; do
			[[ -z "$port" ]] && continue
			post_up_parts+=("iptables -C FORWARD -i ${iface} -d ${ip} -p tcp --dport ${port} -j DROP 2>/dev/null || iptables -I FORWARD -i ${iface} -d ${ip} -p tcp --dport ${port} -j DROP")
			post_down_parts+=("iptables -D FORWARD -i ${iface} -d ${ip} -p tcp --dport ${port} -j DROP || true")
		done < <(mpc_auth_vpn_node_service_ports)
	done < <(mpc_auth_vpn_host_public_ipv4s)
}

# mpc_auth_vpn_prepare_wg0_conf WG0_CONF PROFILE LISTEN_PORT [VPN_CIDR] [MGMT_PORT] [OBFUSCATION] [TRANSPORT_PORT] [DNS_FILTER]
# PROFILE is ignored: admin VPN is full tunnel only.
mpc_auth_vpn_prepare_wg0_conf() {
	local wg0_conf="$1"
	local profile="${2:-full}"
	local listen_port="${3:-51820}"
	local vpn_cidr="${4:-10.8.0.0/24}"
	local mgmt_port="${5:-8080}"
	local obfuscation="${6:-${MPC_AUTH_VPN_OBFUSCATION:-none}}"
	local transport_port="${7:-${MPC_AUTH_VPN_TRANSPORT_PORT:-8388}}"
	local dns_filter="${8:-${MPC_AUTH_VPN_DNS_FILTER:-none}}"
	profile="full"

	local -a post_up_parts=()
	local -a post_down_parts=()

	local default_if
	default_if="$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')"
	default_if="${default_if:-eth0}"

	post_up_parts+=("sysctl -w net.ipv4.ip_forward=1")
	post_up_parts+=("iptables -A FORWARD -i wg0 -o ${default_if} -j ACCEPT")
	post_up_parts+=("iptables -A FORWARD -i ${default_if} -o wg0 -m state --state RELATED,ESTABLISHED -j ACCEPT")
	post_up_parts+=("iptables -t nat -A POSTROUTING -s ${vpn_cidr} -o ${default_if} -j MASQUERADE")
	post_down_parts+=("iptables -D FORWARD -i wg0 -o ${default_if} -j ACCEPT || true")
	post_down_parts+=("iptables -D FORWARD -i ${default_if} -o wg0 -m state --state RELATED,ESTABLISHED -j ACCEPT || true")
	post_down_parts+=("iptables -t nat -D POSTROUTING -s ${vpn_cidr} -o ${default_if} -j MASQUERADE || true")
	if mpc_auth_vpn_ufw_active; then
		post_up_parts+=("ufw route allow in on wg0 out on ${default_if} || true")
		post_up_parts+=("ufw route allow in on ${default_if} out on wg0 || true")
		post_down_parts+=("ufw route delete allow in on wg0 out on ${default_if} || true")
		post_down_parts+=("ufw route delete allow in on ${default_if} out on wg0 || true")
	fi

	case "$obfuscation" in
	shadowsocks | wg_obfuscator | lwo | udp2raw)
		post_up_parts+=("iptables -I INPUT -p udp --dport ${listen_port} ! -i lo -j DROP")
		post_down_parts+=("iptables -D INPUT -p udp --dport ${listen_port} ! -i lo -j DROP || true")
		;;
	esac

	post_up_parts+=("/usr/local/libexec/mpc-auth/mpc-auth-vpn-dns-filter.sh || true")

	post_up_parts+=("while iptables -D DOCKER-USER -i wg0 -o ${default_if} -j RETURN 2>/dev/null; do :; done || true")
	post_up_parts+=("while iptables -D DOCKER-USER -i wg0 -j DROP 2>/dev/null; do :; done || true")
	post_up_parts+=("iptables -I DOCKER-USER -i wg0 -j DROP || true")
	post_up_parts+=("iptables -I DOCKER-USER -i wg0 -o ${default_if} -j RETURN || true")
	post_down_parts+=("iptables -D DOCKER-USER -i wg0 -o ${default_if} -j RETURN || true")
	post_down_parts+=("iptables -D DOCKER-USER -i wg0 -j DROP || true")

	mpc_auth_vpn_append_iface_isolation wg0 "$vpn_cidr" "$dns_filter" "$mgmt_port"

	if mpc_auth_vpn_ufw_active; then
		mpc_auth_vpn_apply_ufw_rules "$listen_port" "$vpn_cidr" "$mgmt_port" "$obfuscation" "$transport_port" "$dns_filter"
		case "$obfuscation" in
		shadowsocks | wg_obfuscator | lwo | udp2raw)
			;;
		*)
			post_up_parts+=("iptables -C INPUT -p udp --dport ${listen_port} -j ACCEPT 2>/dev/null || iptables -I INPUT -p udp --dport ${listen_port} -j ACCEPT")
			post_down_parts+=("iptables -D INPUT -p udp --dport ${listen_port} -j ACCEPT || true")
			;;
		esac
	fi

	if [[ ${#post_up_parts[@]} -eq 0 ]]; then
		return 0
	fi

	local post_up post_down
	post_up="$(printf '%s\n' "${post_up_parts[@]}")"
	post_down="$(printf '%s\n' "${post_down_parts[@]}")"
	mpc_auth_vpn_insert_wg0_hooks "$wg0_conf" "$post_up" "$post_down"
}
