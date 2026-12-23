#!/usr/bin/env bash
# Disable WireGuard peer egress VPN (wg-egress).

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_lib() {
	local name="$1"
	if [[ -f "${HERE}/${name}" ]]; then
		# shellcheck source=/dev/null
		. "${HERE}/${name}"
	elif [[ -f "${HERE}/../scripts/lib/${name}" ]]; then
		# shellcheck source=/dev/null
		. "${HERE}/../scripts/lib/${name}"
	fi
}

_lib mpc-auth-vpn-obfuscation-hooks.sh
_lib mpc-auth-vpn-wg-obfuscator-egress-hooks.sh
_lib mpc-auth-vpn-udp2raw-egress-hooks.sh

STATE_FILE="${MPC_AUTH_VPN_EGRESS_STATE_FILE:-/var/lib/mpc-auth-docker/vpn-egress-state.json}"
LISTEN_PORT="${MPC_AUTH_WIREGUARD_EGRESS_LISTEN_PORT:-51830}"
VPN_CIDR="${MPC_AUTH_WIREGUARD_EGRESS_VPN_CIDR:-10.9.0.0/24}"
SS_PORT="${MPC_AUTH_SHADOWSOCKS_EGRESS_LISTEN_PORT:-8390}"
WO_PORT="${MPC_AUTH_WG_OBFUSCATOR_EGRESS_LISTEN_PORT:-51832}"
U2_PORT="${MPC_AUTH_UDP2RAW_EGRESS_LISTEN_PORT:-8443}"

if declare -F mpc_auth_vpn_stop_obfuscation_egress_systemd >/dev/null 2>&1; then
	mpc_auth_vpn_stop_obfuscation_egress_systemd
fi

systemctl stop mpc-auth-wireguard-wg-egress.service 2>/dev/null || true
systemctl disable mpc-auth-wireguard-wg-egress.service 2>/dev/null || true

if command -v wg-quick >/dev/null 2>&1; then
	wg-quick down wg-egress 2>/dev/null || true
fi

if command -v tc >/dev/null 2>&1; then
	tc qdisc del dev wg-egress root 2>/dev/null || true
fi

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
	ufw delete allow "${LISTEN_PORT}/udp" 2>/dev/null || true
	ufw delete allow "${SS_PORT}/tcp" 2>/dev/null || true
	ufw delete allow "${SS_PORT}/udp" 2>/dev/null || true
	ufw delete allow "${WO_PORT}/udp" 2>/dev/null || true
	ufw delete allow "${U2_PORT}/tcp" 2>/dev/null || true
	ufw --force delete allow in on wg-egress >/dev/null 2>&1 || true
	ufw delete allow from "${VPN_CIDR}" to any port 53 proto udp 2>/dev/null || true
	ufw delete allow from "${VPN_CIDR}" to any port 53 proto tcp 2>/dev/null || true
	default_if="$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')"
	default_if="${default_if:-eth0}"
	ufw delete route allow in on wg-egress out on "${default_if}" 2>/dev/null || true
	ufw delete route allow in on "${default_if}" out on wg-egress 2>/dev/null || true
fi

mkdir -p "$(dirname "$STATE_FILE")"
export STATE_FILE
python3 - <<'PY'
import json, datetime, os
path = os.environ.get("STATE_FILE", "/var/lib/mpc-auth-docker/vpn-egress-state.json")
existing = {}
if os.path.exists(path):
    try:
        with open(path, encoding="utf-8") as f:
            existing = json.load(f)
    except (OSError, json.JSONDecodeError):
        existing = {}
dns_filter = str(existing.get("dnsFilter") or "none").strip().lower()
if dns_filter not in ("none", "blocky", "dnsmasq"):
    dns_filter = "none"
payload = {
    "active": False,
    "sharingEnabled": False,
    "dnsFilter": dns_filter,
    "updatedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
with open(path + ".tmp", "w") as f:
    json.dump(payload, f)
os.rename(path + ".tmp", path)
live_path = os.path.join(os.path.dirname(path), "vpn-egress-live-peers.json")
live = {"updatedAt": payload["updatedAt"], "publicKeys": []}
with open(live_path + ".tmp", "w", encoding="utf-8") as f:
    json.dump(live, f)
os.replace(live_path + ".tmp", live_path)
PY

if [[ -x "${HERE}/mpc-auth-vpn-dns-filter.sh" ]]; then
	"${HERE}/mpc-auth-vpn-dns-filter.sh" || true
fi

echo "mpc-auth-vpn-egress-disable: wg-egress disabled"
