#!/usr/bin/env bash
# Disable WireGuard admin VPN on the Docker host after mpc-auth POST /vpn/setEnabled.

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

_lib mpc-auth-vpn-ss-hooks.sh
_lib mpc-auth-vpn-wg-obfuscator-hooks.sh
_lib mpc-auth-vpn-lwo-hooks.sh
_lib mpc-auth-vpn-udp2raw-hooks.sh
_lib mpc-auth-vpn-obfuscation-hooks.sh

WG_HOST_DIR="${MPC_AUTH_WIREGUARD_HOST_DIR:-/etc/wireguard}"
STATE_FILE="${MPC_AUTH_VPN_STATE_FILE:-/var/lib/mpc-auth-docker/vpn-state.json}"
LISTEN_PORT="${MPC_AUTH_WIREGUARD_LISTEN_PORT:-51820}"
VPN_CIDR="${MPC_AUTH_WIREGUARD_VPN_CIDR:-10.8.0.0/24}"
MGMT_PORT="${MPC_AUTH_VPN_MGMT_PORT:-8080}"
SS_PORT="${MPC_AUTH_SHADOWSOCKS_LISTEN_PORT:-8388}"
WO_PORT="${MPC_AUTH_WG_OBFUSCATOR_LISTEN_PORT:-51822}"
LWO_PORT="${MPC_AUTH_LWO_LISTEN_PORT:-51824}"
U2_PORT="${MPC_AUTH_UDP2RAW_LISTEN_PORT:-443}"

if [[ -f "$STATE_FILE" ]] && command -v python3 >/dev/null 2>&1; then
	eval "$(python3 - "$STATE_FILE" <<'PY'
import json, os, shlex, sys
path = sys.argv[1]
try:
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
except (OSError, json.JSONDecodeError, ValueError):
    raise SystemExit(0)
print(f"export SS_PORT={shlex.quote(str(int(d.get('shadowsocksListenPort', 8388))))}")
print(f"export WO_PORT={shlex.quote(str(int(d.get('wgObfuscatorListenPort', 51822))))}")
print(f"export LWO_PORT={shlex.quote(str(int(d.get('lwoListenPort', 51824))))}")
print(f"export U2_PORT={shlex.quote(str(int(d.get('udp2rawListenPort', 443))))}")
PY
)" || true
fi

if declare -F mpc_auth_vpn_stop_obfuscation_systemd >/dev/null 2>&1; then
	mpc_auth_vpn_stop_obfuscation_systemd
fi

if command -v systemctl >/dev/null 2>&1; then
	systemctl stop mpc-auth-vpn-mgmt-proxy.service 2>/dev/null || true
	systemctl disable mpc-auth-vpn-mgmt-proxy.service 2>/dev/null || true
	systemctl stop mpc-auth-wireguard-wg0.service 2>/dev/null || true
	systemctl disable mpc-auth-wireguard-wg0.service 2>/dev/null || true
elif command -v wg-quick >/dev/null 2>&1 && [[ -f "${WG_HOST_DIR}/wg0.conf" ]]; then
	wg-quick down wg0 2>/dev/null || true
fi

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
	ufw delete allow "${LISTEN_PORT}/udp" 2>/dev/null || true
	ufw delete allow "${SS_PORT}/tcp" 2>/dev/null || true
	ufw delete allow "${SS_PORT}/udp" 2>/dev/null || true
	ufw delete allow "${WO_PORT}/udp" 2>/dev/null || true
	ufw delete allow "${LWO_PORT}/udp" 2>/dev/null || true
	ufw delete allow "${U2_PORT}/tcp" 2>/dev/null || true
	ufw --force delete allow in on wg0 >/dev/null 2>&1 || true
	# Clean leftover management-from-VPN allow from older installs, plus DNS.
	ufw delete allow from "${VPN_CIDR}" to any port "${MGMT_PORT}" proto tcp 2>/dev/null || true
	ufw delete allow from "${VPN_CIDR}" to any port 53 proto udp 2>/dev/null || true
	ufw delete allow from "${VPN_CIDR}" to any port 53 proto tcp 2>/dev/null || true
	default_if="$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')"
	default_if="${default_if:-eth0}"
	ufw delete route allow in on wg0 out on "${default_if}" 2>/dev/null || true
	ufw delete route allow in on "${default_if}" out on wg0 2>/dev/null || true
fi

mkdir -p "$(dirname "$STATE_FILE")"
export STATE_FILE LISTEN_PORT
python3 - <<'PY'
import json, datetime, os
path = os.environ["STATE_FILE"]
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
    "profile": "",
    "obfuscation": "none",
    "listenPort": int(os.environ.get("LISTEN_PORT", "51820")),
    "directWireGuardBlocked": False,
    "dnsFilter": dns_filter,
    "updatedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
with open(path + ".tmp", "w") as f:
    json.dump(payload, f)
os.rename(path + ".tmp", path)
PY

if [[ -x "${HERE}/mpc-auth-vpn-dns-filter.sh" ]]; then
	"${HERE}/mpc-auth-vpn-dns-filter.sh" || true
fi

echo "mpc-auth-vpn-disable: WireGuard VPN disabled"
