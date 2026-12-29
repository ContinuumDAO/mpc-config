#!/usr/bin/env bash
# Install mpc-auth Docker systemd units and helpers (Ubuntu / Debian / any systemd OS).
#
# Unit files belong in /etc/systemd/system/ — not bare /etc/systemd/ (that directory holds
# system.conf snippets and journal.conf; packaged units override from /usr/lib/systemd/system/).
#
# Usage: sudo ./install-mpc-auth-docker-systemd.sh
#        sudo ./install-mpc-auth-docker-systemd.sh --no-env       # scripts + units only (keep /etc/default)
#        sudo ./install-mpc-auth-docker-systemd.sh --no-env-backup # overwrite ENV without copying .bak first
#

set -euo pipefail

INSTALL_ENV=true
SKIP_ENV_BACKUP=false

usage() {
	echo "usage: sudo $0 [--no-env] [--no-env-backup]" >&2
	exit 2
}

while [[ $# -gt 0 ]]; do
	case "$1" in
	--no-env) INSTALL_ENV=false ;;
	--no-env-backup) SKIP_ENV_BACKUP=true ;;
	-h | --help) usage ;;
	*) usage ;;
	esac
	shift
done

if [[ "${EUID:-}" -ne 0 ]]; then
	echo "error: run as root (sudo)" >&2
	exit 1
fi

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/.." && pwd)"
# shellcheck source=../scripts/lib/ensure-vpn-host-packages.sh
. "${REPO_ROOT}/scripts/lib/ensure-vpn-host-packages.sh"
# shellcheck source=../scripts/lib/ensure-shadowsocks-host-packages.sh
. "${REPO_ROOT}/scripts/lib/ensure-shadowsocks-host-packages.sh"
# shellcheck source=../scripts/lib/ensure-wg-obfuscator-host-packages.sh
. "${REPO_ROOT}/scripts/lib/ensure-wg-obfuscator-host-packages.sh"
# shellcheck source=../scripts/lib/ensure-udp2raw-host-packages.sh
. "${REPO_ROOT}/scripts/lib/ensure-udp2raw-host-packages.sh"
# shellcheck source=../scripts/lib/ensure-lwo-host-packages.sh
. "${REPO_ROOT}/scripts/lib/ensure-lwo-host-packages.sh"
# shellcheck source=../scripts/lib/write-vpn-host-obfuscation-capabilities.sh
. "${REPO_ROOT}/scripts/lib/write-vpn-host-obfuscation-capabilities.sh"
# shellcheck source=../scripts/lib/ensure-vpn-dns-filter-packages.sh
. "${REPO_ROOT}/scripts/lib/ensure-vpn-dns-filter-packages.sh"
# shellcheck source=../scripts/lib/write-vpn-host-dns-filter-capabilities.sh
. "${REPO_ROOT}/scripts/lib/write-vpn-host-dns-filter-capabilities.sh"
LIBEXEC="/usr/local/libexec/mpc-auth"
UNIT_DIR="/etc/systemd/system"
DEFAULT_ENV="/etc/default/mpc-auth-docker"

mkdir -p "$LIBEXEC"

install -m 0755 \
	"$HERE/mpc-auth-docker-restart.sh" \
	"$HERE/mpc-auth-docker-update.sh" \
	"$HERE/mpc-auth-apply-pending-update.sh" \
	"$HERE/mpc-auth-apply-pending-reboot.sh" \
	"$HERE/mpc-auth-apply-pending-vpn.sh" \
	"$HERE/mpc-auth-apply-pending-ssh-access.sh" \
	"$HERE/mpc-auth-ssh-access-apply.sh" \
	"$HERE/mpc-auth-sshd-hardening.sh" \
	"$HERE/mpc-auth-vpn-enable.sh" \
	"$HERE/mpc-auth-vpn-disable.sh" \
	"$HERE/mpc-auth-apply-pending-vpn-egress.sh" \
	"$HERE/mpc-auth-vpn-egress-enable.sh" \
	"$HERE/mpc-auth-vpn-egress-disable.sh" \
	"$HERE/mpc-auth-vpn-dns-filter.sh" \
	"$HERE/mpc-auth-apply-pending-telegram-ngrok.sh" \
	"$HERE/mpc-auth-apply-pending-bitcoin-core.sh" \
	"$HERE/mpc-auth-apply-pending-mqtt-rotate.sh" \
	"$HERE/mpc-auth-telegram-ngrok-enable.sh" \
	"$HERE/mpc-auth-telegram-ngrok-disable.sh" \
	"$HERE/mpc-auth-apply-agent-llm-config.sh" \
	"$HERE/mpc-auth-sync-compose-role.sh" \
	"${REPO_ROOT}/scripts/lib/mpc-auth-vpn-mgmt-proxy.py" \
	"${REPO_ROOT}/scripts/lib/mpc-auth-vpn-wg0-hooks.sh" \
	"${REPO_ROOT}/scripts/lib/mpc-auth-vpn-ss-hooks.sh" \
	"${REPO_ROOT}/scripts/lib/mpc-auth-vpn-wg-obfuscator-hooks.sh" \
	"${REPO_ROOT}/scripts/lib/mpc-auth-vpn-lwo-hooks.sh" \
	"${REPO_ROOT}/scripts/lib/mpc-auth-vpn-udp2raw-hooks.sh" \
	"${REPO_ROOT}/scripts/lib/mpc-auth-vpn-obfuscation-hooks.sh" \
	"${REPO_ROOT}/scripts/lib/mpc-auth-vpn-wg-egress-hooks.sh" \
	"${REPO_ROOT}/scripts/lib/mpc-auth-vpn-wg-obfuscator-egress-hooks.sh" \
	"${REPO_ROOT}/scripts/lib/mpc-auth-vpn-udp2raw-egress-hooks.sh" \
	"${REPO_ROOT}/scripts/lib/mpc-auth-udp2raw-run.sh" \
	"${REPO_ROOT}/scripts/lib/mpc-auth-udp2raw-egress-run.sh" \
	"${REPO_ROOT}/scripts/lib/mpc-auth-ddos-guard.sh" \
	"$LIBEXEC/"

if [[ "$INSTALL_ENV" == true ]]; then
	if [[ -f "$DEFAULT_ENV" && "$SKIP_ENV_BACKUP" != true ]]; then
		cp -a "$DEFAULT_ENV" "${DEFAULT_ENV}.bak.$(date +%Y%m%d%H%M%S)"
		echo "Backed up existing $DEFAULT_ENV"
	fi
	install -m 0644 "$HERE/mpc-auth-docker.env" "$DEFAULT_ENV"
	# Default compose project root = parent of systemd/ (this mpc-config checkout).
	COMPOSE_ROOT="$(cd "$HERE/.." && pwd)"
	if [[ -f "${COMPOSE_ROOT}/docker-compose.yml" || -f "${COMPOSE_ROOT}/docker-compose.client.yml" || -f "${COMPOSE_ROOT}/docker-compose.relay.yml" ]]; then
		sed -i "s|^MPC_AUTH_COMPOSE_WORKDIR=.*|MPC_AUTH_COMPOSE_WORKDIR=${COMPOSE_ROOT}|" "$DEFAULT_ENV"
		echo "Set MPC_AUTH_COMPOSE_WORKDIR=${COMPOSE_ROOT} in $DEFAULT_ENV"
	else
		echo "WARNING: no docker-compose.yml next to ${COMPOSE_ROOT} — set MPC_AUTH_COMPOSE_WORKDIR in $DEFAULT_ENV before POST /updateMpcAuth." >&2
	fi
	echo "Installed $DEFAULT_ENV"
fi

install -m 0644 \
	"$HERE/mpc-auth-docker-restart.service" \
	"$HERE/mpc-auth-docker-update@.service" \
	"$HERE/mpc-auth-docker-pending-update.path" \
	"$HERE/mpc-auth-docker-pending-update.service" \
	"$HERE/mpc-auth-docker-pending-reboot.path" \
	"$HERE/mpc-auth-docker-pending-reboot.service" \
	"$HERE/mpc-auth-vpn-pending.path" \
	"$HERE/mpc-auth-vpn-pending.service" \
	"$HERE/mpc-auth-ssh-access-pending.path" \
	"$HERE/mpc-auth-ssh-access-pending.service" \
	"$HERE/mpc-auth-ssh-access-refresh.service" \
	"$HERE/mpc-auth-ssh-access-refresh.timer" \
	"$HERE/mpc-auth-bitcoin-core-pending.path" \
	"$HERE/mpc-auth-bitcoin-core-pending.service" \
	"$HERE/mpc-auth-mqtt-rotate-pending.path" \
	"$HERE/mpc-auth-mqtt-rotate-pending.service" \
	"$HERE/mpc-auth-wireguard-wg0.service" \
	"$HERE/mpc-auth-vpn-mgmt-proxy.service" \
	"$HERE/mpc-auth-shadowsocks.service" \
	"$HERE/mpc-auth-wg-obfuscator.service" \
	"$HERE/mpc-auth-udp2raw.service" \
	"$HERE/mpc-auth-lwo.service" \
	"$HERE/mpc-auth-vpn-egress-pending.path" \
	"$HERE/mpc-auth-vpn-egress-pending.service" \
	"$HERE/mpc-auth-wireguard-wg-egress.service" \
	"$HERE/mpc-auth-shadowsocks-egress.service" \
	"$HERE/mpc-auth-wg-obfuscator-egress.service" \
	"$HERE/mpc-auth-udp2raw-egress.service" \
	"$HERE/mpc-auth-blocky.service" \
	"$HERE/mpc-auth-dnsmasq.service" \
	"$HERE/mpc-auth-vpn-dns-blocklist.service" \
	"$HERE/mpc-auth-vpn-dns-blocklist.timer" \
	"$HERE/mpc-auth-telegram-ngrok-pending.path" \
	"$HERE/mpc-auth-telegram-ngrok-pending.service" \
	"$HERE/mpc-auth-agent-llm-config.path" \
	"$HERE/mpc-auth-agent-llm-config.service" \
	"$HERE/mpc-auth-ddos-guard.service" \
	"$UNIT_DIR/"

mkdir -p /var/lib/mpc-auth-docker/applied
chmod 0755 /var/lib/mpc-auth-docker /var/lib/mpc-auth-docker/applied || true

systemctl daemon-reload

_mpc_auth_auto_update_ready() {
	local w explicit
	if [[ ! -r "$DEFAULT_ENV" ]]; then
		return 1
	fi
	# shellcheck source=/dev/null
	. "$DEFAULT_ENV"
	w="${MPC_AUTH_COMPOSE_WORKDIR:-${MPC_AUTH_COMPOSE_DIR:-}}"
	w="${w#"${w%%[![:space:]]*}"}"
	w="${w%"${w##*[![:space:]]}"}"
	explicit="${MPC_AUTH_POST_UPDATE_CMD:-}"
	explicit="${explicit#"${explicit%%[![:space:]]*}"}"
	explicit="${explicit%"${explicit##*[![:space:]]}"}"
	[[ -n "$explicit" ]] && return 0
	[[ -n "$w" && -d "$w" ]] && return 0
	return 1
}

if _mpc_auth_auto_update_ready; then
	systemctl enable mpc-auth-docker-pending-update.path
	systemctl restart mpc-auth-docker-pending-update.path || systemctl start mpc-auth-docker-pending-update.path
else
	echo "WARNING: MPC_AUTH_COMPOSE_WORKDIR unset or missing — NOT enabling mpc-auth-docker-pending-update.path." >&2
	echo "  Set MPC_AUTH_COMPOSE_WORKDIR in $DEFAULT_ENV (or MPC_AUTH_POST_UPDATE_CMD), then:" >&2
	echo "  sudo systemctl enable --now mpc-auth-docker-pending-update.path" >&2
fi

systemctl enable mpc-auth-docker-pending-reboot.path
systemctl restart mpc-auth-docker-pending-reboot.path || systemctl start mpc-auth-docker-pending-reboot.path

systemctl enable mpc-auth-agent-llm-config.path
systemctl restart mpc-auth-agent-llm-config.path || systemctl start mpc-auth-agent-llm-config.path

if ! ensure_vpn_host_packages; then
	echo "WARNING: VPN host packages (wireguard, socat, iproute2) not installed — POST /vpn/setEnabled will fail until they are." >&2
	echo "  On Debian/Ubuntu: sudo apt install -y wireguard socat iproute2" >&2
fi

if ! ensure_shadowsocks_host_packages; then
	echo "WARNING: shadowsocks-rust (ssserver) not installed — VPN Shadowsocks obfuscation unavailable until installed." >&2
	echo "  On Debian/Ubuntu: sudo apt install -y shadowsocks-rust (or re-run install with optional package helper)" >&2
fi

if ! ensure_wg_obfuscator_host_packages; then
	echo "WARNING: wg-obfuscator not installed — VPN wg_obfuscator obfuscation unavailable until installed." >&2
fi

if ! ensure_udp2raw_host_packages; then
	echo "WARNING: udp2raw not installed — VPN udp2raw obfuscation unavailable until installed." >&2
fi

if ! ensure_lwo_host_packages; then
	echo "WARNING: continuum-lwo not installed — VPN lwo obfuscation unavailable until installed." >&2
fi

write_vpn_host_obfuscation_capabilities /var/lib/mpc-auth-docker || true

if ! ensure_vpn_dns_filter_packages; then
	echo "WARNING: blocky or dnsmasq missing — VPN DNS ad blocking unavailable until installed." >&2
fi
write_vpn_host_dns_filter_capabilities /var/lib/mpc-auth-docker || true

systemctl enable mpc-auth-vpn-dns-blocklist.timer
systemctl restart mpc-auth-vpn-dns-blocklist.timer || systemctl start mpc-auth-vpn-dns-blocklist.timer || true

systemctl enable mpc-auth-vpn-pending.path
systemctl restart mpc-auth-vpn-pending.path || systemctl start mpc-auth-vpn-pending.path

systemctl enable mpc-auth-ssh-access-pending.path
systemctl restart mpc-auth-ssh-access-pending.path || systemctl start mpc-auth-ssh-access-pending.path
systemctl enable mpc-auth-ssh-access-refresh.timer
systemctl restart mpc-auth-ssh-access-refresh.timer || systemctl start mpc-auth-ssh-access-refresh.timer || true
if [[ -x /usr/local/libexec/mpc-auth/mpc-auth-sshd-hardening.sh ]]; then
	/usr/local/libexec/mpc-auth/mpc-auth-sshd-hardening.sh || echo "WARNING: SSH hardening drop-in was not applied." >&2
fi
if [[ -x /usr/local/libexec/mpc-auth/mpc-auth-ssh-access-apply.sh ]]; then
	/usr/local/libexec/mpc-auth/mpc-auth-ssh-access-apply.sh --refresh || true
fi

systemctl enable mpc-auth-vpn-egress-pending.path
systemctl restart mpc-auth-vpn-egress-pending.path || systemctl start mpc-auth-vpn-egress-pending.path

systemctl enable mpc-auth-telegram-ngrok-pending.path
systemctl restart mpc-auth-telegram-ngrok-pending.path || systemctl start mpc-auth-telegram-ngrok-pending.path

systemctl enable mpc-auth-bitcoin-core-pending.path
systemctl restart mpc-auth-bitcoin-core-pending.path || systemctl start mpc-auth-bitcoin-core-pending.path

systemctl enable mpc-auth-mqtt-rotate-pending.path
systemctl restart mpc-auth-mqtt-rotate-pending.path || systemctl start mpc-auth-mqtt-rotate-pending.path

# Re-applies MPC-GUARD after every Docker start. Exit 2 (firewalld) is success for the unit.
systemctl enable mpc-auth-ddos-guard.service
systemctl start mpc-auth-ddos-guard.service || echo "WARNING: mpc-auth-ddos-guard did not apply yet (configs.yaml or iptables). It runs again when Docker starts." >&2

echo
echo "Installed:"
echo "  $LIBEXEC/mpc-auth-docker-{restart,update}.sh + mpc-auth-apply-pending-{update,reboot}.sh"
[[ "$INSTALL_ENV" == true ]] && echo "  $DEFAULT_ENV"
echo "  $UNIT_DIR/mpc-auth-docker-restart.service"
echo "  $UNIT_DIR/mpc-auth-docker-update@.service"
echo "  $UNIT_DIR/mpc-auth-docker-pending-update.{path,service} (auto image update — bind-mount /var/lib/mpc-auth-docker in compose)"
echo "  $UNIT_DIR/mpc-auth-docker-pending-reboot.{path,service} (POST mpc-auth /reboot — host reboot)"
echo "  $UNIT_DIR/mpc-auth-agent-llm-config.{path,service} (agent LLM config stamp — optional restart)"
echo "  $LIBEXEC/mpc-auth-apply-agent-llm-config.sh"
echo "  $LIBEXEC/mpc-auth-apply-pending-update.sh"
echo "  $LIBEXEC/mpc-auth-apply-pending-reboot.sh"
echo "  $LIBEXEC/mpc-auth-sync-compose-role.sh (relay/client docker-compose.yml sync before restart)"
echo "  $LIBEXEC/mpc-auth-apply-pending-vpn.sh + mpc-auth-vpn-{enable,disable}.sh (POST /vpn/setEnabled — WireGuard VPN)"
echo "  $LIBEXEC/mpc-auth-vpn-dns-filter.sh + mpc-auth-{blocky,dnsmasq}.service (POST /vpn/setDnsFilter)"
echo "  $LIBEXEC/mpc-auth-apply-pending-vpn-egress.sh + mpc-auth-vpn-egress-{enable,disable}.sh (POST /vpn/egress/setSharing — wg-egress)"
echo "  $UNIT_DIR/mpc-auth-vpn-pending.{path,service} (bind-mount /var/lib/mpc-auth-docker in compose)"
echo "  $UNIT_DIR/mpc-auth-vpn-egress-pending.{path,service} (peer egress VPN)"
echo "  $LIBEXEC/mpc-auth-apply-pending-telegram-ngrok.sh + mpc-auth-telegram-ngrok-{enable,disable}.sh (POST /telegramNgrok/setEnabled — ngrok sidecar)"
echo "  $UNIT_DIR/mpc-auth-telegram-ngrok-pending.{path,service} (Telegram webhook tunnel)"
echo "  $UNIT_DIR/mpc-auth-wireguard-wg0.service + mpc-auth-vpn-mgmt-proxy.service + mpc-auth-shadowsocks.service + mpc-auth-wg-obfuscator.service + mpc-auth-udp2raw.service + mpc-auth-lwo.service"
echo "  $UNIT_DIR/mpc-auth-ddos-guard.service (DOCKER-USER connection caps; re-applied when Docker starts)"
echo "  $UNIT_DIR/mpc-auth-wireguard-wg-egress.service + mpc-auth-shadowsocks-egress.service + mpc-auth-wg-obfuscator-egress.service + mpc-auth-udp2raw-egress.service"
echo "  ${HERE}/write-vpn-host-obfuscation-capabilities.sh (refresh vpn-host-obfuscation.json after obfuscation binary install)"
echo
echo "Run: sudo systemctl start mpc-auth-docker-restart.service"
echo "(Optional automation) mpc-auth-docker-pending-update.path watches /var/lib/mpc-auth-docker/pending-update.json — bind-mount that dir in compose."
echo "(Optional) mpc-auth-docker-pending-reboot.path watches pending-reboot.json after POST /reboot (same bind mount; set MPC_AUTH_PENDING_REBOOT_FILE in compose)."
