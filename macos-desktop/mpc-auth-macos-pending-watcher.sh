#!/usr/bin/env bash
# Long-running macOS host watcher: pending-update.json + pending-vpn.json + pending-telegram-ngrok.json
# (Docker Desktop; no launchd path units).

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=_lib.sh
. "${HERE}/_lib.sh"

POLL_SECS="${CONTINUUM_WATCHER_POLL_SECS:-2}"
pending="$(macos_desktop_pending_file)"
vpn_pending="$(macos_desktop_vpn_pending_file)"
ngrok_pending="$(macos_desktop_telegram_ngrok_pending_file)"
bitcoin_pending="$(macos_desktop_bitcoin_core_pending_file)"
ssh_pending="$(macos_desktop_ssh_access_pending_file)"
mqtt_rotate_pending="$(macos_desktop_mqtt_rotate_pending_file)"
pending_dir="$(dirname "$pending")"
logfile="$(macos_desktop_logfile)"

macos_desktop_sudo mkdir -p "$pending_dir" "${pending_dir}/applied"

log() {
	printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" | tee -a "$logfile" >&2
}

apply_vpn_once() {
	if [[ ! -f "$vpn_pending" ]]; then
		return 0
	fi
	log "pending VPN change detected — applying via mpc-auth-apply-pending-vpn.sh"
	if macos_desktop_apply_pending_vpn; then
		log "VPN apply finished OK"
	else
		log "VPN apply failed (see above)"
	fi
}

apply_telegram_ngrok_once() {
	if [[ ! -f "$ngrok_pending" ]]; then
		return 0
	fi
	log "pending Telegram ngrok change detected — applying via mpc-auth-apply-pending-telegram-ngrok.sh"
	if macos_desktop_apply_pending_telegram_ngrok; then
		log "Telegram ngrok apply finished OK"
	else
		log "Telegram ngrok apply failed (see above)"
	fi
}

apply_once() {
	if [[ ! -f "$pending" ]]; then
		return 0
	fi
	log "pending update detected — applying via mpc-auth-apply-pending-update.sh"
	if macos_desktop_apply_pending; then
		log "apply finished OK"
	else
		log "apply failed (see above)"
	fi
}

apply_bitcoin_core_once() {
	if [[ ! -f "$bitcoin_pending" ]]; then
		return 0
	fi
	log "pending Bitcoin Core change detected — applying via mpc-auth-apply-pending-bitcoin-core.sh"
	if macos_desktop_apply_pending_bitcoin_core; then
		log "Bitcoin Core apply finished OK"
	else
		log "Bitcoin Core apply failed (see above)"
	fi
}

apply_ssh_access_once() {
	if [[ ! -f "$ssh_pending" ]]; then
		return 0
	fi
	log "pending SSH allowlist change detected — applying via mpc-auth-apply-pending-ssh-access.sh"
	if macos_desktop_apply_pending_ssh_access; then
		log "SSH allowlist apply finished OK"
	else
		log "SSH allowlist apply failed (see above)"
	fi
}

apply_mqtt_rotate_once() {
	if [[ ! -f "$mqtt_rotate_pending" ]]; then
		return 0
	fi
	log "pending MQTT key rotation detected — applying via mpc-auth-apply-pending-mqtt-rotate.sh"
	if macos_desktop_apply_pending_mqtt_rotate; then
		log "MQTT key rotation apply finished OK"
	else
		log "MQTT key rotation apply failed (see above)"
	fi
}

log "Continuum mpc-auth macOS pending watcher started (poll=${POLL_SECS}s, update=${pending}, vpn=${vpn_pending}, telegram-ngrok=${ngrok_pending}, bitcoin-core=${bitcoin_pending})"

if command -v fswatch >/dev/null 2>&1; then
	log "using fswatch on ${pending_dir}"
	while true; do
		fswatch -1 -r "$pending_dir" >/dev/null 2>&1 || sleep "$POLL_SECS"
		apply_once
		apply_vpn_once
		apply_telegram_ngrok_once
		apply_bitcoin_core_once
		apply_ssh_access_once
		apply_mqtt_rotate_once
	done
else
	log "fswatch not found — polling every ${POLL_SECS}s (optional: brew install fswatch)"
	while true; do
		apply_once
		apply_vpn_once
		apply_telegram_ngrok_once
		apply_bitcoin_core_once
		apply_ssh_access_once
		apply_mqtt_rotate_once
		sleep "$POLL_SECS"
	done
fi
