#!/usr/bin/env bash
# Consume pending-mqtt-rotate.json written by POST /rotateRelayMqttKey.
# Restarts Mosquitto so it loads the new broker certificate, then restarts mpc-auth.

set -euo pipefail

if [[ -n "${MPC_AUTH_WSL_ENV_FILE:-}" && -r "${MPC_AUTH_WSL_ENV_FILE}" ]]; then
	# shellcheck source=/dev/null
	. "${MPC_AUTH_WSL_ENV_FILE}"
elif [[ -n "${MPC_AUTH_MACOS_ENV_FILE:-}" && -r "${MPC_AUTH_MACOS_ENV_FILE}" ]]; then
	# shellcheck source=/dev/null
	. "${MPC_AUTH_MACOS_ENV_FILE}"
elif [[ -r /etc/default/mpc-auth-docker ]]; then
	# shellcheck source=/dev/null
	. /etc/default/mpc-auth-docker
fi

PENDING_FILE="${MPC_AUTH_MQTT_ROTATE_PENDING_FILE:-/var/lib/mpc-auth-docker/pending-mqtt-rotate.json}"
DONE_DIR="$(dirname "$PENDING_FILE")/applied"
PROCESSING="${PENDING_FILE}.processing"
WORKDIR="${MPC_AUTH_COMPOSE_WORKDIR:-}"

mkdir -p "$DONE_DIR"

if [[ ! -f "$PENDING_FILE" ]]; then
	exit 0
fi

if ! mv "$PENDING_FILE" "$PROCESSING"; then
	echo "mpc-auth-apply-pending-mqtt-rotate: failed to claim ${PENDING_FILE}" >&2
	exit 1
fi

stamp() { date +%Y%m%d%H%M%S; }

if [[ -z "$WORKDIR" || ! -d "$WORKDIR" ]]; then
	echo "mpc-auth-apply-pending-mqtt-rotate: MPC_AUTH_COMPOSE_WORKDIR is not set" >&2
	mv -f "$PROCESSING" "${DONE_DIR}/failed-$(stamp).json" || true
	exit 1
fi

compose() {
	if docker compose version >/dev/null 2>&1; then
		docker compose "$@"
	else
		docker-compose "$@"
	fi
}

cd "$WORKDIR"
if [[ -f docker-compose.yml ]] && grep -qE '^[[:space:]]*mosquitto:' docker-compose.yml; then
	compose restart mosquitto
fi
compose restart app

if [[ "$(id -u)" -eq 0 && -d "$WORKDIR/mosquitto/config" ]]; then
	owner="$(stat -c '%U' "$WORKDIR" 2>/dev/null || true)"
	if [[ -n "$owner" && "$owner" != "root" && "$owner" != "UNKNOWN" ]]; then
		uid="$(id -u "$owner" 2>/dev/null || true)"
		gid="$(id -g "$owner" 2>/dev/null || true)"
		if [[ -n "$uid" && -n "$gid" ]]; then
			chown "$uid:$gid" "$WORKDIR/mosquitto/config" 2>/dev/null || true
			for tracked in mosquitto.conf mosquitto.conf.no-tls; do
				if [[ -e "$WORKDIR/mosquitto/config/$tracked" ]]; then
					chown "$uid:$gid" "$WORKDIR/mosquitto/config/$tracked" 2>/dev/null || true
				fi
			done
		fi
	fi
fi

mv -f "$PROCESSING" "${DONE_DIR}/ok-$(stamp).json"
exit 0
