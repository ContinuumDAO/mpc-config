#!/usr/bin/env bash
# Consume pending-ssh-access.json written by POST /ssh/setAccess.

set -euo pipefail

PENDING_FILE="${MPC_AUTH_SSH_ACCESS_PENDING_FILE:-/var/lib/mpc-auth-docker/pending-ssh-access.json}"
LIBEXEC="/usr/local/libexec/mpc-auth"
APPLY_SCRIPT="${LIBEXEC}/mpc-auth-ssh-access-apply.sh"
DONE_DIR="$(dirname "$PENDING_FILE")/applied"
PROCESSING="${PENDING_FILE}.processing"

mkdir -p "$DONE_DIR"

if [[ ! -f "$PENDING_FILE" ]]; then
	exit 0
fi

if ! mv "$PENDING_FILE" "$PROCESSING"; then
	echo "mpc-auth-apply-pending-ssh-access: failed to claim ${PENDING_FILE}" >&2
	exit 1
fi

stamp() { date +%Y%m%d%H%M%S; }

if [[ ! -x "$APPLY_SCRIPT" ]]; then
	echo "mpc-auth-apply-pending-ssh-access: missing ${APPLY_SCRIPT}" >&2
	mv -f "$PROCESSING" "${DONE_DIR}/failed-$(stamp).noscript.json" || true
	exit 1
fi

if "$APPLY_SCRIPT" "$PROCESSING"; then
	mv -f "$PROCESSING" "${DONE_DIR}/ok-$(stamp).json"
	exit 0
fi

echo "mpc-auth-apply-pending-ssh-access: apply failed" >&2
mv -f "$PROCESSING" "${DONE_DIR}/failed-$(stamp).json" || true
exit 1
