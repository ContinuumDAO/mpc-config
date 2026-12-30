#!/usr/bin/env bash
# Continuum SSH limits. Password login stays on until Node page SSH Access turns it off.
# Existing key-only nodes keep that setting.

set -euo pipefail

DROP_IN_DIR="/etc/ssh/sshd_config.d"
DROP_IN="${DROP_IN_DIR}/99-mpc-auth-hardening.conf"
LOGIN_STATE="${MPC_AUTH_SSH_LOGIN_STATE_FILE:-/var/lib/mpc-auth-docker/ssh-login-state.json}"

if [[ ! -d /etc/ssh ]]; then
	echo "mpc-auth-sshd-hardening: sshd is not installed" >&2
	exit 0
fi

key_only=0
if [[ -f "$LOGIN_STATE" ]] && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("keyOnly") else 1)' "$LOGIN_STATE" 2>/dev/null; then
	key_only=1
elif [[ -f "$DROP_IN" ]] && grep -Eq '^[[:space:]]*PasswordAuthentication[[:space:]]+no([[:space:]]|$)' "$DROP_IN"; then
	# Preserve nodes that were already locked to key-only before login state existed.
	key_only=1
	mkdir -p "$(dirname "$LOGIN_STATE")"
	python3 - "$LOGIN_STATE" <<'PY'
import json, os, sys, datetime
path = sys.argv[1]
payload = {
    "keyOnly": True,
    "passwordLogin": False,
    "keys": [],
    "updatedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
tmp = path + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(payload, f)
    f.write("\n")
os.replace(tmp, path)
PY
fi

if [[ "$key_only" == 1 ]]; then
	password_auth=no
	kbd_auth=no
else
	password_auth=yes
	kbd_auth=yes
fi

mkdir -p "$DROP_IN_DIR"
cat >"$DROP_IN" <<EOF
# Continuum node SSH lockdown. Operator attach uses local forwards only.
PasswordAuthentication ${password_auth}
KbdInteractiveAuthentication ${kbd_auth}
PermitRootLogin no
PubkeyAuthentication yes
AllowTcpForwarding local
GatewayPorts no
PermitTunnel no
PermitOpen 127.0.0.1:3333 127.0.0.1:8080 127.0.0.1:18080
EOF
chmod 0644 "$DROP_IN"

if command -v sshd >/dev/null 2>&1; then
	sshd -t
fi
if command -v systemctl >/dev/null 2>&1; then
	systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
fi
echo "mpc-auth-sshd-hardening: wrote ${DROP_IN} passwordAuthentication=${password_auth}"
