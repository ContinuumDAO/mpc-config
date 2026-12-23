#!/usr/bin/env bash
# Key-only SSH with local attach forwards only. Does not restrict source IPs.

set -euo pipefail

DROP_IN_DIR="/etc/ssh/sshd_config.d"
DROP_IN="${DROP_IN_DIR}/99-mpc-auth-hardening.conf"

if [[ ! -d /etc/ssh ]]; then
	echo "mpc-auth-sshd-hardening: sshd is not installed" >&2
	exit 0
fi

mkdir -p "$DROP_IN_DIR"
cat >"$DROP_IN" <<'EOF'
# Continuum node SSH lockdown. Operator attach uses local forwards only.
PasswordAuthentication no
KbdInteractiveAuthentication no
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
echo "mpc-auth-sshd-hardening: wrote ${DROP_IN}"
