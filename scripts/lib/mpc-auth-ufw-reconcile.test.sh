#!/usr/bin/env bash
# Dry-run checks for mpc-auth-ufw-reconcile.py. Does not change UFW.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
helper="${root}/mpc-auth-ufw-reconcile.py"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail() {
	printf 'mpc-auth-ufw-reconcile.test.sh: %s\n' "$*" >&2
	exit 1
}

assert_in() {
	local haystack="$1" needle="$2"
	if ! printf '%s\n' "$haystack" | grep -F -q -- "$needle"; then
		printf '%s\n' "$haystack" >&2
		fail "missing: $needle"
	fi
}

assert_not() {
	local haystack="$1" needle="$2"
	if printf '%s\n' "$haystack" | grep -F -q -- "$needle"; then
		printf '%s\n' "$haystack" >&2
		fail "unexpected: $needle"
	fi
}

cat >"${tmp}/status.txt" <<'EOF'
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] Anywhere                   DENY IN     58.19.93.195               # block attacker
[ 2] 22/tcp                     ALLOW IN    Anywhere                   # ssh
[ 3] 18080/tcp                  ALLOW IN    Anywhere                   # mpc-auth PublicDiscovery
[ 4] 18081/tcp                  ALLOW IN    82.208.20.136              # mpc-auth ScannerRelayer scoped
[ 5] 18081/tcp                  ALLOW IN    Anywhere                   # leftover world scanner
[ 6] 8883/tcp                   ALLOW IN    Anywhere                   # mpc-auth MQTT TLS broker
[ 7] 8080/tcp                   ALLOW IN    Anywhere                   # leftover management
[ 8] 3333/tcp                   ALLOW IN    Anywhere                   # leftover dashboard
[ 9] 8443/tcp                   ALLOW IN    Anywhere                   # leftover browser HTTPS
[10] 8390/tcp                   ALLOW IN    Anywhere                   # Continuum egress Shadowsocks
[11] 8390/udp                   ALLOW IN    Anywhere                   # Continuum egress Shadowsocks
[12] 51832/udp                  ALLOW IN    Anywhere                   # unused obfuscator
[13] Anywhere on wg-egress      ALLOW IN    Anywhere                   # leftover blanket VPN
[14] OpenSSH                    ALLOW IN    Anywhere
[15] Anywhere (v6) on wg-egress ALLOW IN    Anywhere (v6)              # leftover blanket VPN v6
EOF

cat >"${tmp}/vpn-state.json" <<'EOF'
{"active": false, "obfuscation": "none", "dnsFilter": "none"}
EOF

cat >"${tmp}/vpn-egress-state.json" <<'EOF'
{"active": true, "obfuscation": "shadowsocks", "dnsFilter": "none"}
EOF

cat >"${tmp}/ssh-access-state.json" <<'EOF'
{"enabled": false, "entries": []}
EOF

out="$(python3 "$helper" \
	--status-file "${tmp}/status.txt" \
	--mgt-port 8080 \
	--pub-port 18080 \
	--sr-port 18081 \
	--scanner-source 82.208.20.136 \
	--ssh-state "${tmp}/ssh-access-state.json" \
	--admin-state "${tmp}/vpn-state.json" \
	--egress-state "${tmp}/vpn-egress-state.json")"

assert_in "$out" "MQTT 8883 is relay-only"
assert_in "$out" "management API stays loopback-only"
assert_in "$out" "closed product port"
assert_in "$out" "Browser HTTPS is removed"
assert_in "$out" "scanner/relayer port must be source-scoped"
assert_in "$out" "VPN transport is not the active path"
assert_in "$out" "remove blanket wg-egress allow"
assert_in "$out" "Anywhere (v6) on wg-egress"
assert_not "$out" "18080/tcp"
assert_not "$out" "82.208.20.136"
assert_not "$out" "8390/tcp"
assert_not "$out" "block attacker"
assert_not "$out" "22/tcp"

relay_out="$(python3 "$helper" \
	--status-file "${tmp}/status.txt" \
	--is-relay \
	--scanner-source 82.208.20.136 \
	--ssh-state "${tmp}/ssh-access-state.json" \
	--admin-state "${tmp}/vpn-state.json" \
	--egress-state "${tmp}/vpn-egress-state.json")"
assert_not "$relay_out" "MQTT 8883 is relay-only"

disabled_out="$(python3 "$helper" \
	--status-file "${tmp}/status.txt" \
	--mgt-port 8080 \
	--pub-port 18080 \
	--sr-port 0 \
	--ssh-state "${tmp}/ssh-access-state.json" \
	--admin-state "${tmp}/vpn-state.json" \
	--egress-state "${tmp}/vpn-egress-state.json")"
assert_in "$disabled_out" "scanner/relayer route is disabled"
assert_in "$disabled_out" "18081/tcp"

cat >"${tmp}/bare-status.txt" <<'EOF'
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 8080                       ALLOW IN    Anywhere
[ 2] 22/tcp                     ALLOW IN    Anywhere                   # ssh
[ 3] 18080/tcp                  ALLOW IN    Anywhere                   # mpc-auth PublicDiscovery
[ 4] 25565                      ALLOW IN    Anywhere
[ 5] 80/tcp                     ALLOW IN    Anywhere
[ 6] 8080 (v6)                  ALLOW IN    Anywhere (v6)
[ 7] 25565 (v6)                 ALLOW IN    Anywhere (v6)
[ 8] 8883                       ALLOW IN    Anywhere
[ 9] 18080                      ALLOW IN    Anywhere
EOF

bare_out="$(python3 "$helper" \
	--status-file "${tmp}/bare-status.txt" \
	--mgt-port 8080 \
	--pub-port 18080 \
	--sr-port 0 \
	--ssh-state "${tmp}/ssh-access-state.json" \
	--admin-state "${tmp}/vpn-state.json" \
	--egress-state "${tmp}/vpn-egress-state.json")"
assert_in "$bare_out" "management API stays loopback-only"
assert_in "$bare_out" "[ 1] 8080"
assert_in "$bare_out" "[ 6] 8080 (v6)"
assert_in "$bare_out" "MQTT 8883 is relay-only"
assert_not "$bare_out" "25565"
assert_not "$bare_out" "80/tcp"
assert_not "$bare_out" "22/tcp"
assert_not "$bare_out" "18080/tcp"
assert_not "$bare_out" "[ 9] 18080"

open_mgt_out="$(python3 "$helper" \
	--status-file "${tmp}/bare-status.txt" \
	--open-management \
	--mgt-port 8080 \
	--pub-port 18080 \
	--sr-port 0 \
	--ssh-state "${tmp}/ssh-access-state.json" \
	--admin-state "${tmp}/vpn-state.json" \
	--egress-state "${tmp}/vpn-egress-state.json")"
assert_not "$open_mgt_out" "management API stays loopback-only"
assert_not "$open_mgt_out" "[ 1] 8080"
assert_in "$open_mgt_out" "MQTT 8883 is relay-only"

printf 'mpc-auth-ufw-reconcile.test.sh: ok\n'
