#!/usr/bin/env bash
# Offline checks for generated wg0/wg-egress PostUp hooks. Does not apply firewall rules.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=mpc-auth-vpn-wg0-hooks.sh
. "${HERE}/mpc-auth-vpn-wg0-hooks.sh"
# shellcheck source=mpc-auth-vpn-wg-egress-hooks.sh
. "${HERE}/mpc-auth-vpn-wg-egress-hooks.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
assert_in() { grep -Fq -- "$2" <<<"$1" || fail "missing: $2"; }
assert_not() { grep -Fq -- "$2" <<<"$1" && fail "unexpected: $2" || true; }

mpc_auth_vpn_ufw_active() { return 1; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cat >"${tmp}/wg0.conf" <<'EOF'
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = test
SaveConfig = false

[Peer]
PublicKey = peer
AllowedIPs = 10.8.0.2/32
EOF

MPC_AUTH_VPN_DNS_FILTER=none mpc_auth_vpn_prepare_wg0_conf "${tmp}/wg0.conf" split 51820 10.8.0.0/24 8080 none 0 none
hooks="$(cat "${tmp}/wg0.conf")"
assert_in "$hooks" "MASQUERADE"
assert_in "$hooks" "iptables -I INPUT -i wg0 -j DROP"
assert_in "$hooks" "DOCKER-USER -i wg0 -j DROP"
assert_not "$hooks" "iptables -I INPUT -i wg0 -p tcp -s 10.8.0.0/24 --dport 8080 -j ACCEPT"
assert_not "$hooks" "iptables -I INPUT -i wg0 -j ACCEPT"
assert_not "$hooks" "iptables -I INPUT -i wg0 -p udp -s 10.8.0.0/24 --dport 53 -j ACCEPT"

MPC_AUTH_VPN_DNS_FILTER=blocky mpc_auth_vpn_prepare_wg0_conf "${tmp}/wg0.conf" full 51820 10.8.0.0/24 8080 shadowsocks 8388 blocky
hooks="$(cat "${tmp}/wg0.conf")"
assert_in "$hooks" "--dport 53 -j ACCEPT"
assert_in "$hooks" "iptables -I INPUT -p udp --dport 51820 ! -i lo -j DROP"
assert_not "$hooks" "iptables -I INPUT -i wg0 -p tcp -s 10.8.0.0/24 --dport 8080 -j ACCEPT"

cat >"${tmp}/wg-egress.conf" <<'EOF'
[Interface]
Address = 10.9.0.1/24
ListenPort = 51830
PrivateKey = test
SaveConfig = false
EOF

MPC_AUTH_VPN_DNS_FILTER=none mpc_auth_vpn_egress_prepare_wg_conf "${tmp}/wg-egress.conf" 10.9.0.0/24 51830 none 8390 none
eg="$(cat "${tmp}/wg-egress.conf")"
assert_in "$eg" "MASQUERADE"
assert_in "$eg" "iptables -I INPUT -i wg-egress -j DROP"
assert_in "$eg" "DOCKER-USER -i wg-egress -j DROP"
assert_not "$eg" "iptables -I INPUT -i wg-egress -j ACCEPT"
assert_not "$eg" "allow in on wg-egress"

echo "mpc-auth-vpn-wg0-hooks.test.sh: ok"
