#!/usr/bin/env python3
"""Reconcile Continuum UFW rules to the current process_config policy.

Adds are left to process_config.sh. This helper only deletes stale allows:
client MQTT 8883, public management/dashboard/browser ports, unscoped or
outdated scanner sources, unused VPN transports, and blanket VPN interface
allows. Operator DENY rules and unrelated custom allows are left in place.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

RULE_RE = re.compile(
    r"^\[\s*(?P<num>\d+)\]\s+(?P<to>.+?)\s+"
    r"(?P<action>ALLOW|DENY|REJECT|LIMIT)"
    r"(?:\s+(?:IN|OUT|FWD))?\s+"
    r"(?P<src>.+?)(?:\s+#.*)?$"
)
PORT_RE = re.compile(r"^(?P<port>\d+)/(?P<proto>tcp|udp)(?:\s+\(v6\))?$", re.I)
# `ufw allow 8080` lists as "8080" / "8080 (v6)" and opens both TCP and UDP.
BARE_PORT_RE = re.compile(r"^(?P<port>\d+)(?:\s+\(v6\))?$", re.I)
IFACE_RE = re.compile(r"^Anywhere(?: \(v6\))? on (?P<iface>\S+)$", re.I)

STALE_PRODUCT_TCP = {3333, 8081, 8445, 8446, 18090, 18789}


def load_json(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def parse_rules(status_text: str) -> list[dict]:
    rules = []
    for raw in status_text.splitlines():
        line = raw.rstrip()
        match = RULE_RE.match(line.strip())
        if not match:
            continue
        to = re.sub(r"\s+", " ", match.group("to").strip())
        src = re.sub(r"\s+", " ", match.group("src").strip())
        src = re.sub(r"\s+\(v6\)$", "", src, flags=re.I)
        rules.append(
            {
                "num": int(match.group("num")),
                "to": to,
                "action": match.group("action").upper(),
                "src": src,
                "raw": line,
            }
        )
    return rules


def port_protos(to: str) -> list[tuple[int, str]]:
    match = PORT_RE.match(to)
    if match:
        return [(int(match.group("port")), match.group("proto").lower())]
    match = BARE_PORT_RE.match(to)
    if match:
        port = int(match.group("port"))
        return [(port, "tcp"), (port, "udp")]
    return []


def is_world(src: str) -> bool:
    return src.lower() in {"anywhere", "any"}


def vpn_keep_ports(active: bool, obfuscation: str, listen_udp: int, ss_port: int, wo_port: int, lwo_port: int, u2_port: int) -> set[tuple[int, str]]:
    keep: set[tuple[int, str]] = set()
    if not active:
        return keep
    kind = (obfuscation or "none").strip().lower()
    if kind == "shadowsocks":
        keep.add((ss_port, "tcp"))
        keep.add((ss_port, "udp"))
    elif kind in {"wg_obfuscator", "lwo"}:
        keep.add((wo_port if kind == "wg_obfuscator" else lwo_port, "udp"))
    elif kind == "udp2raw":
        keep.add((u2_port, "tcp"))
    else:
        keep.add((listen_udp, "udp"))
    return keep


def desired_vpn_ports(args: argparse.Namespace) -> set[tuple[int, str]]:
    admin = load_json(args.admin_state)
    egress = load_json(args.egress_state)
    keep = set()
    keep |= vpn_keep_ports(
        bool(admin.get("active")),
        str(admin.get("obfuscation") or "none"),
        args.wg_admin,
        args.ss_admin,
        args.wo_admin,
        args.lwo_admin,
        args.u2_admin,
    )
    keep |= vpn_keep_ports(
        bool(egress.get("active")),
        str(egress.get("obfuscation") or "none"),
        args.wg_egress,
        args.ss_egress,
        args.wo_egress,
        args.lwo_egress,
        args.u2_egress,
    )
    return keep


def managed_vpn_ports(args: argparse.Namespace) -> set[tuple[int, str]]:
    ports = {
        (args.wg_admin, "udp"),
        (args.ss_admin, "tcp"),
        (args.ss_admin, "udp"),
        (args.wo_admin, "udp"),
        (args.lwo_admin, "udp"),
        (args.u2_admin, "tcp"),
        (args.wg_egress, "udp"),
        (args.ss_egress, "tcp"),
        (args.ss_egress, "udp"),
        (args.wo_egress, "udp"),
        (args.lwo_egress, "udp"),
        (args.u2_egress, "tcp"),
    }
    return {(p, proto) for p, proto in ports if p}


def should_delete(rule: dict, args: argparse.Namespace, scanner_sources: set[str], ssh_entries: set[str], vpn_keep: set[tuple[int, str]], vpn_managed: set[tuple[int, str]]) -> str | None:
    if rule["action"] != "ALLOW":
        return None

    to = rule["to"]
    src = rule["src"]
    iface = IFACE_RE.match(to)
    if iface:
        name = iface.group("iface")
        if name in {"wg0", "wg-egress"}:
            return f"remove blanket {name} allow"
        return None

    if to.lower().startswith("openssh"):
        ssh_state = load_json(args.ssh_state)
        if ssh_state.get("enabled"):
            return "SSH allowlist is enabled"
        return None

    parsed = port_protos(to)
    if not parsed:
        return None

    # A bare UFW port covers TCP and UDP. Delete the whole rule if either
    # Continuum policy would close that port.
    for port, proto in parsed:
        reason = should_delete_port(
            port, proto, src, args, scanner_sources, ssh_entries, vpn_keep, vpn_managed
        )
        if reason:
            return reason
    return None


def should_delete_port(
    port: int,
    proto: str,
    src: str,
    args: argparse.Namespace,
    scanner_sources: set[str],
    ssh_entries: set[str],
    vpn_keep: set[tuple[int, str]],
    vpn_managed: set[tuple[int, str]],
) -> str | None:
    if port == 22 and proto == "tcp":
        ssh_state = load_json(args.ssh_state)
        if ssh_state.get("enabled"):
            if is_world(src):
                return "SSH allowlist is enabled"
            if src not in ssh_entries:
                return "SSH source is not in the allowlist"
        return None

    if port == args.pub_port and proto == "tcp":
        return None

    if port == args.mgt_port and proto == "tcp":
        if args.open_management:
            return None
        return "management API stays loopback-only"

    if port == 8883 and proto == "tcp":
        if args.is_relay:
            return None
        return "MQTT 8883 is relay-only"

    if proto == "tcp" and port == 18081 and (not args.sr_port or args.sr_port != 18081):
        return "scanner/relayer route is disabled"

    if args.sr_port and port == args.sr_port and proto == "tcp":
        if not scanner_sources:
            return "scanner/relayer route is disabled"
        if is_world(src):
            return "scanner/relayer port must be source-scoped"
        if src not in scanner_sources:
            return "scanner/relayer source is no longer configured"
        return None

    if proto == "tcp" and port in STALE_PRODUCT_TCP and is_world(src):
        return "closed product port"

    if proto == "tcp" and port == 8443 and is_world(src) and (port, proto) not in vpn_keep:
        return "Browser HTTPS is removed"

    if (port, proto) in vpn_managed and (port, proto) not in vpn_keep:
        return "VPN transport is not the active path"

    if port == 53 and proto in {"tcp", "udp"} and src in {"10.8.0.0/24", "10.9.0.0/24"}:
        admin = load_json(args.admin_state)
        egress = load_json(args.egress_state)
        if src == "10.8.0.0/24" and not (admin.get("active") and str(admin.get("dnsFilter") or "none") != "none"):
            return "admin VPN DNS is not active"
        if src == "10.9.0.0/24" and not (egress.get("active") and str(egress.get("dnsFilter") or "none") != "none"):
            return "egress VPN DNS is not active"

    if port == args.mgt_port and proto == "tcp" and src in {"10.8.0.0/24", "10.9.0.0/24"}:
        return "VPN must not reach the management API"

    return None


def collect_deletes(status_text: str, args: argparse.Namespace) -> list[tuple[int, str, str]]:
    scanner_sources = {s.strip() for s in args.scanner_source if s.strip()}
    ssh_state = load_json(args.ssh_state)
    ssh_entries = {str(x).strip() for x in (ssh_state.get("entries") or []) if str(x).strip()}
    vpn_keep = desired_vpn_ports(args)
    vpn_managed = managed_vpn_ports(args)
    planned = []
    for rule in parse_rules(status_text):
        reason = should_delete(rule, args, scanner_sources, ssh_entries, vpn_keep, vpn_managed)
        if reason:
            planned.append((rule["num"], reason, rule["raw"].strip()))
    planned.sort(key=lambda item: item[0], reverse=True)
    return planned


def ufw_status() -> str:
    cmd = ["ufw", "status", "numbered"]
    if Path("/usr/bin/sudo").exists() or Path("/bin/sudo").exists():
        cmd = ["sudo", "-n", *cmd]
    return subprocess.check_output(cmd, text=True)


def delete_rule(num: int) -> None:
    cmd = ["ufw", "--force", "delete", str(num)]
    if Path("/usr/bin/sudo").exists() or Path("/bin/sudo").exists():
        cmd = ["sudo", "-n", *cmd]
    subprocess.run(cmd, check=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--status-file", help="Read ufw status numbered from this file instead of the host")
    parser.add_argument("--apply", action="store_true", help="Delete stale rules on this host")
    parser.add_argument("--mgt-port", type=int, default=8080)
    parser.add_argument("--pub-port", type=int, default=18080)
    parser.add_argument("--sr-port", type=int, default=18081)
    parser.add_argument("--is-relay", action="store_true")
    parser.add_argument("--open-management", action="store_true")
    parser.add_argument("--scanner-source", action="append", default=[])
    parser.add_argument("--ssh-state", default="/var/lib/mpc-auth-docker/ssh-access-state.json")
    parser.add_argument("--admin-state", default="/var/lib/mpc-auth-docker/vpn-state.json")
    parser.add_argument("--egress-state", default="/var/lib/mpc-auth-docker/vpn-egress-state.json")
    parser.add_argument("--wg-admin", type=int, default=51820)
    parser.add_argument("--ss-admin", type=int, default=8388)
    parser.add_argument("--wo-admin", type=int, default=51822)
    parser.add_argument("--lwo-admin", type=int, default=51824)
    parser.add_argument("--u2-admin", type=int, default=443)
    parser.add_argument("--wg-egress", type=int, default=51830)
    parser.add_argument("--ss-egress", type=int, default=8390)
    parser.add_argument("--wo-egress", type=int, default=51832)
    parser.add_argument("--lwo-egress", type=int, default=0)
    parser.add_argument("--u2-egress", type=int, default=8443)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.status_file:
        status_text = Path(args.status_file).read_text(encoding="utf-8")
    else:
        status_text = ufw_status()

    planned = collect_deletes(status_text, args)
    if not planned:
        print("UFW reconcile: no stale Continuum allows to remove.")
        return 0

    for num, reason, raw in planned:
        print(f"UFW reconcile: delete [{num}] ({reason}): {raw}")
        if args.apply:
            delete_rule(num)
    return 0


if __name__ == "__main__":
    sys.exit(main())
