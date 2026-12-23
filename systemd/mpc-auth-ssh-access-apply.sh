#!/usr/bin/env bash
# Apply SSH IP allowlist from pending JSON or refresh session IPs in state.
# Recovery: VPS console can run this with --disable to restore world-open key-only SSH.

set -euo pipefail

STATE_FILE="${MPC_AUTH_SSH_ACCESS_STATE_FILE:-/var/lib/mpc-auth-docker/ssh-access-state.json}"
PENDING_FILE="${1:-}"
DISABLE=0
REFRESH=0

if [[ "${1:-}" == "--disable" ]]; then
	DISABLE=1
	PENDING_FILE=""
elif [[ "${1:-}" == "--refresh" ]]; then
	REFRESH=1
	PENDING_FILE=""
fi

mkdir -p "$(dirname "$STATE_FILE")"

session_ips() {
	if command -v ss >/dev/null 2>&1; then
		ss -Htn state established '( sport = :22 )' 2>/dev/null | awk '{print $4}' | sed -E 's/^\[::ffff:([0-9.]+)\]:[0-9]+$/\1/; s/^\[//; s/\]:[0-9]+$//; s/:[0-9]+$//' | awk 'NF && $1 != "127.0.0.1" && $1 != "::1"' | sort -u
		return 0
	fi
	return 0
}

python_apply() {
	STATE_FILE="$STATE_FILE" PENDING_FILE="$PENDING_FILE" DISABLE="$DISABLE" REFRESH="$REFRESH" python3 - <<'PY'
import ipaddress, json, os, subprocess, sys, datetime

state_path = os.environ["STATE_FILE"]
pending_path = os.environ.get("PENDING_FILE") or ""
disable = os.environ.get("DISABLE") == "1"
refresh = os.environ.get("REFRESH") == "1"

def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return default

def session_ips():
    ips = []
    try:
        out = subprocess.check_output(["ss", "-Htn", "state", "established", "( sport = :22 )"], text=True, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError):
        return ips
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        peer = parts[3]
        if peer.startswith("[::ffff:"):
            peer = peer[8:]
            peer = peer.split("]")[0]
        elif peer.startswith("["):
            peer = peer[1:].split("]")[0]
        else:
            if peer.count(":") == 1:
                peer = peer.rsplit(":", 1)[0]
        if peer and peer not in ("127.0.0.1", "::1") and peer not in ips:
            ips.append(peer)
    return ips

def canon_entry(raw):
    s = str(raw).strip()
    if not s:
        raise ValueError("empty SSH allowlist entry")
    if "/" in s:
        net = ipaddress.ip_network(s, strict=False)
        return str(net), True
    ip = ipaddress.ip_address(s)
    return str(ip), False

def allowed(ip_str, entries):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for entry in entries:
        if "/" in entry:
            if ip in ipaddress.ip_network(entry, strict=False):
                return True
        elif ipaddress.ip_address(entry) == ip:
            return True
    return False

def ufw_active():
    try:
        out = subprocess.check_output(["ufw", "status"], text=True, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError):
        return False
    return "Status: active" in out

def run(cmd):
    subprocess.run(cmd, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

state = load_json(state_path, {"enabled": False, "entries": []})
old_entries = list(state.get("entries") or [])
enabled = bool(state.get("enabled"))
entries = list(old_entries)

if disable:
    enabled = False
    entries = []
elif pending_path:
    pending = load_json(pending_path, None)
    if not isinstance(pending, dict):
        raise SystemExit("invalid pending SSH access JSON")
    enabled = bool(pending.get("enabled"))
    raw_entries = pending.get("entries") or []
    entries = []
    seen = set()
    ip_count = 0
    for raw in raw_entries:
        canon, is_cidr = canon_entry(raw)
        if canon in seen:
            raise SystemExit(f"duplicate SSH allowlist entry {canon}")
        seen.add(canon)
        entries.append(canon)
        if not is_cidr:
            ip_count += 1
    if enabled:
        if ip_count < 2:
            raise SystemExit("enabling the SSH allowlist requires at least two distinct IP addresses")
        sessions = session_ips()
        if sessions and not any(allowed(ip, entries) for ip in sessions):
            raise SystemExit("current SSH session IP is not inside the new allowlist")

if ufw_active() and not refresh:
    for entry in old_entries:
        run(["ufw", "--force", "delete", "allow", "from", entry, "to", "any", "port", "22", "proto", "tcp"])
    run(["ufw", "--force", "delete", "allow", "22/tcp"])
    run(["ufw", "--force", "delete", "allow", "OpenSSH"])
    if enabled:
        for entry in entries:
            subprocess.run(["ufw", "allow", "from", entry, "to", "any", "port", "22", "proto", "tcp", "comment", "Continuum SSH allowlist"], check=False)
    else:
        subprocess.run(["ufw", "allow", "22/tcp", "comment", "ssh"], check=False)

# Drop non-allowlisted SSH on INPUT when enabled.
for ipt in ("iptables", "ip6tables"):
    run([ipt, "-D", "INPUT", "-p", "tcp", "--dport", "22", "-m", "comment", "--comment", "Continuum SSH allowlist drop", "-j", "DROP"])
    # Remove previous per-entry accepts tagged the same way by flushing matching comments is hard; rebuild tagged accepts.
# Delete previous tagged accepts
for ipt, family_ok in (("iptables", True), ("ip6tables", True)):
    while True:
        r = subprocess.run([ipt, "-D", "INPUT", "-p", "tcp", "--dport", "22", "-m", "comment", "--comment", "Continuum SSH allowlist", "-j", "ACCEPT"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if r.returncode != 0:
            break
    while True:
        r = subprocess.run([ipt, "-D", "INPUT", "-p", "tcp", "--dport", "22", "-m", "comment", "--comment", "Continuum SSH allowlist drop", "-j", "DROP"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if r.returncode != 0:
            break
if enabled:
    for entry in entries:
        ipnet = ipaddress.ip_network(entry if "/" in entry else entry + ("/32" if ":" not in entry else "/128"), strict=False)
        ipt = "ip6tables" if ipnet.version == 6 else "iptables"
        subprocess.run([ipt, "-I", "INPUT", "-p", "tcp", "--dport", "22", "-s", str(ipnet), "-m", "comment", "--comment", "Continuum SSH allowlist", "-j", "ACCEPT"], check=False)
    subprocess.run(["iptables", "-A", "INPUT", "-p", "tcp", "--dport", "22", "-m", "comment", "--comment", "Continuum SSH allowlist drop", "-j", "DROP"], check=False)
    subprocess.run(["ip6tables", "-A", "INPUT", "-p", "tcp", "--dport", "22", "-m", "comment", "--comment", "Continuum SSH allowlist drop", "-j", "DROP"], check=False)

payload = {
    "enabled": enabled,
    "entries": entries if enabled else [],
    "currentSshSessionIps": session_ips(),
    "updatedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
tmp = state_path + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(payload, f)
    f.write("\n")
os.replace(tmp, state_path)
print("mpc-auth-ssh-access-apply: enabled=%s entries=%s" % (enabled, ",".join(payload["entries"])))
PY
}

if ! command -v python3 >/dev/null 2>&1; then
	echo "mpc-auth-ssh-access-apply: python3 required" >&2
	exit 1
fi

python_apply
