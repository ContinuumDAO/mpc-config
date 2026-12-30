#!/usr/bin/env bash
# Apply SSH IP allowlist, install operator keys, or switch key-only login.
# Recovery: VPS console can run this with --disable to restore world-open SSH.

set -euo pipefail

STATE_FILE="${MPC_AUTH_SSH_ACCESS_STATE_FILE:-/var/lib/mpc-auth-docker/ssh-access-state.json}"
LOGIN_STATE_FILE="${MPC_AUTH_SSH_LOGIN_STATE_FILE:-/var/lib/mpc-auth-docker/ssh-login-state.json}"
HARDENING_SCRIPT="${MPC_AUTH_SSHD_HARDENING_SCRIPT:-/usr/local/libexec/mpc-auth/mpc-auth-sshd-hardening.sh}"
SSH_USER="${MPC_AUTH_SSH_USER:-mpcnode}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ ! -x "$HARDENING_SCRIPT" && -x "${HERE}/mpc-auth-sshd-hardening.sh" ]]; then
	HARDENING_SCRIPT="${HERE}/mpc-auth-sshd-hardening.sh"
fi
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

python_apply() {
	STATE_FILE="$STATE_FILE" LOGIN_STATE_FILE="$LOGIN_STATE_FILE" HARDENING_SCRIPT="$HARDENING_SCRIPT" SSH_USER="$SSH_USER" PENDING_FILE="$PENDING_FILE" DISABLE="$DISABLE" REFRESH="$REFRESH" python3 - <<'PY'
import base64, ipaddress, json, os, pwd, subprocess, datetime

state_path = os.environ["STATE_FILE"]
login_state_path = os.environ["LOGIN_STATE_FILE"]
hardening_script = os.environ.get("HARDENING_SCRIPT") or ""
ssh_user = os.environ.get("SSH_USER") or "mpcnode"
pending_path = os.environ.get("PENDING_FILE") or ""
disable = os.environ.get("DISABLE") == "1"
refresh = os.environ.get("REFRESH") == "1"

ALLOWED_KEY_TYPES = {
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
}

def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return default

def write_json(path, payload):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f)
        f.write("\n")
    os.replace(tmp, path)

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

def ssh_home():
    try:
        return pwd.getpwnam(ssh_user).pw_dir
    except KeyError:
        raise SystemExit(f"SSH user {ssh_user} does not exist")

def authorized_keys_path():
    return os.path.join(ssh_home(), ".ssh", "authorized_keys")

def parse_public_key(raw):
    line = " ".join(str(raw).strip().split())
    if not line or line.startswith("#"):
        raise SystemExit("SSH public key is empty")
    parts = line.split(" ")
    if len(parts) < 2:
        raise SystemExit("SSH public key must start with a key type")
    key_type, blob = parts[0], parts[1]
    comment = " ".join(parts[2:]).strip()
    if key_type not in ALLOWED_KEY_TYPES:
        raise SystemExit(f"unsupported SSH public key type {key_type}")
    try:
        decoded = base64.b64decode(blob, validate=True)
    except Exception:
        raise SystemExit("SSH public key is not valid base64")
    if len(decoded) < 16:
        raise SystemExit("SSH public key is too short")
    return key_type, blob, comment, f"{key_type} {blob}" + (f" {comment}" if comment else "")

def read_authorized_keys():
    path = authorized_keys_path()
    keys = []
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()
    except OSError:
        return keys
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            key_type, blob, comment, canon = parse_public_key(line)
        except SystemExit:
            continue
        fingerprint = ""
        try:
            out = subprocess.check_output(["ssh-keygen", "-lf", "-"], input=canon + "\n", text=True, stderr=subprocess.DEVNULL)
            fingerprint = out.split()[1] if out.split() else ""
        except (OSError, subprocess.CalledProcessError, IndexError):
            fingerprint = ""
        keys.append({
            "type": key_type,
            "fingerprint": fingerprint,
            "comment": comment,
            "publicKey": f"{key_type} {blob}",
        })
    return keys

def install_public_key(raw, comment_override):
    key_type, blob, comment, _canon = parse_public_key(raw)
    if comment_override:
        comment = " ".join(str(comment_override).split())
    line = f"{key_type} {blob}" + (f" {comment}" if comment else "")
    home = ssh_home()
    ssh_dir = os.path.join(home, ".ssh")
    path = os.path.join(ssh_dir, "authorized_keys")
    os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
    os.chmod(ssh_dir, 0o700)
    existing = []
    try:
        with open(path, encoding="utf-8") as f:
            existing = f.readlines()
    except OSError:
        existing = []
    needle = f"{key_type} {blob}"
    for raw_line in existing:
        if needle in raw_line:
            return
    with open(path, "a", encoding="utf-8") as f:
        if existing and not existing[-1].endswith("\n"):
            f.write("\n")
        f.write(line + "\n")
    os.chmod(path, 0o600)
    try:
        pw = pwd.getpwnam(ssh_user)
        os.chown(ssh_dir, pw.pw_uid, pw.pw_gid)
        os.chown(path, pw.pw_uid, pw.pw_gid)
    except (KeyError, PermissionError, OSError):
        pass

def dropin_key_only():
    path = "/etc/ssh/sshd_config.d/99-mpc-auth-hardening.conf"
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except OSError:
        return False
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "PasswordAuthentication":
            return parts[1].lower() == "no"
    return False

def current_key_only():
    login = load_json(login_state_path, None)
    if isinstance(login, dict) and "keyOnly" in login:
        return bool(login.get("keyOnly"))
    return dropin_key_only()

def write_login_state(key_only):
    write_json(login_state_path, {
        "keyOnly": bool(key_only),
        "passwordLogin": not bool(key_only),
        "keys": read_authorized_keys(),
        "updatedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    })

def apply_hardening():
    if hardening_script and os.path.isfile(hardening_script):
        subprocess.run([hardening_script], check=True)

state = load_json(state_path, {"enabled": False, "entries": []})
old_entries = list(state.get("entries") or [])
enabled = bool(state.get("enabled"))
entries = list(old_entries)
action = "set"
skip_firewall = refresh or disable

if disable:
    enabled = False
    entries = []
elif pending_path:
    pending = load_json(pending_path, None)
    if not isinstance(pending, dict):
        raise SystemExit("invalid pending SSH access JSON")
    action = str(pending.get("action") or "set")
    if action == "addKey":
        skip_firewall = True
        install_public_key(pending.get("publicKey") or "", pending.get("comment") or "")
        write_login_state(current_key_only())
    elif action == "setKeyOnly":
        skip_firewall = True
        key_only = bool(pending.get("keyOnly"))
        if key_only and not read_authorized_keys():
            raise SystemExit("install an SSH key before turning off password login")
        write_login_state(key_only)
        apply_hardening()
    elif action not in ("set", ""):
        raise SystemExit(f"unknown SSH access action {action}")
    else:
        enabled = bool(pending.get("enabled"))
        raw_entries = pending.get("entries") or []
        entries = []
        seen = set()
        for raw in raw_entries:
            canon, _is_cidr = canon_entry(raw)
            if canon in seen:
                raise SystemExit(f"duplicate SSH allowlist entry {canon}")
            seen.add(canon)
            entries.append(canon)
        if enabled:
            if not entries:
                raise SystemExit("enabling the SSH allowlist requires at least one IP address or CIDR")
            if not current_key_only():
                raise SystemExit("turn off password login before enabling the SSH allowlist")
            if not read_authorized_keys():
                raise SystemExit("install an SSH key before enabling the SSH allowlist")
            sessions = session_ips()
            if sessions and not any(allowed(ip, entries) for ip in sessions):
                raise SystemExit("current SSH session IP is not inside the new allowlist")

if ufw_active() and not skip_firewall:
    for entry in old_entries:
        run(["ufw", "--force", "delete", "allow", "from", entry, "to", "any", "port", "22", "proto", "tcp"])
    run(["ufw", "--force", "delete", "allow", "22/tcp"])
    run(["ufw", "--force", "delete", "allow", "OpenSSH"])
    if enabled:
        for entry in entries:
            subprocess.run(["ufw", "allow", "from", entry, "to", "any", "port", "22", "proto", "tcp", "comment", "Continuum SSH allowlist"], check=False)
    else:
        subprocess.run(["ufw", "allow", "22/tcp", "comment", "ssh"], check=False)

if not skip_firewall:
    for ipt in ("iptables", "ip6tables"):
        run([ipt, "-D", "INPUT", "-p", "tcp", "--dport", "22", "-m", "comment", "--comment", "Continuum SSH allowlist drop", "-j", "DROP"])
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
write_json(state_path, payload)
write_login_state(current_key_only())
print("mpc-auth-ssh-access-apply: action=%s enabled=%s entries=%s" % (action, enabled, ",".join(payload["entries"])))
PY
}

if ! command -v python3 >/dev/null 2>&1; then
	echo "mpc-auth-ssh-access-apply: python3 required" >&2
	exit 1
fi

python_apply
