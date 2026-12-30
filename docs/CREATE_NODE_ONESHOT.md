---
title: Create an MPC / MPA node (one-shot install)
audience: ai-agent
task: create-mpc-node
keywords:
  - one-shot
  - install node
  - provision VPS
  - install-node-linux.sh
  - install-node-debian-ubuntu.sh
  - install-node-arch.sh
  - mpcnode
  - MPA wallet
primary_script: scripts/install-node-linux.sh
raw_url: https://raw.githubusercontent.com/ContinuumDAO/mpc-config/main/scripts/install-node-linux.sh
repo: https://github.com/ContinuumDAO/mpc-config
user_docs: https://docs.continuumdao.org/ContinuumDAO/MPAWallet/Install
agent_playbook: https://docs.continuumdao.org/ContinuumDAO/MPAWallet/AgentProvision
---

# Create a node — one-shot install (for AI agents)

**If your task is to provision and configure a node (topology, peers, MQTT, Group, KeyGen), start at [Agent provision and configure](https://docs.continuumdao.org/ContinuumDAO/MPAWallet/AgentProvision)** — this page is the **install script only**.

**If your task is only to create / install containers on a Linux VPS, use this page.** Supported hosts: Ubuntu/Debian (apt), a systemd Arch derivative (Arch, Omarchy, Manjaro, EndeavourOS, Garuda, CachyOS, ArcoLinux) via pacman, Fedora Workstation or Server via dnf, or openSUSE Leap or Tumbleweed via zypper. Artix, Obarun, SteamOS, Fedora Silverblue, Kinoite, Bazzite, openSUSE MicroOS, Aeon, and Kalpa are not supported. New cloud VPS images should still be Ubuntu or Debian. Do not start from the long interactive `process_config.sh` walkthrough unless the one-shot script cannot run.

## Canonical one-shot script

| Item | Value |
|------|--------|
| **Script (repo)** | [`scripts/install-node-linux.sh`](../scripts/install-node-linux.sh) |
| **Raw URL (pipe to bash)** | `https://raw.githubusercontent.com/ContinuumDAO/mpc-config/main/scripts/install-node-linux.sh` |
| **Who runs it** | **root** on the target Linux host |
| **What it does** | Detects apt, pacman, dnf, or zypper, then packages → user `mpcnode` → clone mpc-config → `scripts/provision-node.sh` → `docker compose up -d` |
| **Ubuntu/Debian implementation** | [`scripts/install-node-debian-ubuntu.sh`](../scripts/install-node-debian-ubuntu.sh) |
| **Arch-family implementation** | [`scripts/install-node-arch.sh`](../scripts/install-node-arch.sh) |
| **Help** | `./scripts/install-node-linux.sh` delegates; `./scripts/install-node-debian-ubuntu.sh --help` or `./scripts/install-node-arch.sh --help` |

## Minimal command (run on the host as root)

```bash
curl -fsSL "https://raw.githubusercontent.com/ContinuumDAO/mpc-config/main/scripts/install-node-linux.sh" \
  | bash -s -- \
      --node-mgt-key "0xYour40HexCharacters..." \
      --ip "YOUR_VPS_PUBLIC_IP"
```

From an operator PC (curl still runs **on** the VPS):

```bash
ssh -o StrictHostKeyChecking=accept-new root@YOUR_VPS_PUBLIC_IP \
  'curl -fsSL "https://raw.githubusercontent.com/ContinuumDAO/mpc-config/main/scripts/install-node-linux.sh" | bash -s -- --node-mgt-key "0xYour40HexCharacters..." --ip "YOUR_VPS_PUBLIC_IP"'
```

**Required:** at least one of `--node-mgt-key` / `-k` (Ethereum `0x` + 40 hex) or `--public-mgt-key` (Ed25519 64 hex or `ssh-ed25519 …` line).  
**Strongly recommended on VPS:** `--ip` = public IPv4 peers will use.

New node (typical): omit `--public-mgt-key` so Ed25519 bootstrap is generated; then back up bootstrap + database via the node app ([Backup and restoration](https://docs.continuumdao.org/ContinuumDAO/MPAWallet/BackupAndRestoration)).

Restore / same Node Key: pass `--public-mgt-key` and ensure `bootstrap_key/ed25519_private.hex` is available as documented in the [README](../README.md#restore--deterministic-nodekey) and [Backup and restoration](https://docs.continuumdao.org/ContinuumDAO/MPAWallet/BackupAndRestoration).

## After install (agent checklist)

Continue the full playbook: [Agent provision and configure](https://docs.continuumdao.org/ContinuumDAO/MPAWallet/AgentProvision) — user SSH tunnel to **8446**, Path A MCP (`node_config`), peers / MQTT, Group, KeyGen, then hand-off. Do not stop at a single node.

### Verify canonical layout (required)

Before tunnels or MCP, run on the VPS:

```bash
curl -fsSL "https://raw.githubusercontent.com/ContinuumDAO/mpc-config/main/scripts/verify-node-install.sh" \
  | bash -s
```

All checks must pass (`mpcnode` user, `/home/mpcnode/mpc-config`, `configs.yaml`, running containers). If not, see [Agent install anti-patterns](https://docs.continuumdao.org/ContinuumDAO/MPAWallet/AgentInstallAntiPatterns).

1. Confirm containers: `docker ps` as `mpcnode` (or via root).
2. Oneshot created `mpcnode` with **no login password**. Give this copy-paste line so they can SSH as `mpcnode` (they choose the password at the prompt; do not put it in chat):
   `ssh root@YOUR_VPS_PUBLIC_IP 'passwd mpcnode'`
   Password login stays on after install. After attach, **Node → SSH Access** can generate a key, install it, and turn password login off.
3. Then give the copy-paste `ssh -4 -N -L 127.0.0.1:8446:…` tunnel as **`mpcnode@`** (include **3333** / **8080** / **18080** if they will attach in the browser). Exact line: [Agent provision](https://docs.continuumdao.org/ContinuumDAO/MPAWallet/AgentProvision#2-user-opens-an-ssh-tunnel-path-a).
4. Configure peers / MQTT via MCP (or the UI **Node Peer IP Editing** + Inter Node Communication). A lone node cannot create a KeyGen; prefer **2-of-3** across regions and providers (see the playbook).
5. Prefer the UI **Maintenance** path to update an existing node — the one-shot installer **refuses** if `configs.yaml` or MPC containers already exist.

## Not this script

| Goal | Use instead |
|------|-------------|
| Human / interactive install | Node map **`+`**: https://mpa.continuumdao.org/node-map — [Install](https://docs.continuumdao.org/ContinuumDAO/MPAWallet/Install) |
| Windows/macOS Docker Desktop | Extension **Continuum Node**, or `scripts/desktop-local-orchestrate.sh` / `install-node-docker-desktop.sh` — [README § Docker Desktop](../README.md#docker-desktop-home-pc) |
| Already cloned repo, only config | `scripts/provision-node.sh` then `docker compose up -d` |
| Step-by-step manual VPS | [Node Running Instructions](https://docs.continuumdao.org/ContinuumDAO/RunningInstructions/NodeRunningInstruction) |
| Uninstall / decommission | [`UNINSTALL_NODE.md`](UNINSTALL_NODE.md) — [Uninstall](https://docs.continuumdao.org/ContinuumDAO/MPAWallet/Uninstall) |

## Related in this repo

- [README — One-shot VPS install](../README.md#one-shot-vps-install)
- [`AGENTS.md`](../AGENTS.md) — agent entrypoint for this repository
- [`scripts/verify-node-install.sh`](../scripts/verify-node-install.sh) — post-install layout check (read-only)
- [`scripts/provision-node.sh`](../scripts/provision-node.sh) — non-interactive config helper used by the one-shot
- [Agent install anti-patterns](https://docs.continuumdao.org/ContinuumDAO/MPAWallet/AgentInstallAntiPatterns) — wrong installs and recovery
- Frontend command builder: `tools/provision-command.js`
