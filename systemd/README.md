# systemd helpers: mpc-auth Docker restart and image update

These units complement the mpc-auth **maintenance** HTTP API (`POST /maintenance/requestRestartPrep`, **`GET /maintenance/restartGate`**, **`POST /updateMpcAuth`** for registry digest, **`POST /reboot`** for a host reboot trigger).

**Why the app does not upgrade Docker for you:** `POST /updateMpcAuth` runs **inside** the mpc-auth container. Pulling a new image requires the **host’s Docker socket** and often **root**. The API response includes **`registryDigest`** so your **host-side** update script can verify **`docker pull`**; the HTTP process does not invoke **`docker`** itself (least privilege).

**You do not need to edit `/etc/default/mpc-auth-docker` on every upgrade.** The update script accepts **`registryDigest` as the second argument** (see [Run](#run)). Only persist **`MPC_AUTH_EXPECTED_DIGEST`** in `/etc/default` if you prefer **`systemctl start mpc-auth-docker-update@TAG.service`** alone (that unit does not pass digest on the command line—use **script** invocation for one-shot digests).

## Why `POST /updateMpcAuth` can fail (and leave mpc-auth down)

The host update script runs as a **systemd oneshot** with cwd `/`, not your compose directory. It needs either:

| Requirement | Purpose |
|-------------|---------|
| **`MPC_AUTH_COMPOSE_WORKDIR`** | Absolute path to the directory containing **`docker-compose.yml`** (e.g. `/home/mpcnode/mpc-config`) |
| **or `MPC_AUTH_POST_UPDATE_CMD`** | Full shell command instead of default `docker compose up …` |

If **`MPC_AUTH_COMPOSE_WORKDIR` is empty**, older **`mpc-auth-docker-update.sh`** versions could **stop/remove** the `app` container, then fail at compose — leaving Mongo/continuumdao-node-app/MCP up but **no mpc-auth** (what you saw).

**Prevention on new nodes:** run **`./process_config.sh`** (syncs workdir) and/or **`sudo ./install-mpc-auth-docker-systemd.sh`** from this repo (installer now sets **`MPC_AUTH_COMPOSE_WORKDIR`** to the mpc-config parent of **`systemd/`** and skips enabling **`pending-update.path`** until workdir is valid). Current **`mpc-auth-docker-update.sh`** checks workdir **before** stop/rm.

**Existing hosts:** set workdir once, then `docker compose up -d --no-deps --force-recreate app`, or re-run install after `git pull`:

```bash
cd /path/to/mpc-config/systemd
sudo ./install-mpc-auth-docker-systemd.sh --no-env-backup   # refreshes scripts; sets workdir if installing env
# or keep env and only sync workdir:
grep MPC_AUTH_COMPOSE_WORKDIR /etc/default/mpc-auth-docker
sudo systemctl enable --now mpc-auth-docker-pending-update.path
```

## Fully automated upgrades (recommended)

**Preferred:** **`systemd.path`** + **bind mount** — the mpc-auth process **never** holds the Docker socket. After a successful **`POST /updateMpcAuth`**, **mpc-auth** writes one JSON file **atomically** to **`/var/lib/mpc-auth-docker/pending-update.json`** (same inode on host + container). **`mpc-auth-docker-pending-update.path`** starts **`mpc-auth-docker-pending-update.service`**, which runs **`mpc-auth-apply-pending-update.sh`**: it **`mv`** claims the file, sets **`MPC_AUTH_PENDING_RESTART_ONLY`** / **`MPC_AUTH_PENDING_FORCE_RECREATE`** from the JSON, and runs **`mpc-auth-docker-update.sh`** with **tag** and **digest** (digest may be empty when **`restartOnly`** is true). Install enables the path unit; **`docker-compose*.yml`** mounts **`/var/lib/mpc-auth-docker:/var/lib/mpc-auth-docker`** (see templates in this repo).

**Alternative — Docker socket (`/var/run/docker.sock`) in the app container:** the process can run **`docker pull`** itself. That grants **effective host-root-level control via the Docker API** (start privileged containers, mount host dirs, …). Avoid unless you accept that risk and shrink the attack surface elsewhere.

**Host reboot:** After a successful signed **`POST /reboot`** (while draining), mpc-auth can write **`pending-reboot.json`** to the same bind-mounted directory. **`mpc-auth-docker-pending-reboot.path`** starts **`mpc-auth-apply-pending-reboot.sh`**, which validates JSON and invokes **`systemctl reboot`** only (**no `shutdown(8)` fallback** — non-systemd or broken **`systemctl`** installs must reboot manually).

**Non-interactive reboot / “are you sure?” prompts:** The oneshot runs **without a controlling terminal** (**`StandardInput=null`**), so nothing in this path can answer interactive questions. Maintainer scripts during shutdown often respect **`DEBIAN_FRONTEND=noninteractive`** (set in the unit). Desktop sessions can register **logind inhibitors** that delay reboot; the script tries **`systemctl reboot --check-inhibitors=no`** first (systemd **247+**), then plain **`systemctl reboot`** if that option is unknown. If a reboot still does not occur, inspect **`systemd-inhibit --list`**, **`journalctl -u mpc-auth-docker-pending-reboot.service`**, and Polkit rules for **`org.freedesktop.login1.reboot`** — the fix belongs on the host, not in the container API.

JSON contract (written by mpc-auth):

```json
{"tag":"v1.1","registryDigest":"sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}
```

**Optional fields:** **`restartOnly`** (boolean) — omit **`registryDigest`** when true; host still runs **`git pull`** in **`MPC_AUTH_COMPOSE_WORKDIR`** (unless **`MPC_AUTH_SKIP_GIT_PULL=1`**), then skips Docker image pull/rmi and restarts or recreates only. **`forceRecreate`** (boolean) — run **`docker compose up -d --no-deps --force-recreate`** for the configured service (**`app`**, not Mongo/MQTT dependents). The apply script exports **`MPC_AUTH_PENDING_RESTART_ONLY`** and **`MPC_AUTH_PENDING_FORCE_RECREATE`** as **`0`** or **`1`** before **`mpc-auth-docker-update.sh`**.

(Optionally **`newVersionRequested`** / **`registry_digest`** aliases are accepted by **`mpc-auth-apply-pending-update.sh`**.)

**Reboot trigger JSON** (written by mpc-auth for **`pending-reboot.json`**):

```json
{"kind":"hostReboot","requestedAt":"2026-04-30T12:00:00.123456789Z"}
```

### Where units go on Debian / Ubuntu

Use **`/etc/systemd/system/`** for administrator-installed units. **`/etc/systemd/`** (without **`system/`**) is for systemd-wide snippets such as **`journald.conf`**; do not drop `*.service` files there—**`/etc/systemd/system/*.service`** is correct.

## What is included

| File | Purpose |
|------|---------|
| **`install-mpc-auth-docker-systemd.sh`** | **`sudo ./install-mpc-auth-docker-systemd.sh`** — installs scripts under **`/usr/local/libexec/mpc-auth/`**, **`mpc-auth-docker.env`** as **`/etc/default/mpc-auth-docker`**, **`*.service`** under **`/etc/systemd/system/`**, then **`systemctl daemon-reload`**. `--no-env` skips env file; **`--no-env-backup`** overwrites env without a **`.bak`**. |
| **`mpc-auth-docker-restart.sh`** | **`docker restart`** on **`MPC_AUTH_CONTAINER_NAME`**; if that container does not exist, restarts the **only** **`docker ps -a`** row whose **`Image`** matches **`*mpc-auth*`** (helps when Compose project prefix differs); if several match or none, exits **1** (set **`MPC_AUTH_CONTAINER_NAME`** or **`MPC_AUTH_RESTART_STRICT=1`** to force exactly the configured name only). |
| **`mpc-auth-docker-update.sh`** | Stop/remove container (if **`MPC_AUTH_CONTAINER_NAME`** matches), `docker rmi --force` previous image ref, `docker pull`, **digest check** ( **`MPC_AUTH_EXPECTED_DIGEST`** or 2nd CLI arg), then **compose**: if **`MPC_AUTH_POST_UPDATE_CMD`** is **non-blank**, runs that; **otherwise** requires **`MPC_AUTH_COMPOSE_WORKDIR`**, then runs **`docker compose`** / **`docker-compose`** with **`cd`** into that directory and **`up -d --no-deps --force-recreate MPC_AUTH_COMPOSE_SERVICE`** (default **`app`**) so only mpc-auth is recreated — **MongoDB / Mosquitto are not touched** unless relay promotion requires it (see **`mpc-auth-sync-compose-role.sh`**). Optionally pulls **continuumdao-node-app** (**`dashboard`**) and **continuum-mcp-server** (**`continuum-mcp`**) (see README “Update script behavior”). |
| **`mpc-auth-sync-compose-role.sh`** | Before restart/update compose: runs **`process_config.sh --sync-compose-role-only`** in **`MPC_AUTH_COMPOSE_WORKDIR`** so **`docker-compose.yml`** switches **relay ↔ client** when **`configs.yaml`** **`nodeAddresses`** changes (e.g. provision with **`0.0.0.0`** first, then DAO app sets this node relay). Generates MQTT broker certs on first relay promotion, rewrites client **`mqttBroker`** to the first/relay peer, and reconciles the host firewall so MQTT **8883** is open only on the Relay. When **`needs_full_stack=1`**, **`mpc-auth-docker-update.sh`** runs **`docker compose up -d`** (full stack, starts **mosquitto**) instead of **`--no-deps`** app-only. Set **`MPC_AUTH_SKIP_COMPOSE_ROLE_SYNC=1`** to disable. |
| **`mpc-auth-docker.env`** | Default **`MPC_AUTH_CONTAINER_NAME=mpc-config-app-1`** (typical Compose v2 name when the project directory is **`mpc-config`** and service is **`app`**); copy to `/etc/default/mpc-auth-docker`. |
| **`mpc-auth-docker.env.example`** | Same keys as **`mpc-auth-docker.env`**; keep in sync when changing conventions. |
| **`mpc-auth-docker-restart.service`** | `Type=oneshot` wrapper around the restart script. |
| **`mpc-auth-docker-update@.service`** | Template unit: instance **is the image tag**. Example: `systemctl start mpc-auth-docker-update@latest.service`. |
| **`mpc-auth-docker-pending-update.path`** | Watches **`/var/lib/mpc-auth-docker/pending-update.json`**; starts apply service when mpc-auth writes the file (after **`POST /updateMpcAuth`**). |
| **`mpc-auth-docker-pending-update.service`** | Oneshot: runs **`mpc-auth-apply-pending-update.sh`** (parse JSON → **`mpc-auth-docker-update.sh`**). |
| **`mpc-auth-apply-pending-update.sh`** | Parses pending JSON (**`tag`**, **`registryDigest`** unless **`restartOnly`**, **`restartOnly`**, **`forceRecreate`**) then delegates to **`mpc-auth-docker-update.sh`**. |
| **`mpc-auth-docker-pending-reboot.path`** | Watches **`/var/lib/mpc-auth-docker/pending-reboot.json`**; starts apply service when mpc-auth writes the file (after **`POST /reboot`**). |
| **`mpc-auth-docker-pending-reboot.service`** | Oneshot: runs **`mpc-auth-apply-pending-reboot.sh`** → host **`systemctl reboot`**. |
| **`mpc-auth-apply-pending-reboot.sh`** | Claims **`pending-reboot.json`**, archives to **`applied/`**, runs **`systemctl reboot`** (with inhibitor bypass when supported). |
| **`mpc-auth-vpn-pending.path`** | Watches **`/var/lib/mpc-auth-docker/pending-vpn.json`**; starts apply service when mpc-auth writes the file (after **`POST /vpn/setEnabled`**). |
| **`mpc-auth-mqtt-rotate-pending.path`** | Watches **`/var/lib/mpc-auth-docker/pending-mqtt-rotate.json`**; restarts Mosquitto and mpc-auth after **`POST /rotateRelayMqttKey`**. |
| **`mpc-auth-vpn-pending.service`** | Oneshot: runs **`mpc-auth-apply-pending-vpn.sh`** → **`mpc-auth-vpn-enable.sh`** or **`mpc-auth-vpn-disable.sh`**. |
| **`mpc-auth-telegram-ngrok-pending.path`** | Watches **`/var/lib/mpc-auth-docker/pending-telegram-ngrok.json`**; starts apply service when mpc-auth writes the file (after **`POST /telegramNgrok/setEnabled`**). |
| **`mpc-auth-telegram-ngrok-pending.service`** | Oneshot: runs **`mpc-auth-apply-pending-telegram-ngrok.sh`** → **`mpc-auth-telegram-ngrok-enable.sh`** or **`mpc-auth-telegram-ngrok-disable.sh`** (Docker sidecar **`mpc-auth-telegram-ngrok`**). |
| **`mpc-auth-wireguard-wg0.service`** | **`wg-quick up/down wg0`** — WireGuard server interface. |
| **`mpc-auth-vpn-mgmt-proxy.service`** | Retired. VPN enable no longer starts this proxy. Node attach stays on the SSH tunnel. |
| **`mpc-auth-shadowsocks.service`** | **`ssserver`** for optional WireGuard transport obfuscation (**`/var/lib/mpc-auth-docker/shadowsocks/ssserver.json`**). |
| **`mpc-auth-ddos-guard.service`** | Oneshot, **`WantedBy=docker.service`**. Rebuilds **`MPC-GUARD`** per-IP caps for the published TCP ports and SSH. See **Connection guard** below. |

**Compose:** **`docker-compose.relay.yml`** and **`docker-compose.client.yml`** both set **`MPC_AUTH_VPN_PENDING_FILE`** / **`MPC_AUTH_VPN_STATE_FILE`** / **`MPC_AUTH_TELEGRAM_NGROK_*`** and bind-mount **`/var/lib/mpc-auth-docker`**. **`process_config.sh`** copies the relay or client template to **`docker-compose.yml`** and can patch older compose files via **`apply_docker_compose_vpn_env`**.

**Docker Desktop (Windows / macOS):** systemd path units are skipped. The Continuum Desktop installers copy the same apply/enable/disable scripts into **`wsl-desktop/libexec`** or **`macos-desktop/libexec`** and the pending watcher applies **`pending-update.json`**, **`pending-vpn.json`**, and **`pending-telegram-ngrok.json`**. See **`docs/TELEGRAM_WEBHOOK_NGROK.md`** and the Desktop install guides.

**Host packages (VPS / Linux Docker Desktop):** **`wg-quick`** and **`socat`** must be installed on the host. Fresh installs via **`scripts/install-node-linux.sh`** include them (`wireguard` on apt; `wireguard-tools` on pacman, dnf, and zypper). **`install-mpc-auth-docker-systemd.sh`** runs **`scripts/lib/ensure-vpn-host-packages.sh`**, which installs the same tools with apt, pacman, dnf, or zypper when they are missing. **Shadowsocks obfuscation** optionally installs **`shadowsocks-rust`** via **`ensure_shadowsocks_host_packages`** (warn-only — VPN works without it).

### WireGuard VPN — host firewall (UFW + Docker)

On VPS hosts with **UFW active** and **Docker**, `ufw allow 51820/udp` alone is often **not enough**: handshake packets can reach **`eth0`** but WireGuard never completes (client shows **`0 B received`**). **`mpc-auth-vpn-enable.sh`** (via **`scripts/lib/mpc-auth-vpn-wg0-hooks.sh`**) therefore:

1. Opens only the active VPN transport. Direct mode allows **`51820/udp`**. Shadowsocks keeps public UDP **`51820`** dropped and opens only **`8388`**. Unused admin and egress transports are closed. DNS **53** from the VPN CIDR is allowed only when Blocky or dnsmasq is on. It does **not** add **`allow in on wg0`** or management **`8080`** from the VPN CIDR.
2. Inserts **`PostUp` / `PostDown`** **`iptables`** rules under **`[Interface]`** in **`/etc/wireguard/wg0.conf`** (must be **before** **`[Peer]`** — never append at EOF). Those rules drop **`INPUT`** from **`wg0`** except DNS when the filter needs it, drop FORWARD/hairpin from **`wg0`** to this host's public addresses and published node ports, delete any older **`INPUT -i wg0 -j ACCEPT`**, and drop **`wg0`** traffic forwarded into Docker. Admin VPN is full tunnel only (`AllowedIPs = 0.0.0.0/0`) with host NAT on **`wg0`**.

**Provider firewall:** many VPS panels (Contabo, etc.) also filter **inbound UDP 51820** before traffic hits the VM. Open that in the provider panel if tcpdump on the host shows **no** packets on **`51820`**.

**Multi-node groups:** **`GET /vpn/status`** **`endpointHost`** and downloaded client configs use **this node's** public IP (KeyList index + egress IP match in **`nodeAddresses`**), not the relay's first entry. Optional override: **`WireGuard.EndpointHost`** in **`configs.yaml`** (mpc-auth).

**Peer egress (`wg-egress`) — UFW:** like admin **`wg0`**, `ufw status` can list **`51830/udp ALLOW`** while **`ufw-user-input`** has no live rule (especially when UFW was disabled but stale UFW iptables chains remain). **`mpc-auth-vpn-egress-enable.sh`** calls **`mpc_auth_vpn_egress_ensure_ufw_listen_port`**: re-enables UFW when needed, reloads, verifies **`ufw-user-input`**, and opens only the active egress transport. It does **not** add **`allow in on wg-egress`**. Egress peers keep WAN exit only. Host access from **`wg-egress`** is DNS-only when the filter needs it, plus the same Docker/host drop used for **`wg0`**.

**Peer egress (`wg-egress`):** **`GET /vpn/egress/status`** on **ManagementAPIsPort** (**8080**) — localhost only; read-only for the local node app. **`GET /vpn/egress/availableExits`** discovers peer exits via **MQTT** (`VpnEgressStatusRequest` / `VpnEgressStatusReply` on the group relay), using **`KeyList`** pubkeys from **`configs.yaml`** — not HTTP to peer **8080** or PublicDiscoveryPort. **Client config issuance** uses the **MQTT relay** (existing **8883** broker path): consumer **`POST /vpn/egress/requestClientConfig`** on **:8080** (localhost) → **`VpnEgressIssueRequest`** → egress → **`VpnEgressIssueReply`**. **`POST /vpn/egress/issueClientConfig`** remains on management **:8080** (loopback / signed debug only). **`WireGuardEgress.EndpointHost`** in **`configs.yaml`** (auto-set by **`process_config.sh`**) supplies the WireGuard **`Endpoint`** in issued client configs.

**Operator flow:** MPA **VPN Panel** → **`POST /vpn/setEnabled`** → host applies full-tunnel **`wg0`** → download client **`.conf`** → **`wg-quick up`** on the workstation. Node attach stays on the SSH tunnel. The VPN does not expose the management API.

**Do not** edit **`PostUp`** manually at the bottom of **`wg0.conf`**. Re-enable VPN from the panel (or run **`mpc-auth-vpn-enable.sh`**) after **`git pull`** so hooks are regenerated.

### Connection guard (public listeners)

UFW allow rules do not see Docker-published ports. **`scripts/lib/mpc-auth-ddos-guard.sh`** (installed as **`/usr/local/libexec/mpc-auth/mpc-auth-ddos-guard.sh`**) rebuilds the **`MPC-GUARD`** chain and **appends** **`-j MPC-GUARD`** on **`DOCKER-USER`**. It never inserts at the head of that chain, so the **`wg0`** egress **`RETURN`** stays first. **`mpc-auth-ddos-guard.service`** is **`WantedBy=docker.service`**, so a Docker restart applies the jump again. **`process_config.sh`** runs the same script at the end of the host firewall step.

The chain returns immediately for **`lo`**, **`docker0`**, **`br-+`**, **`wg0`**, and **`wg-egress`**, and only matches the WAN interface. WireGuard UDP, Shadowsocks, and an **enabled** udp2raw listen port are not capped. **`Udp2rawEgress.ListenPort`** defaults to **8443** even when that section is absent; **8443** is skipped only while **`mpc-auth-udp2raw-egress.service`** (or the admin udp2raw unit) is active. UDP conntrack timeouts are left alone.

Per source address, only the excess is dropped:

- **22** SSH (`INPUT`, `NEW`, WAN only): 10 concurrent, 10 new/minute, burst 10
- **18080** discovery: 40 concurrent, 20 new/second, burst 40
- **8883** MQTT TLS: 16 concurrent, 2 new/second, burst 8
- **18081** scanner/relayer: the same cap as discovery when it is world-open. When **`RelayerAPIURL`** / **`ScannerAPIURLs`** resolve, other WAN sources are dropped. That is the UFW scope Docker was ignoring.

fail2ban gets an **`sshd`** jail only (`maxretry` 6, `findtime` 10m, `bantime` 1h) in **`/etc/fail2ban/jail.d/mpc-auth-sshd.local`**. **`ignoreip`** is loopback, the configured VPN CIDRs (**`10.8.0.0/24`** and **`10.9.0.0/24`** unless **`configs.yaml`** sets others), and current **`nodeAddresses`** hosts. There is no mosquitto or recidive jail.

**`docker-compose.relay.yml`** does not publish **9001**. **`mosquitto.conf`** has no WebSocket listener; peers stay on **8883**.

On firewalld the script logs that the guard is UFW/iptables-only and exits **2** (the systemd unit treats that as success and does not install rules).

Check: **`sudo iptables -L DOCKER-USER -n -v --line-numbers`** shows the **`wg0`** **`RETURN`** above **`-j MPC-GUARD`**. A normal browser or discovery connection stays under the cap; only the excess from one address is dropped.

Windows and macOS Docker Desktop nodes do not use this iptables chain. The same plan (**`mpc-auth-ddos-guard.sh --print-plan`**) is applied on the host, where the real source address is still visible: **`macos-desktop/mpc-auth-firewall-macos.sh`** (pf on the router-facing interface) and **`wsl-desktop/mpc-auth-firewall.ps1`** (Windows Firewall allows, plus a one-hour SSH block after repeated failed logins). Windows Firewall cannot cap connections per address. VPN interfaces are not the filtered interface. SSH stays reachable from the public internet.

### Shadowsocks transport obfuscation (optional)

When the VPN Panel enables **`obfuscation: shadowsocks`** (mpc-auth writes **`pending-vpn.json`** with that field):

1. **`mpc-auth-vpn-enable.sh`** starts **`mpc-auth-shadowsocks.service`** (**`ssserver`**) and adds **`iptables`** **`DROP`** for public UDP **`51820`** (non-loopback).
2. UFW allows **`Shadowsocks.ListenPort`** (default **`8388`**) TCP+UDP instead of **`51820/udp`**.
3. Operators download **`sslocal`** tunnel JSON + modified WireGuard client config from **`POST /vpn/clientConfig`**.
4. Client workflow: **`sslocal -c continuum-sslocal.json`**, then **`wg-quick up`** (Endpoint **`127.0.0.1:51821`**).

Requires **shadowsocks-rust** on the host (**`ensure_shadowsocks_host_packages`** — optional, warn-only at install). See **`docs/references/MPC_AUTH_VPN_SHADOWSOCKS.md`** and **`docs/references/API_IMPLEMENTATION.md`** (Shadowsocks section).

**Provider firewall:** open **TCP+UDP 8388** (or configured SS port), not UDP 51820, when obfuscation is active.

### Update script behavior

1. Reads optional `/etc/default/mpc-auth-docker` (`MPC_AUTH_CONTAINER_NAME`, **`MPC_AUTH_EXPECTED_DIGEST`**, `MPC_AUTH_POST_UPDATE_CMD`, …).
2. **`git pull`** in **`MPC_AUTH_COMPOSE_WORKDIR`** as the checkout owner (or parent directory owner when the repo is root-owned), via **`runuser`** / **`su`**, so SSH/credential helpers match the home user — not as root. Runs on **full** and **`restartOnly`** updates. Before the pull, the script returns **`mosquitto/config`** and the tracked **`mosquitto.conf`** files to that owner, because the Mosquitto container otherwise leaves those paths owned by uid **1883**. Certs stay readable by the broker. Skipped when **`MPC_AUTH_SKIP_GIT_PULL=1`** or the path is not a git repo. On failure the oneshot writes a failed update status, recreates the previous app container so draining clears, and exits before Docker pull (full update) or before restart/recreate (**`restartOnly`**).
2a. **Host libexec + systemd units** (unless **`MPC_AUTH_SKIP_SYSTEMD_SYNC=1`** or **`PROCESS_CONFIG_SKIP_SYSTEMD=1`**): when mpc-auth systemd units are already under **`/etc/systemd/system/`**, runs **`${MPC_AUTH_COMPOSE_WORKDIR}/systemd/install-mpc-auth-docker-systemd.sh --no-env`** so **`/usr/local/libexec/mpc-auth/*.sh`** and unit files match the pulled repo (**`/etc/default/mpc-auth-docker`** is preserved). Failures are warnings only — Docker pull/restart continues.
2b. **Relay/client compose sync** (unless **`MPC_AUTH_SKIP_COMPOSE_ROLE_SYNC=1`**): **`mpc-auth-sync-compose-role.sh`** → **`process_config.sh --sync-compose-role-only`** copies **`docker-compose.relay.yml`** or **`docker-compose.client.yml`** to **`docker-compose.yml`** from **`configs.yaml`**. When the role **changes** (promotion or demotion) or **mosquitto** is missing on a relay, the update script runs **`docker compose up -d`** on the **full** stack (**`--remove-orphans`** when the role changed, so demoted nodes stop the old **mosquitto** container). The same sync opens MQTT **8883** on a new Relay and closes it on a demoted node. After restart, peers fetch the new Relay certificate and MQTT login while discovery is Open.
3. If the named container exists, records `docker inspect … .Config.Image`, then `docker stop` and `docker rm`. If **`MPC_AUTH_CONTAINER_NAME`** does not match the live container, a **warning** is printed and stop/rm is skipped — post-pull compose still runs **`up -d --no-deps --force-recreate`** so only the app service is replaced and the process actually restarts.
4. If an old image ref was recorded, runs `docker rmi --force` on it (ignore failure if already gone).
5. Runs `docker pull "${MPC_AUTH_IMAGE}:${TAG}"`.
6. If **`MPC_AUTH_EXPECTED_DIGEST`** (or **second CLI argument**) is set, compares **`docker image inspect … RepoDigests`** to that **`sha256:`** value; on mismatch exits **1** — **compose is skipped**.
7. **Compose image tag:** templates use **`image: ${MPC_AUTH_COMPOSE_APP_IMAGE:-continuumdao/mpc-auth:latest}`**. The script pulls **`${MPC_AUTH_IMAGE}:${TAG}`** (e.g. **`v1.1.1`**). Before **`compose up`**, it runs **`docker tag`** so **`${MPC_AUTH_IMAGE}:latest`** (or **`MPC_AUTH_COMPOSE_IMAGE_REF`**) points at the verified pull; otherwise **`up --force-recreate`** would still run the previous **`latest`** layers. Set **`MPC_AUTH_SKIP_RETAG_LATEST=1`** to skip.
8. Compose after pull (**digest must pass first**):
   - If **`MPC_AUTH_POST_UPDATE_CMD`** is **non-blank**, runs it verbatim (non-zero exit fails the unit).
   - If **unset/blank**, requires **`MPC_AUTH_COMPOSE_WORKDIR`**, then runs **`docker compose up -d --no-deps --force-recreate &lt;service&gt;`** (or **`docker-compose`** v1 equivalent) after **`cd`**, so the service container is always recreated even when step 3 skipped stop/rm — **without recreating dependency services** (avoids accidental Mongo teardown). **`MPC_AUTH_COMPOSE_SERVICE`** defaults to **`app`**.
9. **Companion continuumdao-node-app:** when **`MPC_AUTH_UPDATE_NODE_APP=1`** (default) and **`NODE_APP_IMAGE`** is set, looks up Docker Hub’s newest **`vMAJOR.MINOR.PATCH`** and pulls that tag. **`NODE_APP_TAG`** is not the pull target (a stale pin is ignored). If Hub cannot be reached, it falls back to **`NODE_APP_TAG`**. The pulled tag is pinned with a one-shot compose override and **`dashboard`** is recreated with **`--pull never`**, so Compose cannot keep the previous image just because the compose file still says **`:latest`**. If the container is still not that image, it is removed and created again. If it still does not start on the pulled image, the previous image is tagged back and started, and the status says the node app did not update.
10. **Companion MCP server:** same as the node app, for **`MCP_SERVER_IMAGE`** / **`continuum-mcp`**. **`MCP_SERVER_TAG`** from **`configs.yaml`** **`ContinuumMcpServer.Tag`** (synced into **`/etc/default/mpc-auth-docker`** by **`process_config.sh`**) is ignored when Hub answers. A deleted pin such as **`v1.3.14`** is not pulled.
11. **Prune old images:** after a successful full update (not **`restartOnly`**), removes unused images for **mpc-auth** and the companion repos — superseded version tags (e.g. **`v1.2.6`**) and dangling **`<none>`** layers from same-tag digest bumps — while keeping the verified/pulled refs, compose **`:latest`**, and any image still referenced by a container. If the new IMAGE ID did not change, prune leaves the running image alone. Set **`MPC_AUTH_PRUNE_OLD_IMAGES=0`** in **`/etc/default/mpc-auth-docker`** to disable.

**Docker Compose v2 vs legacy `docker-compose` v1:** Prefer the **`docker compose`** plugin (v2). Distro **`docker-compose`** 1.29.x often hits **`KeyError: 'ContainerConfig'`** on modern Docker engines when recreating containers with images that lack the legacy field — install [Compose v2](https://docs.docker.com/compose/install/linux/) on the host if you see that traceback.

For production upgrades, call **`POST /updateMpcAuth`** (while draining) with the target tag, then apply the digest on the host using **one** of [Run](#run) (script with 2nd argument is enough—no `/etc/default` edit).

## Install (typical)

### Via `process_config.sh` (optional)

After MQTT certificate steps complete, **`./process_config.sh`** may offer (**[Y/n]**, default **Yes**):

- **Fresh host:** install units + **`/etc/default/mpc-auth-docker`** via **`systemd/install-mpc-auth-docker-systemd.sh`** (requires **`sudo`**).
- **Already installed:** re-copy scripts + **`*.service`** with **`--no-env`** (keeps **`/etc/default`**) then **`daemon-reload`**, **[Y/n]** default **Yes**.
- **Every run:** if **`/etc/default/mpc-auth-docker`** exists, **`MPC_AUTH_COMPOSE_WORKDIR`** is set to the **absolute path of this mpc-config directory** (so moving/recloning the repo and re-running **`process_config.sh`** updates the path for **`mpc-auth-docker-pending-update`** / compose).
- **Every run (unless `--no-systemd`):** if **`mpc-auth-docker-restart.service`** or **`mpc-auth-docker-pending-update.service`** or **`mpc-auth-docker-pending-reboot.service`** is already under **`/etc/systemd/system/`**, **`process_config.sh`** runs **`install-mpc-auth-docker-systemd.sh --no-env`** so **`/usr/local/libexec/mpc-auth/*.sh`** and unit files match the repo (**`git pull` alone does not update those copies**).
- **Optional:** **`systemctl start mpc-auth-docker-restart.service`** (**restarts mpc-auth container**) **[Y/n]** default **Yes**.

Skip prompts: **`--no-systemd`** or **`PROCESS_CONFIG_SKIP_SYSTEMD=1`**. Non-interactive install: **`--install-mpc-auth-systemd`** or **`PROCESS_CONFIG_INSTALL_SYSTEMD=1`**.

### After `git pull` (repo up to date ≠ host scripts up to date)

**`systemd` runs the installed files under `/usr/local/libexec/mpc-auth/`**, not the copies next to your clone in **`~/mpc-config/systemd/`**. Pulling newer **`mpc-config`** does not replace those by itself.

**`mpc-auth-docker-update.sh`** (Maintenance **`POST /updateMpcAuth`** and **`restartOnly`**) runs **`install-mpc-auth-docker-systemd.sh --no-env`** after **`git pull`** when mpc-auth systemd units are already installed — same sync as **`process_config.sh`**, without a separate manual step.

**`./process_config.sh`** (without **`--no-systemd`**) also runs **`install-mpc-auth-docker-systemd.sh --no-env`** automatically when **`mpc-auth-docker-restart.service`**, **`mpc-auth-docker-pending-update.service`**, or **`mpc-auth-docker-pending-reboot.service`** is already installed — so **`git pull` → `process_config.sh`** refreshes libexec and unit files (**`/etc/default/mpc-auth-docker`** is preserved).

Manual one-liner if you only want scripts:

```bash
cd /path/to/mpc-config/systemd
sudo ./install-mpc-auth-docker-systemd.sh --no-env
```

**`--no-env`** keeps your existing **`/etc/default/mpc-auth-docker`**. Re-run **`./process_config.sh`** from that clone if you rely on it syncing **`MPC_AUTH_COMPOSE_WORKDIR`**, or set **`MPC_AUTH_COMPOSE_WORKDIR`** and **`MPC_AUTH_CONTAINER_NAME`** manually to match **`docker ps`**.

### Manual

From this directory (`mpc-config/systemd/` in the repo):

```bash
sudo ./install-mpc-auth-docker-systemd.sh
sudoedit /etc/default/mpc-auth-docker   # tweak container name / image only if differs from bundled defaults
```

Manual install (same result):

```bash
sudo mkdir -p /usr/local/libexec/mpc-auth
sudo install -m 0755 mpc-auth-docker-restart.sh mpc-auth-docker-update.sh mpc-auth-apply-pending-update.sh mpc-auth-apply-pending-reboot.sh /usr/local/libexec/mpc-auth/
sudo cp mpc-auth-docker.env /etc/default/mpc-auth-docker
sudoedit /etc/default/mpc-auth-docker   # tweak MPC_AUTH_CONTAINER_NAME / MPC_AUTH_IMAGE if your `docker ps` NAMES differ

sudo cp mpc-auth-docker-restart.service mpc-auth-docker-update@.service mpc-auth-docker-pending-update.path mpc-auth-docker-pending-update.service mpc-auth-docker-pending-reboot.path mpc-auth-docker-pending-reboot.service /etc/systemd/system/
sudo mkdir -p /var/lib/mpc-auth-docker/applied && sudo chmod 0755 /var/lib/mpc-auth-docker /var/lib/mpc-auth-docker/applied
sudo systemctl daemon-reload
sudo systemctl enable --now mpc-auth-docker-pending-update.path
sudo systemctl enable --now mpc-auth-docker-pending-reboot.path
```

### Run

**Preferred (digest from API, no `/etc/default` edit):** pass **`registryDigest`** as the **second argument** (tag = first arg, same tag you sent to **`POST /updateMpcAuth`**):

```bash
sudo /usr/local/libexec/mpc-auth/mpc-auth-docker-update.sh v1.1 sha256:216dbe264b1f9b8528dff053cb333958952251d3002a544e9261da06efa43aac
```

Alternative (same effect, env for one process only):

```bash
sudo env MPC_AUTH_EXPECTED_DIGEST='sha256:216dbe264b1f9b8528dff053cb333958952251d3002a544e9261da06efa43aac' \
  /usr/local/libexec/mpc-auth/mpc-auth-docker-update.sh v1.1
```

**Via systemd template** (digest must be in **`/etc/default/mpc-auth-docker`** as **`MPC_AUTH_EXPECTED_DIGEST=…`**, or omit digest and accept the script warning):

```bash
# 1) Drain (API), 2) POST /updateMpcAuth { tag } → optional: set digest in /etc/default OR use direct script invocation above
sudo systemctl start 'mpc-auth-docker-update@latest.service'

# Simple restart (same image) after maintenance gate — no registry pull:
sudo systemctl start mpc-auth-docker-restart.service

# Update without digest verification — script warns; avoid in prod:
sudo systemctl start 'mpc-auth-docker-update@v1.1.service'
```
### Troubleshooting restart failures

If **`systemctl start mpc-auth-docker-restart.service`** fails but **`sudo docker ps`** shows your app container:

1. **`docker ps` NAMES** must equal **`MPC_AUTH_CONTAINER_NAME`** in **`/etc/default/mpc-auth-docker`**, unless the restart script finds a **single** container whose **Image** column contains **`mpc-auth`** — then it uses that automatically (Compose project prefixes differ by clone path; e.g. **`otherdir-app-1`** vs **`mpc-config-app-1`**). If **more than one** such image container exists, set **`MPC_AUTH_CONTAINER_NAME`** explicitly.
2. **`MPC_AUTH_RESTART_STRICT=1`** in **`/etc/default/mpc-auth-docker`** disables that auto-pick and always uses **`MPC_AUTH_CONTAINER_NAME`** only.
3. Re-sync defaults: **`sudo nano /etc/default/mpc-auth-docker`**, set **`MPC_AUTH_CONTAINER_NAME`** to your **`NAMES`** column exactly, **or** re-run **`install-mpc-auth-docker-systemd.sh`** **without** **`--no-env`** after pulling this repo so the bundled env replaces the old file (**back up** first).
4. After changing the script under **`/usr/local/libexec/mpc-auth/`**, ensure you copied the updated **`mpc-auth-docker-restart.sh`** from this repo (install script or **`sudo install -m 0755 ...`**).

## Permissions

- Default units assume **root** can use the Docker socket. If your policy uses the **docker** group without root, add `Group=docker` (and appropriate `User=`) in a **drop-in** under `/etc/systemd/system/…d/`.
