# Host firewall and `process_config.sh`

By default, **`process_config.sh`** reconciles the host **`ufw`** rules (when **`ufw`** is installed) to the current node role and **`configs.yaml`**. It removes stale Continuum allows from earlier installs, then adds the current baseline. Exact ports come from **`configs.yaml`**.

## Skipping the step

- **`--no-firewall`**: skips all **`ufw`** reconcile and allow logic. The script warns that this is a poor choice for production or financial MPC nodes—you should still configure **ufw**, **nftables**, or **cloud security groups** yourself.

## Ports and rules (typical defaults)

Read from **`configs.yaml`** where noted:

| Purpose | Default / source | Notes |
|--------|------------------|--------|
| SSH | **22/tcp** | Added first to reduce lockout risk if you later **`ufw enable`**. World-open SSH is removed when the Node-page SSH allowlist is enabled. |
| Public discovery | **`PublicDiscoveryPort`** (often **18080**) | Discovery HTTP. |
| Scanner / relayer | **`ScannerRelayerPort`** (default **0**) | Inactive unless set to a non-zero port with configured sources. Leftover **18081** allows are removed. |
| Management API | **`ManagementAPIsPort`** (export as **`MANAGEMENT_PORT`**) | **Not** opened in **`ufw`** unless **`UFW_OPEN_MANAGEMENT_PORT=1`**. A leftover public allow is removed. |
| MQTT TLS (relay only) | **8883/tcp** | Opened only when the node is the **relay**. A leftover client-node allow is removed. |
| Dashboard / Browser HTTPS / MCP | **3333**, **8443**, **8446** | Not opened. Leftover public allows are removed. **8443** stays only if udp2raw egress is the active transport. |

## Management API port

By default, **`process_config.sh`** does **not** add **`ufw allow`** for **`ManagementAPIsPort`**. Use **`127.0.0.1:$MANAGEMENT_PORT:$MANAGEMENT_PORT`** in **`docker-compose`**, **SSH tunnel**, **VPN**, or **cloud security groups** for access.

To add a host **`ufw`** rule for the management port (e.g. co-located tooling or a chosen network path):

```bash
UFW_OPEN_MANAGEMENT_PORT=1 ./process_config.sh
```

## Scanner / relayer scoped rules

Scanner/relayer stay inactive by default. **`process_config.sh`** does not fill empty **`RelayerAPIURL`** or **`ScannerAPIURLs`**, and it does not open **`ScannerRelayerPort`** when that port is **0**.

When **`ScannerRelayerPort`** is set and distinct from other listeners, the script tries to resolve **IPv4 sources** from:

- **`PreSigningVerification.RelayerAPIURL`**
- **`ScannerAPIURLs`**

For each resolved source it runs **`ufw allow from <ip-or-cidr> to any port <ScannerRelayerPort>`**. World-open scanner rules and sources that are no longer configured are deleted first. If **no** sources resolve (or **`python3`** is missing for resolution), the script leaves the scanner/relayer port **closed**.

That **`python3`** is whatever is on the **host PATH** for **`process_config.sh`**’s helper logic—not **`$MPA_PATH/.venv/bin/python`** (the MPA signing/agent venv; see **[`docs/skill/SKILL.md`](../skill/SKILL.md)** **Python dependencies**).

## Dual stack

Ubuntu often has **IPv6 enabled** in **`/etc/default/ufw`**, so a plain **`ufw allow <port>/tcp`** may add **IPv4 and IPv6** rules. Adjust manually if you need IPv4-only listeners.

## Enabling `ufw`

If **`ufw`** is **inactive**, the script warns and may prompt (when a TTY is available) to run **`sudo ufw enable`**. Confirm **SSH (22)** is allowed before enabling, or you risk locking yourself out.

## Loopback MongoDB (non-root outbound drop)

**`docker-compose*.yml`** publishes Mongo on **`127.0.0.1:27017`**. Ordinary UFW “allow inbound” rules do **not** stop **local processes** owned by non-root OS users from opening **`mongodb://127.0.0.1:27017`**.

After the usual **`process_config.sh`** UFW allow rules are applied (unless **`--no-firewall`**), an extra step installs a **`ufw-after-output`** line in **`/etc/ufw/after.rules`**: **`DROP`** on TCP to **`127.0.0.1/32`** port **27017** from any **effective UID ≠ root**. (UFW restores **`after.rules`** before **`user.rules`**, so rules in **`ufw-user-output`** in that file fail **`iptables-restore`**.)

- **Purpose:** complement **MongoDB authentication** (see **`README`** and **`.env.example`**) against **same-host UID** misuse (including AI agents running as normal users).

- **`docker-compose` networking:** mpc-auth **`app`** talks to **`mongodb:27017` on the bridge**; host loopback **`127.0.0.1:27017`** is for **`mongosh` / tools from the OS**. This rule blocks **non-root** access on that host loopback path only.

- **Disable:** set **`APPLY_LOOPBACK_MONGO_OWNER_FW=0`** before running **`process_config.sh`**.

- **Custom port:** set **`MONGO_LOOPBACK_FW_PORT`** if the host publish port differs from **27017**.

- **Not UFW / no `*filter` anchor:** if **`/etc/ufw/after.rules`** cannot be patched (unusual layout), add an equivalent **`iptables`** / **`nftables`** rule yourself and document it for your image.

## See also

- **`./process_config.sh --help`** — **Host firewall** subsection.
- **`configs.yaml`** — **`ManagementAPIsPort`**, **`PublicDiscoveryPort`**, **`ScannerRelayerPort`**, **`PreSigningVerification`**, **`ScannerAPIURLs`**.
