# API Implementation Documentation

## Overview

The Distributed Auth Management API provides a RESTful interface for managing MPC (Multi-Party Computation) nodes, key generation, signing operations, and system monitoring. The API is implemented using the Gin web framework and follows a consistent response format.

**CGGMP24 / FROST (givre) / Rust:** For **`ecdsaMpcProtocol`** on **`POST /keyGenRequest`**, **`GET /version`** (`cggmp24UpstreamGitRev`, **`givreUpstreamGitRev`**), FROST **ed25519** / **bitcoin-taproot** keygen/sign, CGGMP24 **stark** keygen/sign, **`POST /keyGenEjectRequest`** (secp256k1 CGGMP24, FROST **ed25519**, FROST **bitcoin-taproot**, stark CGGMP24), and export routes **`POST /getEthereumPrivateKey`**, **`POST /getBitcoinPrivateKey`**, **`POST /getEd25519PrivateKey`**, **`POST /getTaprootPrivateKey`**, **`POST /getStarkPrivateKey`**, and optional **`-tags rust`** builds, see **[`CGGMP24_AND_RUST_BUILD.md`](./CGGMP24_AND_RUST_BUILD.md)** and sibling repo **mpc-auth** `docs-internal/FROST_ROADMAP.md`.

## Architecture

### Base URL
- Management port: `ManagementAPIsPort` in `configs.yaml` (export as `MANAGEMENT_PORT`)
- Base path: `/`
- Swagger UI: `/swagger/index.html` (if docs are enabled)
- Environment form for automation: `"$MPC_AUTH_URL:$MANAGEMENT_PORT"` where `MPC_AUTH_URL` is host-only (for example `http://127.0.0.1` or `http://<IP>`) and `MANAGEMENT_PORT` is numeric.
- Many curl examples below use `$MPC_AUTH_URL:$MANAGEMENT_PORT` as a placeholder; replace with `"$MPC_AUTH_URL:$MANAGEMENT_PORT"` in real deployments.

<a id="public-discovery-http"></a>
### Public discovery HTTP
If **`PublicDiscoveryPort`** is set in `configs.yaml` (env `PublicDiscoveryPort`) **and** it differs from **`ManagementAPIsPort`**, the node starts an additional HTTP listener on that port with a **minimal** surface (no full management API, **no scanner/relayer routes**, **no VPN egress routes**): **`GET /version`**, **`GET /getNodeKey`**, **`GET /health`** (reduced payload), **`GET /getRelayMqttCA`**, and **`GET /getRelayMqttAuth`** (relay node only; Open by default: configured peer IPs only; Closed when **`restrictRelayMqttCAAccess`** is true: every caller refused). This lets peers and Node Map find the node on the internet (e.g. port **18080**) while keeping **`$MANAGEMENT_PORT`** private. When **`PublicDiscoveryPort`** equals **`ManagementAPIsPort`**, a single listener serves the full API.

**Not on PublicDiscoveryPort:** management identity reads (`GET /getNodeMgtKey`, `GET /getPublicMgtKey`, `GET /getAllowedEd25519MgtKeys`, `GET /getPreferredSigner`, `GET /getPreferredKeyGen`, `GET /getBitcoinSecurityDefault`), scanner governance GETs (`GET /getKeyGenResultById`, `GET /listNewGroupRequests`, new-group result GETs, etc.), relayer signing/admin POSTs, and **peer egress VPN** routes (`GET /vpn/egress/status`, `GET /vpn/egress/consumerAccess`, etc.) — those use **`ManagementAPIsPort`** (see [Scanner/relayer HTTP](#scanner-relayer-http) and [Peer egress VPN](#peer-egress-vpn-wg-egress)). Operators reach those reads over the SSH tunnel to **8080**.

**Public `GET /health`** returns overall status, MQTT connected/channel/readiness, Mongo connected, and subscription topics plus connected flags. It omits VPN state, CA file paths, broker URLs, client IDs, and group IDs. Full health remains on **`ManagementAPIsPort`**.

**`GET /getNodeMgtKey`** returns the configured **`NodeMgtKey`** (Ethereum management address from `configs.yaml` / env) as a JSON string in **`data`**. It is served on **`ManagementAPIsPort`**. Use it with **`GET /getNodeMgtKeyNonce`** for Ethereum wallet management signing (`personal_sign`).

**`GET /getPublicMgtKey`** returns the same Ed25519 public keys as the allow-list for management auth (config **`PublicMgtKey`** plus keys from **`POST /addManagementKey`**), as a JSON array of 64-hex strings (no labels). It is served on **`ManagementAPIsPort`**.

<a id="scanner-relayer-http"></a>
### Scanner/relayer HTTP
**`ScannerRelayerPort`** (env `ScannerRelayerPort`, default **18081** in sample configs) is a **dedicated** HTTP listener for **c3caller-scanner** and **c3caller-relayer**. **Required** for scanner/relayer use: set a port **distinct** from **`PublicDiscoveryPort`** and **`ManagementAPIsPort`** so mpc-auth can bind a separate listener.

When split, this port carries:

- **Scanner governance GETs:** `GET /getKeyGenResultById`, `GET /getNewGroupRequestById`, `GET /listNewGroupRequests`, `GET /getNewGroupResultById`, `GET /getGroupResultById`
- **Relayer signing/admin:** `POST /signRequest`, sign polling GETs, `POST /updateRelayer`, `POST /admin/registerRelayer`, relayer admin GETs

The full management API (including the same routes for local admin) remains on **`ManagementAPIsPort`**. **`PublicDiscoveryPort`** never serves scanner/relayer routes (legacy bundling on discovery was removed).

**MySQL `mpc_config.port`:** c3caller-scanner / relayer clients must target **`ScannerRelayerPort`** (typically **18081**). Rows still using **18080** should be updated, e.g. `UPDATE mpc_config SET port=18081 WHERE port=18080;`

**Firewall:** `process_config.sh` adds **scoped** UFW allow rules on **`ScannerRelayerPort`** from **`ScannerAPIURLs`** and the host parsed from **`PreSigningVerification.RelayerAPIURL`** (see `configs.yaml`). **18081** is source-scoped or closed; it is not a public operator attach port.

### Response Format

All endpoints return a standardized `APIResponse` structure:

```json
{
  "code": 0,        // 0 = success, 1 = error
  "error": "",      // Error message (empty if success)
  "data": {}        // Response data (varies by endpoint)
}
```

<a id="effective-ecdsa-mpc-protocol"></a>
### `effectiveEcdsaMpcProtocol` (read-only)

Keygen and sign **GET** responses include **`effectiveEcdsaMpcProtocol`** when the implementation can classify the key’s secp256k1 MPC stack:

- **`"cggmp24"`** for **secp256k1** (default for new keys; omit `ecdsaMpcProtocol` or set `"cggmp24"` at keygen).
- **`"gg18"`** only for **legacy Mongo rows** created before GG18 removal — new keygen rejects `"gg18"`; signing on legacy keys fails closed (mandatory re-key).

**Omitted or empty** for **ed25519**, **bitcoin-taproot**, and other non-ECDSA key types.

Schnorr keys also expose **`effectiveSchnorrMpcProtocol`**: **`"givre"`** for **ed25519** and **bitcoin-taproot** (Lockness FROST). Empty for secp256k1.

This field is **computed for JSON only** (not stored as its own MongoDB column). The keygen request body may still carry **`ecdsaMpcProtocol`** as sent at **`POST /keyGenRequest`**; use **`effectiveEcdsaMpcProtocol`** / **`effectiveSchnorrMpcProtocol`** in clients when branching on which MPC runtime applies.

**Where it appears:** [`GET /listKeyGenRequests`](#get-listkeygenrequests), [`GET /getKeyGenRequestById`](#get-getkeygenrequestbyid), [`GET /getKeyGenResultById`](#get-getkeygenresultbyid), **`GET /getGlobalNonceByKeyGenId`** (inside **`data`**), **`GET /listSignRequests`**, **`GET /getSignRequestById`**, **`GET /listSignRequestsReady`**, **`GET /getSignResultById`**, **`GET /listSignResults`**.

<a id="key-eject-export-endpoints"></a>
For **ejected** keys ([`POST /keyGenEjectRequest`](#post-keygenejectrequest)), [`GET /getKeyGenResultById`](#get-getkeygenresultbyid) still returns public metadata, **`status`**: **`ejected`**, persisted **`keygenresultstatus`**: **`ejected`**, and **`ejectedat`** when present; MPC share material (**`savedata`**, and for secp256k1 **`cggmp24aux`**) is cleared on nodes that finalized. The raw scalar is not returned on this GET — use the key-type-specific export POST for a node that stored the export blob:

| Key type | Export endpoint |
|----------|-----------------|
| **`secp256k1`** (CGGMP24) | [`POST /getEthereumPrivateKey`](#post-getethereumprivatekey), [`POST /getBitcoinPrivateKey`](#post-getbitcoinprivatekey) |
| **`ed25519`** (FROST/givre) | [`POST /getEd25519PrivateKey`](#post-geted25519privatekey) |
| **`bitcoin-taproot`** (FROST/givre) | [`POST /getTaprootPrivateKey`](#post-gettaprootprivatekey) |
| **`stark`** (CGGMP24) | [`POST /getStarkPrivateKey`](#post-getstarkprivatekey) |

On [`GET /listKeyGenRequests`](#get-listkeygenrequests) / [`GET /getKeyGenRequestById`](#get-getkeygenrequestbyid), the request row’s effective **`status`** is also **`ejected`** when the result row is tombstoned; use **`filter=ejected`** to list those requests.

<a id="bitcoin-p2wpkh-mainnet-address"></a>
### Bitcoin P2WPKH derived addresses (`bitcoinp2wpkhmainnet`, `bitcoinp2wpkhtestnet`, `bitcoinp2wpkhsignet`) (read-only)

For **secp256k1** keygen results whose **`pubkeyhex`** is present, [`GET /getKeyGenResultById`](#get-getkeygenresultbyid) and each **`keyGens[]`** element from **`GET /getAllGroupIds`** include these fields when derivable. All three are native **SegWit v0** (**P2WPKH**) **Bech32** encodings computed from the same uncompressed **x‖y `pubkeyhex`** as **`ethereumaddress`**, using **`chaincfg`** from **btcd** (mainnet, **TestNet3**, **SigNet**). They are persisted on the keygen result document when pubkey material is saved; [`GET /getKeyGenResultById`](#get-getkeygenresultbyid) and **`GET /getAllGroupIds`** **recompute** them so legacy rows without these columns still return consistent values.

| JSON field | Network | Typical prefix |
|-----------|---------|----------------|
| **`bitcoinp2wpkhmainnet`** | Bitcoin mainnet | **`bc1q…`** |
| **`bitcoinp2wpkhtestnet`** | Bitcoin TestNet3 | **`tb1…`** |
| **`bitcoinp2wpkhsignet`** | Bitcoin Signet | **`tb1…`** in this stack (SigNet witness HRP **`tb`** in **btcd** — for a given pubkey the string often **matches** **`bitcoinp2wpkhtestnet`** exactly; discriminate by context / params, not by Bech32 HRP alone) |

Regtest is **not** exposed as a dedicated API field. **Low-`s`** normalization for ECDSA completions follows the node’s Bitcoin compatibility layer so encodings remain spendable where low-`s` is required.

<a id="ed25519-derived-addresses"></a>
### ed25519 derived addresses (`solanaaddress`, `sorobanaddress`, `nearaddress`, `tonaddress`, `suiaddress`) (read-only)

For **`ed25519`** FROST keygen results, [`GET /getKeyGenResultById`](#get-getkeygenresultbyid) and **`GET /getAllGroupIds`** `keyGens[]` may include:

| JSON field | Chain | Format |
|-----------|--------|--------|
| **`solanaaddress`** | Solana | Base58-encoded 32-byte ed25519 pubkey |
| **`sorobanaddress`** | Stellar / Soroban | Stellar strkey account (`G…`) |
| **`nearaddress`** | NEAR | Implicit account — lowercase 64-hex pubkey |
| **`tonaddress`** | TON | Wallet v4-style base64url address |
| **`suiaddress`** | Sui | `0x` + 64 hex — BLAKE2b-256 of `0x00 \|\| pubkey` (Ed25519 scheme flag) |

All are derived from **`pubkeyhex`** (64 hex) at keygen save and backfilled on GET when missing. Omitted or empty for **secp256k1** and **bitcoin-taproot** keys.

<a id="bitcoin-p2tr-mainnet-address"></a>
### Bitcoin Taproot derived addresses (`bitcoinp2trmainnet`, `taprootinternalpubkeyhex`) (read-only)

For **`bitcoin-taproot`** FROST keygen results, [`GET /getKeyGenResultById`](#get-getkeygenresultbyid) and **`GET /getAllGroupIds`** may include:

| JSON field | Meaning |
|-----------|---------|
| **`taprootinternalpubkeyhex`** | x-only internal key *P* (64 hex) from DKG |
| **`bitcoinp2trmainnet`** | Pay-to-Taproot output key *Q* (x-only, 64 hex) after BIP-341 tap tweak with empty script tree; mainnet **`bc1p…`** address when derivable |

Signing uses the **BIP-340** digest of the spend (32-byte message hash). Requires mpc-auth built with **`-tags rust`** and givre FFI.

### Logging

All API requests are logged using the node's logger with the format:
```
Client: <IP> Called API: <package>.<function>
```

<a id="management-signatures-nodekey"></a>
### Management signatures (`nonce`, `clientSig`, `nodeKey`)

Authenticated management **POST** bodies that embed **`NodeMgtKeySig`** use this JSON envelope (field names are **lowercase**):

```json
{
  "nonce": 0,
  "clientSig": "",
  "nodeKey": "<128-hex from GET /getNodeKey>"
}
```

- **`nonce`**: anti-replay counter from **`GET /getNodeMgtKeyNonce`** (Ethereum **NodeMgtKey**) or **`GET /getPublicMgtKeyNonce`** (Ed25519; add **`?publicKey=`** for added keys).
- **`clientSig`**: management proof. For verification the server marshals the **same JSON with `clientSig` cleared** (`""`), then checks the signature you send in **`clientSig`**. **Ed25519:** 128 hex from an allowed management key. **Ethereum:** EIP‑191 **`personal_sign`** on **`signedMessage`** when the endpoint supports that dual mode (e.g. **`POST /addManagementKey`**).
- **`nodeKey`**: **required** on JSON payloads. Must equal this node's MPC public key from **`GET /getNodeKey`** (128 hex, no **`0x`**). Binds the signature to this node so it cannot be replayed on another node that shares the same management key.

**Legacy `Nonce` / `Sig` / `sig` field names are no longer accepted** on **`NodeMgtKeySig`** routes.

**Non-JSON signed payloads:** Some endpoints sign an opaque string (e.g. **`POST /configUpdateImplement`** prefixed line, **`caCertPem`** for **`POST /postMSQTTKey`**). Include **`nodeKey`** in the JSON request body (validated separately); the signed bytes are not JSON.

**Swagger:** **`node.NodeMgtKeySig`** and endpoint schemas in **`swagger.yaml`** / **`docs/swagger.json`** (mpc-auth and mpc-config).

<a id="browser-https-and-loopback-http-jwt"></a>
<a id="operator-attach-ssh-tunnel"></a>
### Operator attach (SSH tunnel)

Remote operators attach with an **SSH tunnel** to the node-hosted app **`127.0.0.1:3333`**, management **`127.0.0.1:8080`**, and discovery **18080**. Dashboard **3333** is loopback-only. Management **8080** is loopback-only. Browser HTTPS **:8443** and loopback JWT **:8445** are removed.

```bash
ssh -N \
  -L 127.0.0.1:3333:127.0.0.1:3333 \
  -L 127.0.0.1:8080:127.0.0.1:8080 \
  -L 127.0.0.1:18080:127.0.0.1:18080 \
  user@YOUR_NODE_PUBLIC_IP
```

Sensitive local routes that previously used a read JWT now require a **loopback** client (`RemoteAddr` or `Host` **`127.0.0.1` / `localhost` / `::1`**). That includes **`POST /signLocalEd25519Message`**, **`GET /localEd25519PrivateKeyAvailable`**, forum session reads/writes, and Railgun browser routes such as **`GET /getKeyGenRailgun`**. Agent chat, cron reads, and webhook reads are served on the loopback management port over the SSH tunnel.

**Public discovery** (**18080**) stays public. **Scanner/relayer** (**18081**) is source-scoped or closed. **MQTT TLS** (**8883**) is relay-only. Admin VPN is **full tunnel only** and is a **network path only** — it cannot reach the node API, agent, or SSH.

## Quick Reference: All Endpoints

Jump to detailed descriptions in [Endpoint Categories](#endpoint-categories) below. Maintenance and host apply helpers: [Restart quiescence](#restart-quiescence-maintenance-detail).

### Node Information
- [`GET /version`](#get-version) - Get node version
- [`GET /getMachineInfo`](#get-getmachineinfo) - Get machine information (CPU, memory, disk)
- [`GET /getNodeKey`](#get-getnodekey) - Get node public key (node ID)
- [`GET /getNodeMgtKey`](#get-getnodemgtkey) - Get node management key
- [`GET /getNodeMgtKeyNonce`](#get-getnodemgtkeynonce) - Next nonce for Ethereum **NodeMgtKey** only (`Data`: `{key, nonce}`)
- [`GET /hasPublicMgtKey`](#get-haspublicmgtkey) - Returns true if any Ed25519 management key is allowed (config or added via addManagementKey)
- [`GET /getAllowedEd25519MgtKeys`](#get-getalloweded25519mgtkeys) - List allowed Ed25519 management keys with labels (bootstrap + added) so the app can show "Which key?" Served on **`ManagementAPIsPort`**.
- [`GET /getPublicMgtKey`](#get-getpublicmgtkey) - List allowed Ed25519 public keys (plain `[]string`, 64 hex); same allow-list as above. Served on **`ManagementAPIsPort`**.
- [`GET /getPublicMgtKeyNonce`](#get-getpublicmgtkeynonce) - Get current nonce for an Ed25519 key (optional `?publicKey=` for added keys)
- [`POST /verifyMgtKey`](#post-verifymgtkey) - Verify Ed25519 management key (attach-time proof; no other side effects)
- [`POST /signLocalEd25519Message`](#post-signlocaled25519message) - Sign a management JSON body with an on-disk allowed Ed25519 key (loopback / SSH-tunnel attach; no management signature on this route)
- [`GET /localEd25519PrivateKeyAvailable`](#get-localed25519privatekeyavailable) - Whether the requested allowed Ed25519 key has a private file on this node (same gate; no key material)
- [`POST /addManagementKey`](#post-addmanagementkey) - Generate a new Ed25519 management key pair on the node, register its public key, and write local key files (`added_key_<N>` + `.pub`; continuum-mcp-server layout). Authorize with Ed25519 **`clientSig`** or EIP‑191 **NodeMgtKey** (`signedMessage` + **`clientSig`**).
- [`POST /removeManagementKey`](#post-removemanagementkey) - Soft-remove an added Ed25519 key and delete its local `added_key_<N>` files (**same dual auth**; Ed25519 signer must be allowed and ≠ key removed)
- [`GET /getAllowedKeyTypes`](#get-getallowedkeytypes) - Get allowed key types
- [`GET /getAllowedMsgCheckTypes`](#get-getallowedmsgchecktypes) - Get allowed message check types
- [`GET /getSuccessRate`](#get-getsuccessrate) - Get success rate statistics
- [`GET /getPreSigningVerificationStatus`](#get-getpresigningverificationstatus) - Get presigning verification status
- [`GET /getClientSigStatus`](#get-getclientsigstatus) - Get client signature check status (IgnoreClientSigCheck)
- [`GET /getSubscriptions`](#get-getsubscriptions) - Get MQTT subscriptions
- [`GET /getMSQTTKey`](#get-getmqttkey) - Get MQTT broker TLS CA PEM (`path`, `caCertPem`)
- [`POST /postMSQTTKey`](#post-postmqttkey) - Write MQTT broker TLS CA PEM (management key signed)
- [`GET /getMQTTAuth`](#get-getmqttauth) - Get MQTT broker login (`username`, `password`)
- [`POST /postMQTTAuth`](#post-postmqttauth) - Write MQTT broker login (management key signed)
- [`GET /restrictRelayMqttCAAccess`](#get-restrictrelaymqttcaaccess) - Read whether relay CA discovery is Closed (default Open)
- [`POST /restrictRelayMqttCAAccess`](#post-restrictrelaymqttcaaccess) - Open or Close relay CA discovery (management key signed)
- [`POST /rotateRelayMqttKey`](#post-rotaterelaymqttkey) - Rotate the relay MQTT CA and broker certificate (management key signed)
- [`POST /configUpdatePlan`](#post-configupdateplan) - Plan staged `configs.yaml` update
- [`POST /configUpdateImplement`](#post-configupdateimplement) - Apply planned `configs.yaml` (management key signed)
- [`GET /health`](#get-health) - Get comprehensive health status
- [`GET /connectivityHealth`](#get-connectivityhealth) - Get connectivity health for nodes
- [`GET /getLogs`](#get-getlogs) - Get log entries
- [`GET /getConfiguredNodeKeys`](#get-getconfigurednodekeys) - Get node keys for configured addresses

### Node Registration
- [`POST /nodeRegister`](#post-noderegister) - Register node (one-time)
- [`GET /fetchNodeData`](#get-fetchnodedata) - Fetch node data by node ID
- `GET /fetchNodeDataByPublicKey` - Fetch node data by public key

### Local Chain Config
- [`POST /postChainDetails`](#post-postchaindetails) - Store EVM chain config on this node only (requires mgt key)
- [`GET /getChainDetails`](#get-getchaindetails) - Get EVM chain config(s); optional `chain_id` query for single chain
- [`POST /removeChainDetails`](#post-removechaindetails) - Remove EVM chain config for one chain (requires mgt key)

### Local Non-EVM Chain Config
- [`POST /postNonEvmChainDetails`](#post-postnonevmchaindetails) - Store non-EVM chain config (Solana, NEAR, Sui, TON, Stellar) on this node only (requires mgt key)
- [`GET /getNonEvmChainDetails`](#get-getnonevmchaindetails) - Get non-EVM chain config(s); optional `chain_type` and `chain_id` query filters
- [`POST /removeNonEvmChainDetails`](#post-removenonevmchaindetails) - Remove non-EVM chain config for one `(chainType, chainId)` (requires mgt key)

### Local Token Config
- [`POST /addToken`](#post-addtoken) - Add a token contract for a chain (this node only; requires mgt key)
- [`POST /removeToken`](#post-removetoken) - Remove a token contract (requires mgt key)
- [`GET /getTokens`](#get-gettokens) - Get all token configs grouped by chain type; optional `chainType`, `chain_id` filter

### Known Addresses (local node only)
- [`POST /addKnownAddress`](#post-addknownaddress) - Add or update a known address for a chain type, including an optional contact `0zk` on an Ethereum address that is not a contract (requires mgt key)
- [`POST /removeKnownAddress`](#post-removeknownaddress) - Remove a known address and its contact `0zk` (requires mgt key)
- [`GET /getKnownAddresses`](#get-getknownaddresses) - Get all known addresses grouped by chain type, including `railgunAddress` when set; optional `chain_type`, `chain_id`, `is_contract` (0 or 1) filters

### Agent preferred signer (local node only)
- [`GET /getPreferredSigner`](#get-getpreferredsigner) - Get the default Ed25519 public key for agent signing if still an active management key. Served on **`ManagementAPIsPort`**.
- [`POST /setPreferredSigner`](#post-setpreferredsigner) - Store an **active** allowed Ed25519 management key as default for agents (requires mgt key)

### Agent preferred KeyGen (local node only)
- [`GET /getPreferredKeyGen`](#get-getpreferredkeygen) - Get the default multi-agree KeyGen for agent **`POST /multiSignRequest`** if still eligible. Served on **`ManagementAPIsPort`**.
- [`POST /postPreferredKeyGen`](#post-postpreferredkeygen) - Store a multi-agree KeyGen request id as the agent default for composing multiSignRequest payloads (requires mgt key)

### Bitcoin Core and optional transfer check (local node)
- [`GET /getBitcoinSecurityDefault`](#get-getbitcoinsecuritydefault) - Read this node's default for the optional Bitcoin transfer check. Served on **`ManagementAPIsPort`**.
- [`POST /setBitcoinSecurityDefault`](#post-setbitcoinsecuritydefault) - Store that default (requires mgt key)
- [`GET /getBitcoinCoreStatus`](#get-getbitcoincorestatus) - Disk space, active Bitcoin Core source, and sync on this node
- [`POST /startBitcoinCore`](#post-startbitcoincore) - Install and start the pruned Bitcoin Core container (requires mgt key)
- [`POST /stopBitcoinCore`](#post-stopbitcoincore) - Stop that container; chain data stays (requires mgt key)
- [`POST /setBitcoinSecurityRpc`](#post-setbitcoinsecurityrpc) - Save an external Bitcoin Core RPC address (requires mgt key)
- [`POST /clearBitcoinSecurityRpc`](#post-clearbitcoinsecurityrpc) - Remove the saved RPC address (requires mgt key)
- [`GET /getBitcoinSecurityAvailability`](#get-getbitcoinsecurityavailability) - Whether this KeyGen has a caught-up Bitcoin Core for a network

### Agent LLM config (local filesystem)
- [`GET /agentLlmConfigStatus`](#get-agentllmconfigstatus) - Read agent LLM settings for the node agent (masked API key; loopback / SSH-tunnel attach)
- [`POST /agentLlmConfig`](#post-agentllmconfig) - Update provider, model, and optional base URL (**management signature**; does not change `apiKey`)
- [`POST /agentLlmApiKey`](#post-agentllmapikey) - Set, rotate, or clear the cloud LLM API key only (**management signature**; `apiKey: ""` clears)
- [`GET /agentTechnocoreStatus`](#get-agenttechnocorestatus) - Technocore DID / room / posting (masked key; loopback / SSH-tunnel attach)
- [`POST /agentTechnocoreConfig`](#post-agenttechnocoreconfig) - Update Technocore room and posting flag (**management signature**)
- [`POST /agentTechnocoreKey`](#post-agenttechnocorekey) - Import, generate, or clear Technocore Ed25519 key (**management signature**; never returns the private key)
- [`POST /agentTechnocoreAnnounce`](#post-agenttechnocoreannounce) - Sign and post one Technocore room line; optional `room` is this post only (**management signature**; requires posting on)
- [`POST /agentTechnocoreSign`](#post-agenttechnocoresign) - Sign a payload with the Technocore key without posting (**management signature**; requires posting on; refuses a `room|nonce|text` envelope)
- [`GET /getForumSession`](#get-getforumsession) - Read the local ContinuumDAO forum ticket for a KeyGen address (not propagated; loopback / SSH-tunnel attach)
- [`POST /setForumSession`](#post-setforumsession) - Store that ticket (loopback or management signature)
- [`POST /clearForumSession`](#post-clearforumsession) - Delete that ticket by address and/or ticket (loopback or management signature)
- [`GET /getKeyGenRailgun`](#get-getkeygenrailgun) - Read the Railgun 0zk address, shield-key signature, and shielded balances stored on a KeyGen (loopback / SSH-tunnel attach)
- [`POST /keyGenRailgunEnsure`](#post-keygenrailgunensure) - Create that wallet on the node if it is missing (loopback)
- [`POST /keyGenRailgunScan`](#post-keygenrailgunscan) - Scan shielded balances on the node and write them onto the KeyGen (loopback)
- [`POST /keyGenRailgunPrivateTransferSign`](#post-keygenrailgunprivatetransfersign) - Create a threshold private transfer (**management signature**)
- [`POST /keyGenRailgunSpendAgree`](#post-keygenrailgunspendagree) - Agree this node's Railgun spending share (**management signature**)
- [`POST /keyGenRailgunSpendReject`](#post-keygenrailgunspendreject) - Reject that spend (**management signature**)
- [`POST /keyGenRailgunSpendExecute`](#post-keygenrailgunspendexecute) - Originator submits the private transfer or unshield (**management signature**)
- [`POST /keyGenRailgunSpendShelve`](#post-keygenrailgunspendshelve) - Originator shelves that spend (**management signature**)
- [`POST /keyGenRailgunUnshieldSign`](#post-keygenrailgununshieldsign) - Unshield from the KeyGen wallet (**management signature**)
- [`POST /keyGenRailgunFeeQuote`](#post-keygenrailgunfeequote) - Quote the Railgun fee and broadcaster fee before a shield, private transfer, or unshield (loopback)
- [`POST /keyGenRailgunBroadcasters`](#post-keygenrailgunbroadcasters) - List broadcasters for a pending private transfer or unshield, with fee ratio (loopback)
- [`GET /listEnvironmentVariables`](#get-listenvironmentvariables) - List MCP agent environment variables stored on this node (local MongoDB; not propagated)
- [`GET /getEnvironmentVariable`](#get-getenvironmentvariable) - Get one variable by `name` query param
- [`POST /addEnvironmentVariable`](#post-addenvironmentvariable) - Add or update one variable (**management signature**; name normalized to uppercase `A-Z`, `0-9`, `_`)
- [`POST /removeEnvironmentVariable`](#post-removeenvironmentvariable) - Remove one variable by name (**management signature**)
- [`GET /listUserFolder`](#get-listuserfolder) - List files/directories under **`user_folder/`** (jailed path; read-only)
- [`GET /getUserFolderFile`](#get-getuserfolderfile) - **Download** / read a text file under **`user_folder/`** (size-capped; read-only)
- [`POST /writeUserFolderFile`](#post-writeuserfolderfile) - **Upload** / create or overwrite a file under **`user_folder/`** (**management signature**; path must be under an allowed subtree)
- [`POST /mkdirUserFolder`](#post-mkdiruserfolder) - Create a directory under **`user_folder/`** (**management signature**)
- [`POST /deleteUserFolderPath`](#post-deleteuserfolderpath) - Delete a file or directory under **`user_folder/`** (**management signature**; optional **`recursive`**)
- [`GET /listMcpServers`](#get-listmcpservers) - List active MCP servers (node database) and available repository catalog (`agent_llm_config.defaults/MCP_servers.json`)
- [`GET /getMcpServer`](#get-getmcpserver) - Get one active MCP server by `id`
- [`POST /addMcpServer`](#post-addmcpserver) - Add or update a custom active MCP server in the node database (**management signature**)
- [`POST /addMcpServerFromCatalog`](#post-addmcpserverfromcatalog) - Activate one catalog MCP server on this node (**management signature**)
- [`POST /setMcpServerFlags`](#post-setmcpserverflags) - Update `initialLoad` and/or `aiReady` on an active server (**management signature**)
- [`POST /removeMcpServer`](#post-removemcpserver) - Remove an active MCP server (**management signature**; builtin **continuum** cannot be removed)
- [`GET /listSkills`](#get-listskills) - List agent skill names (`agent_llm_config/Skills/`) and workspace skills (`user_folder/skills/`)
- [`GET /getSkill`](#get-getskill) - Get one skill file by `name`
- [`POST /addSkill`](#post-addskill) - Add or update a skill file (**management signature**)
- [`POST /previewSkillDocument`](#post-previewskilldocument) - Extract text from a skill PDF (loopback / SSH-tunnel attach; does not save)
- [`POST /upsertWorkspaceSkill`](#post-upsertworkspaceskill) - Add or update `user_folder/skills/<name>/SKILL.md` (**management signature**)
- [`POST /removeSkill`](#post-removeskill) - Remove a skill by name (**management signature**)
- [`POST /removeWorkspaceSkill`](#post-removeworkspaceskill) - Remove a workspace skill file (**management signature**)
- [`POST /resetSkillsFromDefaults`](#post-resetskillsfromdefaults) - Overwrite bundled default skill files from **`agent_llm_config.defaults/Skills/`** (**management signature**; custom skills preserved)
- [`POST /resetSkillFromDefaults`](#post-resetskillfromdefaults) - Overwrite **one** bundled default skill and update its sidecar (**management signature**)
- [`POST /completePluginPublish`](#post-completepluginpublish) - Post a signed plugin release to the catalog (**management signature**)
- [`GET /getHostYamlConfig`](#get-gethostyamlconfig) - Get editable host YAML by **`kind`** (installed runtime file or bundled defaults preview; upgrade metadata)
- [`POST /upsertHostYamlConfig`](#post-upserthostyamlconfig) - Write host YAML after validation (**management signature**; preserves submitted bytes)
- [`POST /resetHostYamlFromDefaults`](#post-resethostyamlfromdefaults) - Install or reset host YAML from **`agent_llm_config.defaults/`** (**management signature**; writes sidecar)
- [`GET /getCronTradeAnalysisExample`](#get-getcrontradeanalysisexample) - Get bundled **`cron/trade_analysis_cron.example.md`** (read-only trade proposal cron message template)
- [`GET /listCronJobs`](#get-listcronjobs) - List active cron jobs and available repository catalog (`agent_llm_config.defaults/cron/jobs.json`; loopback / SSH-tunnel attach)
- [`GET /getCronJob`](#get-getcronjob) - Get one cron job including message (loopback / SSH-tunnel attach)
- [`GET /listCronJobRuns`](#get-listcronjobruns) - Recent run history for a job (loopback / SSH-tunnel attach)
- [`POST /addCronJob`](#post-addcronjob) - Create a custom scheduled agent task (**management signature**)
- [`POST /addCronJobFromCatalog`](#post-addcronjobfromcatalog) - Activate one catalog cron job on this node (**management signature**)
- [`POST /updateCronJob`](#post-updatecronjob) - Update schedule/message/metadata only (**management signature**)
- [`POST /activateCronJob`](#post-activatecronjob) - Enable a cron job (**management signature**)
- [`POST /deactivateCronJob`](#post-deactivatecronjob) - Disable a cron job without deleting it (**management signature**)
- [`POST /enableCronInstantHook`](#post-enablecroninstanthook) - Run one eligible Join job when a sign request arrives, and turn its schedule off (**management signature**)
- [`POST /disableCronInstantHook`](#post-disablecroninstanthook) - Turn that arrival trigger off and restore the schedule (**management signature**)
- [`POST /removeCronJob`](#post-removecronjob) - Remove a cron job (**management signature**; optional `deleteConversation`)
- [`POST /runCronJob`](#post-runcronjob) - Manual trigger (async; **management signature**)
- [`POST /resetCronJobsFromDefaults`](#post-resetcronjobsfromdefaults) - Overwrite bundled default cron jobs from **`agent_llm_config.defaults/cron/`** (**management signature**; custom jobs preserved)
- [`GET /listWebhooks`](#get-listwebhooks) - List active inbound webhooks + available catalog (loopback / SSH-tunnel attach)
- [`GET /getWebhookById`](#get-getwebhookbyid) - Get one webhook including prompt (loopback / SSH-tunnel attach)
- [`POST /addWebhook`](#post-addwebhook) - Create inbound webhook (**management signature**; stores secret in Variables as `WEBHOOK_SECRET_<NAME>`)
- [`POST /updateWebhook`](#post-updatewebhook) - Update prompt and/or type (**management signature**)
- [`POST /removeWebhook`](#post-removewebhook) - Remove webhook and delete its secret variable (**management signature**)
- [`POST /activateWebhook`](#post-activatewebhook) - Enable webhook (**management signature**)
- [`POST /deactivateWebhook`](#post-deactivatewebhook) - Disable webhook (**management signature**)
- [`POST /runWebhook`](#post-runwebhook) - Manual test trigger (**management signature**)
- [`POST /sendTelegramMessage`](#post-sendtelegrammessage) - Push a Telegram message to **`TELEGRAM_OPERATOR_CHAT_ID`** (**management signature**)
- [`POST /resetWebhooksFromDefaults`](#post-resetwebhooksfromdefaults) - Overwrite bundled default webhooks from **`agent_llm_config.defaults/hooks/webhooks.json`** (**management signature**; custom webhooks preserved)
- [`GET /getTelegramWebhookNgrokGuide`](#get-gettelegramwebhookngrokguide) - Bundled operator guide markdown for manual ngrok setup (loopback / SSH-tunnel attach)
- [`GET /telegramNgrok/status`](#get-telegramngrok-status) - Telegram ngrok sidecar automation status (loopback / SSH-tunnel attach)
- [`POST /telegramNgrok/setEnabled`](#post-telegramngrok-setenabled) - Enable or disable host ngrok sidecar (**management signature**; writes **`pending-telegram-ngrok.json`**)
- [`POST /telegramNgrok/registerWebhook`](#post-telegramngrok-registerwebhook) - Call Telegram **`setWebhook`** with active tunnel URL (**management signature**)
- [`GET /telegramSearch/status`](#get-telegramsearch-status) - Telethon public channel search setup status (loopback / SSH-tunnel attach)
- [`POST /telegramSearch/sendCode`](#post-telegramsearch-sendcode) - Send Telethon login code for **`social:telegram`** (**management signature**; node app wizard)
- [`POST /telegramSearch/signIn`](#post-telegramsearch-signin) - Complete Telethon login and set **`TELEGRAM_SESSION_PATH`** (**management signature**)
- [`POST /agent/plan/start`](#post-agentplanstart) - Start a plan thread with optional prior-orchestration rollup injected (loopback / SSH-tunnel attach)
- [`POST /agent/plan/mode`](#post-agentplanmode) - Set plan mode and update plan frontmatter (loopback / SSH-tunnel attach)
- [`POST /agent/orchestration/continue`](#post-agentorchestrationcontinue) - Open the [Orchestrator] thread for interactive post-synthesis follow-up (loopback / SSH-tunnel attach)
- [`POST /agent/plan/execute`](#post-agentplanexecute) - Post plan markdown to KeyGen and host-start derived orchestration (loopback / SSH-tunnel attach)
- [`POST /agent/chat`](#post-agentchat) - Stream one assistant turn (LLM + MCP **tools/call** loop; loopback / SSH-tunnel attach)
- [`GET /agent/chat`](#get-agentchat) - Load persisted conversation history by `conversationId` (loopback / SSH-tunnel attach)
- [`POST /agent/chat/cancel`](#post-agentchatcancel) - Cancel in-flight turn for `conversationId` (loopback / SSH-tunnel attach)
- [`POST /agent/chat/elicitation`](#post-agentchatelicitation) - Complete pending MCP elicitation during a stream (loopback / SSH-tunnel attach)
- [`POST /agent/chat/chart-drawings`](#post-agentchatchartdrawings) - Save hand-drawn chart lines on the conversation chart (loopback / SSH-tunnel attach)
- [`GET /agent/conversations`](#get-agentconversations) - List thread metadata for multi-tab UI (loopback / SSH-tunnel attach)
- [`GET /agent/conversations/:id`](#get-agentconversationsid) - Load one thread by id (loopback / SSH-tunnel attach)
- [`DELETE /agent/conversations/:id`](#delete-agentconversationsid) - Delete a thread (loopback / SSH-tunnel attach)
- [`GET /agent/mcp/tools`](#get-agentmcptools) - **tools/list** from **continuum-mcp** (`toolCount` wire + `llmToolCount` / `llmTools` default LLM filter; Streamable HTTP; loopback / SSH-tunnel attach)

### Node Ping & Connectivity
- [`GET /pingNodesRequest`](#get-pingnodesrequest) - Ping nodes to test connectivity
- [`GET /getPingNodesResultById`](#get-getpingnodesresultbyid) - Get ping results by ID
- [`GET /listPingResults`](#get-listpingresults) - List all ping results
- [`GET /getInactiveNodes`](#get-getinactivenodes) - Get inactive nodes

### Group Management
Scanner governance GETs below are on **`ManagementAPIsPort`** and, when **`ScannerRelayerPort`** is split, on that dedicated port — **not** on **`PublicDiscoveryPort`** (see [Scanner/relayer HTTP](#scanner-relayer-http)).
- [`POST /newGroupRequest`](#post-newgrouprequest) - Create new group request (requires mgt key)
- [`GET /listNewGroupRequests`](#get-listnewgrouprequests) - List new group requests
- [`GET /getNewGroupRequestById`](#get-getnewgrouprequestbyid) - Get new group request by ID
- [`POST /newGroupRequestRetry`](#post-newgrouprequestretry) - Retry `NEWGROUPREQUEST` MQTT to one peer (originator only; requires mgt key)
- [`POST /newGroupRequestAgree`](#post-newgrouprequestagree) - Agree to new group request (requires mgt key)
- [`GET /getGroupResultById`](#get-getgroupresultbyid) - Get group result by request ID or group_id
- [`GET /getNewGroupResultById`](#get-getnewgroupresultbyid) - **Deprecated** — same as `GET /getGroupResultById`

### Key Generation
- [`POST /keyGenRequest`](#post-keygenrequest) - Create key generation request (requires mgt key)
- [`GET /listKeyGenRequests`](#get-listkeygenrequests) - List key generation requests
- [`GET /getKeyGenRequestById`](#get-getkeygenrequestbyid) - Get key generation request by ID
- [`POST /keyGenRequestRetry`](#post-keygenrequestretry) - Retry `KEYGENREQUEST` MQTT to one peer (originator only; requires mgt key)
- [`POST /keyGenRequestAgree`](#post-keygenrequestagree) - Agree to key generation request (requires mgt key)
- [`GET /getKeyGenResultById`](#get-getkeygenresultbyid) - Get key generation result by ID
- [`POST /keyGenEjectRequest`](#post-keygenejectrequest) - Start **multi-agree key eject** (CGGMP24 **secp256k1**, FROST **ed25519**, FROST **bitcoin-taproot**, CGGMP24 **stark**; requires mgt key)
- [`POST /keyGenEjectAgree`](#post-keygenejectagree) - Vote accept/reject on key eject (requires mgt key; same pattern as `signRequestAgree`)
- [`GET /listKeyGenEjectRequests`](#get-listkeygenejectrequests) - List in-progress or completed key eject flows for this node
- [`GET /getKeyGenEjectRequestById`](#get-getkeygenejectrequestbyid) - Get one key eject flow by eject request id
- [`POST /getEthereumPrivateKey`](#post-getethereumprivatekey) - After eject: read exported **64-hex** secp256k1 scalar (**secp256k1** only; also returns Bitcoin mainnet WIF when derivable)
- [`POST /getBitcoinPrivateKey`](#post-getbitcoinprivatekey) - After eject: read exported **Bitcoin mainnet compressed WIF** for the same ejected secp256k1 scalar
- [`POST /getEd25519PrivateKey`](#post-geted25519privatekey) - After eject: read exported **Ed25519 seed** and chain wallet import formats (**ed25519** only)
- [`POST /getTaprootPrivateKey`](#post-gettaprootprivatekey) - After eject: read exported **Taproot internal key scalar** and P2TR metadata (**bitcoin-taproot** only)
- [`POST /getStarkPrivateKey`](#post-getstarkprivatekey) - After eject: read exported **Stark scalar** and public key (**stark** only)
- [`GET /getGlobalNonceByKeyGenId`](#get-getglobalnoncebykeygenid) - Get globalNonce by keyGen result id
- [`GET /getFeeStatusByKeyGenId`](#get-getfeestatusbykeygenid) - Get MPA wallet fee status (remaining nonces, deposit wei, minimum top-up)
- [`GET /getNodePrivilegeStatus`](#get-getnodeprivilegestatus) - Get veCTM privilege status used to gate VPN and later privileged services
- [`GET /getKeyGenGroupId`](#get-getkeygengroupid) - Get key generation result and GroupId by keyGen ID
- [`GET /getAllGroupIds`](#get-getallgroupids) - Get all GroupIds with their keyGens
- [`GET /listGroupResults`](#get-listgroupresults) - List configured groups and member node keys (`nodeKeys`); optional filters `node_key`, `exclude_node_key`

### KeyGen Messaging
KeyGen messaging is documented in `./API_KEYGEN_MESSAGING.md`. Response format and conventions follow this document (`./API_IMPLEMENTATION.md`). **sendMessage, markMessageRead, multiMarkMessagesRead, deleteMessage, and multiDeleteMessages require a management key signature** (Ethereum wallet / NodeMgtKey or Ed25519, depending on the client key in the keyGen); see API_KEYGEN_MESSAGING.md for **`nonce` / `clientSig` / `nodeKey`** and getMessageToSign / getNodeMgtKeyNonce / getAllowedEd25519MgtKeys. The built-in AI harness exposes KeyGen messaging via MCP tools (e.g. **`list_key_gen_messages`**, **`multi_mark_key_gen_messages_read`**). Ed25519 management signing: `./ED25519_MANAGEMENT_KEY_SIGNING.md`.
- [`POST /sendMessage`](#post-sendmessage) - Send a message (top-level or reply) in a keyGen channel (mgt key required)
- [`GET /listMessages`](#get-listmessages) - List messages (with unread, time range, top_level, pagination)
- [`GET /getMessageById`](#get-getmessagebyid) - Get a single message by id
- [`GET /getMessageThread`](#get-getmessagethread) - Get a top-level message and its reply tree (nested, max depth 3)
- [`POST /markMessageRead`](#post-markmessageread) - Mark a message as read (add read receipt) (mgt key required)
- [`POST /multiMarkMessagesRead`](#post-multimarkmessagesread) - Mark multiple messages as read (list of message ids) (mgt key required)
- [`POST /deleteMessage`](#post-deletemessage) - Delete a message and all its replies (originator only) (mgt key required)
- [`POST /multiDeleteMessages`](#post-multideletemessages) - Delete multiple messages (and their reply trees); originator-only per message; mgt key required

### Maintenance (restart quiescence)
Use these on the **same** `ManagementAPIsPort` listener as the rest of the management API (SSH tunnel forwards that port; **no separate listener**). `POST /maintenance/requestRestartPrep` requires a normal **management key** signature (`VerifyMgtKeySig`, same pattern as `POST /configUpdatePlan`). **`GET /maintenance/restartGate`** is read-only (for polling from scripts over the SSH tunnel). MQTT-driven protocol continuation is **not** covered by the HTTP in-flight counter — see [Restart quiescence (maintenance)](#restart-quiescence-maintenance-detail).
- [`POST /maintenance/requestRestartPrep`](#post-maintenance-requestrestartprep) — enter draining mode so new tracked mutations return `503` until `GET /maintenance/restartGate` reports `readyForProcessExit` (then restart the process from the host/docker).
- [`GET /maintenance/restartGate`](#get-maintenance-restartgate) — returns `draining`, `inFlight`, `readyForProcessExit`, and a hint list of tracked POST paths.
- [`GET /maintenance/dockerUpdateStatus`](#get-maintenance-dockerupdatestatus) — latest host image-update result for the browser. Read-only. The host update keeps running if the operator leaves the page; poll again later with the same **`attemptId`**.
- [`POST /reboot`](#post-reboot) — while **draining**, signed `{"nonce", "sig"}`; writes **`pending-reboot.json`** for **`mpc-auth-docker-pending-reboot.path`** when **`MPC_AUTH_PENDING_REBOOT_FILE`** / **`MpcAuthPendingRebootPath`** is set (same bind mount as pending Docker updates); host runs **`systemctl reboot`**. See **`systemd/README.md`**.
- [`POST /updateMpcAuth`](#post-updatempcauth) — while **draining**, signed request with target **tag** (e.g. `latest`, `v1.1`, or another published tag); node queries **Docker Hub** for **`registryDigest`** (`sha256:…`) for **`MpcAuthDockerRepo`**. Response includes **`previousVersion`** / **`previousVersionDate`** and **`newVersionRequested`**. The API does **not** run Docker on the host; apply the digest with **`mpc-auth-docker-update.sh TAG digest`** (no `/etc/default` edit required for one shot)—see [Host apply (digest)—not the same process as the HTTP API](#post-updatempc-auth-host) and **`systemd/README.md`**.
- [`POST /backupDatabase`](#post-backupdatabase) — encrypted MongoDB backup file under `database_backups/` (**deterministic** `nodeKey` + `bootstrap_key` only; management-signed). Requires **`mongodump`** on the node host.
- [`GET /listDatabaseBackups`](#get-listdatabasebackups) — lists backups for this node (`backupId`, `backupUtc`, `notes`); read-only; **no** management signature (like [`GET /checkDatabase`](#get-checkdatabase)).
- [`POST /fetchDatabaseBackup`](#post-fetchdatabasebackup) — **streams** the encrypted backup file to the client (**HTTPS** or **loopback** only, same transport rule as **`fetchBootstrapKey`**); management-signed; supports **HTTP Range** for resumable downloads.
- [`POST /postDatabaseBackup`](#post-postdatabasebackup) — **upload** encrypted backup JSON from an operator workstation into **`database_backups/`** (**`multipart/form-data`**: signed JSON field **`meta`** + raw file **`file`**); **`contentSha256`** in **`meta`** must match **`file`**; server validates envelope and proves decrypt with **bootstrap**; same eligibility and **maintenance quiescence** as **`POST /backupDatabase`** / **`POST /restoreDatabase`**.
- [`POST /restoreDatabase`](#post-restoredatabase) — destructive **`mongorestore --drop`** from an encrypted backup produced by this node (same eligibility as backup). Caller supplies **`backupId`** (filename) or **`backupPath`** (see below).
- [`POST /fetchBootstrapKey`](#post-fetchbootstrapkey) — returns **`ed25519PrivateSeedHex`** for offline backup decryption (**HTTPS** or **loopback** only); same eligibility as backup.
- [`POST /postBootstrapKey`](#post-postbootstrapkey) — write **`bootstrap_key/ed25519_private.hex`** from **`ed25519PrivateSeedHex`** in the signed body when the file is absent; management-signed; **not** subject to maintenance quiescence (no **503** while draining).
- [`POST /removeBootstrapKey`](#post-removebootstrapkey) — delete **`bootstrap_key/ed25519_private.hex`** if present; management-signed; **not** subject to maintenance quiescence.
- [`POST /fetchAddedManagementKey`](#post-fetchaddedmanagementkey) — export **`added_keys/added_key_<N>`** PKCS#8 PEM and seed (**HTTPS** or **loopback** only); same deterministic-node eligibility as **`fetchBootstrapKey`**.
- [`POST /postAddedManagementKey`](#post-postaddedmanagementkey) — write **`added_keys/added_key_<N>`** (+ `.pub`) when absent; **`publicKeyHex`** must match an active extra key in Mongo; **not** subject to maintenance quiescence.
- [`POST /removeAddedManagementKey`](#post-removeaddedmanagementkey) — delete **`added_key_<N>`** and **`.pub`** on disk only; does **not** update Mongo (**`POST /removeManagementKey`** is the lifecycle route); **not** subject to maintenance quiescence.

### SSH access allowlist (Node page)
Password SSH stays on after install. The Node page **SSH Access** panel can install an operator public key, turn password login off, and optionally restrict source IPs. Enabling the allowlist requires key-only login and **at least one IP address or CIDR**. Two distinct IPs are recommended so one lost machine still leaves a recovery IP. Host automation: **`MPC_AUTH_SSH_ACCESS_PENDING_FILE`** / **`mpc-auth-ssh-access-pending.path`**.
- [`GET /ssh/access`](#get-ssh-access) — current allowlist, installed keys, password-login state, session source IPs, pending apply, recovery hint.
- [`POST /ssh/addKey`](#post-ssh-addkey) — management-signed **`{ nonce, clientSig, nodeKey, comment, publicKey }`**; installs the public key for **`mpcnode`**.
- [`POST /ssh/setKeyOnly`](#post-ssh-setkeyonly) — management-signed **`{ nonce, clientSig, nodeKey, keyOnly }`**; turns password login off or on.
- [`POST /ssh/setAccess`](#post-ssh-setaccess) — management-signed **`{ nonce, clientSig, nodeKey, enabled, entries }`**; writes **`pending-ssh-access.json`**.

### WireGuard admin VPN (VPS, Linux Docker Desktop, Windows WSL, macOS)
Enable/disable a host WireGuard server from the Node page **VPN Panel** on **relay and client** nodes. Admin VPN is **full tunnel only** and is a **network path only** — it cannot reach the node API, agent, or SSH. Split tunnel and the management proxy are removed. Optional **Shadowsocks transport obfuscation** hides WireGuard UDP from DPI (see [Shadowsocks obfuscation](#shadowsocks-transport-obfuscation)). Requires **`MPC_AUTH_VPN_PENDING_FILE`** in **`docker-compose.relay.yml`** / **`docker-compose.client.yml`** (bind-mounted via generated **`docker-compose.yml`**) plus host automation: **`mpc-auth-vpn-pending.path`** on VPS and **Linux Docker Desktop** (systemd), or the **WSL / macOS pending watcher** on Docker Desktop. See **`systemd/README.md`** and **`docker-extension/README.md`**.
- [`GET /vpn/status`](#get-vpn-status) — loopback / SSH-tunnel attach; host automation availability, active state, endpoint, profiles, obfuscation fields, DNS filter.
- [`POST /vpn/setEnabled`](#post-vpn-setenabled) — management-signed **`{ nonce, clientSig, nodeKey, enabled, profile?, obfuscation? }`**; generates keys on first enable; writes **`pending-vpn.json`** for host **`wg-quick@wg0`** (+ **`ssserver`** when obfuscated). Admin VPN is full tunnel only.
- [`POST /vpn/setDnsFilter`](#post-vpn-setdnsfilter) — management-signed **`{ nonce, clientSig, nodeKey, engine }`**; sets **`none`**, **`blocky`**, or **`dnsmasq`** without restarting WireGuard.
- [`POST /vpn/clientConfig`](#post-vpn-clientconfig) — management-signed download of the full-tunnel WireGuard client **`.conf`**; when obfuscation is active, returns a bundle including **`sslocal`** tunnel JSON.
- [`POST /vpn/rotateKeys`](#post-vpn-rotatekeys) — management-signed; regenerates WireGuard and obfuscator secrets. Previous client configs are revoked.

**mpc-auth implementation:** see [`MPC_AUTH_VPN_SHADOWSOCKS.md`](./MPC_AUTH_VPN_SHADOWSOCKS.md). Reference config generator: **`scripts/lib/mpc-auth-vpn-shadowsocks-config.py`**.

**VPN Panel UI:** see [`vpn-panel/VpnPanelObfuscation.md`](./vpn-panel/VpnPanelObfuscation.md).

### Database integrity
- [`GET /checkDatabase`](#get-checkdatabase) — MongoDB integrity report for configured group shards and local collections (**no** management signature; **no** deterministic-node / backup eligibility gate). See [MongoDB integrity](#mongodb-integrity-report-read-only).
- [`POST /fixDatabase`](#post-fixdatabase) — Apply **automated** Mongo repairs from the integrity scan (**management-signed**; same deterministic-node eligibility as backup; **maintenance quiescence** until **`GET /maintenance/restartGate`** reports **`readyForProcessExit`**). See [MongoDB integrity](#mongodb-integrity-report-read-only).

### Signing
- [`POST /signRequest`](#post-signrequest) - Create sign request (requires relayer auth)
- [`POST /multiSignRequest`](#post-multisignrequest) - Create multi-agree sign request (no relayer)
- [`GET /listSignRequests`](#get-listsignrequests) - List sign requests
- [`GET /getSignRequestById`](#get-getsignrequestbyid) - Get sign request by ID
- [`POST /signRequestAgree`](#post-signrequestagree) - Agree to sign request (requires mgt key for multi-agree)
- [`GET /isSignRequestReadyById`](#get-issignrequestreadybyid) - Check if multi-agree sign request is ready to trigger
- [`GET /listSignRequestsReady`](#get-listsignrequestsready) - List multi-agree sign requests ready to trigger (with pagenum/pagesize)
- [`POST /triggerSignRequestById`](#post-triggersignrequestbyid) - Trigger signature generation for multi-agree (requires mgt key)
- [`POST /updateSignResultStatusById`](#post-updatesignresultstatusbyid) - Update sign result status: executed / failed / shelved; batch hashes; single-tx retry failed→executed (originator, mgt key)
- [`POST /shelveSignRequest`](#post-shelvesignrequest) - Set sign request status to shelved (originator only, requires mgt key)
- [`GET /listSignResults`](#get-listsignresults) - List sign results (filter + pagination)
- [`GET /getSignResultById`](#get-getsignresultbyid) - Get sign result by ID

### Relayer Management
- [`POST /admin/registerRelayer`](#post-admin-registerrelayer) - Register relayer (one-time per node)
- [`GET /admin/listRelayers`](#get-admin-listrelayers) - List all relayers
- [`GET /admin/getRelayer`](#get-admin-getrelayer) - Get relayer by public key
- [`POST /updateRelayer`](#post-updaterelayer) - Update relayer public keys (self-managed)

### Sub-Group (Deprecated)
- `POST /newSubGroupRequest` - Create sub-group request (deprecated)
- `GET /listNewSubGroupRequests` - List sub-group requests (deprecated)
- `POST /newSubGroupRequestAgree` - Agree to sub-group request (deprecated)

---

<a id="restart-quiescence-maintenance-detail"></a>
## Restart quiescence (maintenance)

**Purpose:** Operators can request **draining** before restarting the mpc-auth container so that **HTTP-coordinated** MPC, signing, messaging, and config-update mutations are not started mid-flight. The node does **not** execute `docker compose restart` itself — you stop or restart the process from the host (or orchestration) once the gate says it is safe.

**Same port as management API:** Maintenance routes are registered on **`Gin`** for **`ManagementAPIsPort`** (`configs.yaml` **`ManagementAPIsPort`**). An SSH tunnel forwards that port (e.g. `ssh -L 8080:127.0.0.1:8080 ...`). You do **not** need a second port or a second process unless you choose to split listeners for policy reasons (this implementation does not add one).

<a id="post-maintenance-requestrestartprep"></a>
#### `POST /maintenance/requestRestartPrep`

**Signing:** `POST /maintenance/requestRestartPrep` accepts JSON `{"nonce": <int>, "clientSig": "<hex>", "nodeKey": "<128-hex from GET /getNodeKey>"}`. The server verifies **`VerifyMgtKeySig`** over canonical JSON with **`clientSig` cleared** (same semantics as other management-signed POSTs); see [Management signatures (`nonce`, `clientSig`, `nodeKey`)](#management-signatures-nodekey).

<a id="get-maintenance-restartgate"></a>
#### `GET /maintenance/restartGate`

Returns **`draining`**, **`inFlight`**, **`readyForProcessExit`**, and a hint list of tracked POST paths. Read-only (for polling from scripts over the SSH tunnel).

**Flow:** (1) Sign and `POST /maintenance/requestRestartPrep`. (2) Poll `GET /maintenance/restartGate` until **`readyForProcessExit`** is `true` (`draining` is `true` and **`inFlight`** is `0`). (3) Restart the container or process on the host. Tracked paths include group/subgroup agree flows, keyGen, sign/multiSign and related agrees/triggers/status/shelve, **KeyGen messaging** (`sendMessage`, read/delete variants), **`configUpdatePlan` / `configUpdateImplement`**, database backup routes **`POST /backupDatabase`**, **`POST /postDatabaseBackup`**, **`POST /restoreDatabase`**, **`POST /fetchDatabaseBackup`**, **`POST /fetchBootstrapKey`**, **`POST /fetchAddedManagementKey`**, and **`POST /fixDatabase`** (automated integrity repairs under quiescence). **`POST /postBootstrapKey`**, **`POST /removeBootstrapKey`**, **`POST /postAddedManagementKey`**, and **`POST /removeAddedManagementKey`** are **not** tracked — they stay available while **`draining`** and do not increment **`inFlight`**.

**MQTT caveat:** In-flight work that continues only over **MQTT** (without a matching management POST on this node) is **not** included in the HTTP ref-count. Pause clients or wait briefly if needed.

<a id="post-reboot"></a>
#### `POST /reboot`

**Host reboot trigger:** Management-signed JSON `{"nonce": <int>, "sig": "<hex>"}` (canonical body with **`sig`** cleared for verification), **only while draining** (same precondition as **`POST /updateMpcAuth`**). The API does not reboot the machine itself. When **`MpcAuthPendingRebootPath`** in **`configs.yaml`** or **`MPC_AUTH_PENDING_REBOOT_FILE`** in the environment points at a host path bind-mounted read-write (same directory as **`pending-update.json`** is typical), mpc-auth writes **`pending-reboot.json`** atomically; **`mpc-config`** **`mpc-auth-docker-pending-reboot.path`** starts **`mpc-auth-apply-pending-reboot.sh`**, which archives the request and runs **`systemctl reboot`** on systemd hosts only (no legacy **`shutdown`** path; see **`systemd/README.md`** for inhibitors and non-interactive behavior).

<a id="post-updatempcauth"></a>
#### `POST /updateMpcAuth`

**Docker image upgrade (tag digest):** `POST /updateMpcAuth` (management-signed JSON `{ nonce, sig, tag }`) may be called **only while draining** (`requestRestartPrep` already applied). The node resolves the image via **Docker Hub** (`registry-1.docker.io`) and returns **`registryDigest`** aligned with **`MpcAuthDockerRepo`** (optional in `configs.yaml`, default **`continuumdao/mpc-auth`**), plus **`previousVersion`** / **`previousVersionDate`** (matches **`GET /version`** for the **current** process), **`newVersionRequested`** (= requested **image tag**), and **`attemptId`** (correlates this call with [`GET /maintenance/dockerUpdateStatus`](#get-maintenance-dockerupdatestatus)). The running container image is **not** changed by the API itself—see [Host apply (digest)—not the same process as the HTTP API](#post-updatempc-auth-host).

<a id="get-maintenance-dockerupdatestatus"></a>
#### `GET /maintenance/dockerUpdateStatus`

Read-only status of the latest host image update. Same attach rules as **`GET /maintenance/restartGate`**. No management signature.

The host script writes **`update-status.json`** next to **`pending-update.json`** (default directory **`/var/lib/mpc-auth-docker`**). This endpoint returns that file. A missing file is **`phase: idle`**.

**Response `data`:**

| Field | Meaning |
| --- | --- |
| **`phase`** | **`idle`** (nothing recorded), **`running`** (download in progress; the previous image is still the one running), **`finished`**, or **`unknown`** (status file unreadable). |
| **`ok`** | **`true`** when **`phase`** is **`finished`** and the requested images were installed. **`false`** when the pull failed, the digest did not match, or a companion image stayed on its previous build. |
| **`attemptId`** | Same value **`POST /updateMpcAuth`** returned for this attempt. Ignore a **`finished`** record whose **`attemptId`** does not match the call you are waiting on. |
| **`tag`** | Tag requested for this attempt. |
| **`message`** | Plain-language result, including when Docker could not download a new image and the node kept the previous one. |
| **`startedAt`** / **`finishedAt`** | UTC timestamps. **`finishedAt`** is set only when **`phase`** is **`finished`**. |
| **`runningVersion`** / **`runningVersionDate`** | mpc-auth build running in this process (same as **`GET /version`**). |
| **`imageRepository`** / **`runningImage`** | Docker Hub repository (default **`continuumdao/mpc-auth`**) and **`repository:runningVersion`**. **`tag`** is the tag the last update requested, which can differ from **`runningImage`** when the pull did not replace the running container. |

The built-in agent exposes this as the top-level MCP tool **`get_docker_update_status`** (pinned in **`node_info`**, same visibility as **`version`** and **`get_health`**). It does not start an update.

Leaving the Maintenance page does **not** cancel the host update and does **not** discard this result. **`POST /updateMpcAuth`** only writes **`pending-update.json`**; **`systemd`** runs the pull on the host after the HTTP call has returned. Poll this endpoint again later — when **`phase`** is **`finished`** and **`attemptId`** matches, **`message`** is the outcome (success, or a human-readable reason the new image was not installed).

A failed **`docker pull`** does not stop or delete the running container. The host recreates mpc-auth with **`--pull never`** so draining can clear while the previous image keeps running. A failed companion pull (node app or MCP server) does not retag or recreate that companion.

<a id="post-updatempc-auth-host"></a>
##### Host apply (digest) — why SSH or a host helper is still involved

The management API runs **inside** the mpc-auth container (or equivalent) and **cannot** invoke **`docker pull`** / **`docker compose`** on the Docker host unless you deliberately grant the container privileged access (e.g. mount **`/var/run/docker.sock`**) and accept the security implications. Typical deployments keep Docker on the host and expose only HTTP for management signatures.

So **`registryDigest`** is returned **for verification** when **something with Docker access** runs the bundled update script. **You do not have to edit `/etc/default/mpc-auth-docker` for each upgrade.**

**One-shot (recommended for copy-paste from the DAO app):**

```bash
sudo /usr/local/libexec/mpc-auth/mpc-auth-docker-update.sh "$TAG" "$REGISTRY_DIGEST"
# Example: mpc-auth-docker-update.sh v1.1 sha256:216dbe264b1f9b8528dff053cb333958952251d3002a544e9261da06efa43aac
```

The script uses the **second argument** as **`MPC_AUTH_EXPECTED_DIGEST`** for that process (see **`systemd/mpc-auth-docker-update.sh`**).

**Recommended automation (no Docker socket in the app container):** install **`mpc-config`** **`systemd/mpc-auth-docker-pending-update.path`** + bind-mount **`/var/lib/mpc-auth-docker`** into the container (**`docker-compose*.yml`** in mpc-config). Implement in **mpc-auth**, after **`POST /updateMpcAuth`** succeeds and returns **`registryDigest`**, write **`/var/lib/mpc-auth-docker/pending-update.json`** atomically (**write temp → `rename`**). **`systemd.path`** invokes **`mpc-auth-apply-pending-update.sh`**, which runs **`mpc-auth-docker-update.sh`** on the host. See **`mpc-config/systemd/README.md`** → *Fully automated upgrades*.

**Alternatively — Docker socket (`/var/run/docker.sock`) in the container:** **`docker`** CLI/API from mpc-auth avoids the trigger file but gives the container **full Docker API access** vs the host — usually worse for security than **systemd.path**.


<a id="ssh-access-allowlist"></a>
## SSH access allowlist

Password SSH stays on after install. The Node page **SSH Access** panel can generate a key pair in the browser, install the public key, and turn password login off. Enabling the IP allowlist requires key-only login and **at least one IP address or CIDR**. Two distinct IPs are recommended so one lost machine still leaves a recovery IP. Host automation consumes **`pending-ssh-access.json`** via **`mpc-auth-ssh-access-pending.path`**. If every listed IP is lost, or the SSH key is lost after password login is off, use the VPS provider console to restore access.

<a id="get-ssh-access"></a>
#### `GET /ssh/access`

Returns the SSH allowlist and current SSH session source IPs. Loopback / SSH-tunnel attach.

**Response `data` (typical):**
```json
{
  "enabled": false,
  "entries": [],
  "currentSshSessionIps": ["203.0.113.10"],
  "pending": false,
  "pendingPath": "/var/lib/mpc-auth-docker/pending-ssh-access.json",
  "updatedAt": "",
  "lastError": "",
  "passwordLogin": true,
  "keyOnly": false,
  "loginStateReady": true,
  "keys": [],
  "recoveryHint": "If every listed IP is lost, or the SSH key is lost after password login is off, use the VPS provider console to restore access."
}
```

<a id="post-ssh-setaccess"></a>
#### `POST /ssh/setAccess`

Management-signed JSON (canonical body with **`clientSig`** cleared for verification):

```json
{
  "nonce": 14,
  "clientSig": "…",
  "nodeKey": "<128-hex>",
  "enabled": true,
  "entries": ["203.0.113.10", "198.51.100.20"]
}
```

- **`enabled`**: **`true`** to apply the allowlist; **`false`** to disable it. Disabling the allowlist reopens SSH to every IP and leaves password login unchanged.
- **`entries`**: IPv4/IPv6 addresses or CIDRs. Enabling requires **at least one IP address or CIDR**. Two distinct IPs are recommended.
- Enabling also requires key-only login and at least one installed SSH key.
- When enabling, the current SSH session IP must be inside the new allowlist.
- Writes **`pending-ssh-access.json`**. Host systemd applies UFW/iptables rules for TCP **22**.
- **`503`** when **`MPC_AUTH_SSH_ACCESS_PENDING_FILE`** / host **`mpc-auth-ssh-access-pending.path`** is not configured.

**Response `data`:** **`enabled`**, **`entries`**, **`message`**.

<a id="post-ssh-addkey"></a>
#### `POST /ssh/addKey`

Management-signed JSON. Installs **`publicKey`** in **`mpcnode`** `authorized_keys`. The private key never leaves the operator PC.

```json
{
  "nonce": 15,
  "clientSig": "…",
  "nodeKey": "<128-hex>",
  "comment": "continuum-node",
  "publicKey": "ssh-ed25519 AAAA… continuum-node"
}
```

<a id="post-ssh-setkeyonly"></a>
#### `POST /ssh/setKeyOnly`

Management-signed JSON. **`keyOnly: true`** turns password login off. **`keyOnly: false`** turns it back on. Turning password login off requires at least one installed SSH key.

```json
{
  "nonce": 16,
  "clientSig": "…",
  "nodeKey": "<128-hex>",
  "keyOnly": true
}
```

<a id="get-vpn-status"></a>
#### `GET /vpn/status`

Returns WireGuard VPN automation status for the **VPN Panel** in continuumdao-node-app. Loopback / SSH-tunnel attach (same as other attached-node reads). Admin VPN is full tunnel only and cannot reach the node API, agent, or SSH.

**Response `data` (typical):**
```json
{
  "available": true,
  "installed": true,
  "active": false,
  "listenPort": 51820,
  "serverAddress": "10.8.0.1/24",
  "vpnNetworkCidr": "10.8.0.0/24",
  "endpointHost": "203.0.113.50",
  "profiles": ["full"],
  "clientConfigured": true,
  "pendingVpnPath": "/var/lib/mpc-auth-docker/pending-vpn.json",
  "profile": "full",
  "obfuscation": "none",
  "obfuscationAvailable": true,
  "shadowsocksListenPort": 8388,
  "shadowsocksMethod": "chacha20-ietf-poly1305",
  "directWireGuardBlocked": false,
  "dnsFilter": "none",
  "availableDnsFilters": [],
  "dnsFilterCapabilitiesPath": "",
  "privileged": true,
  "privilegeSource": "vectm_attach"
}
```

- **`privileged` / `privilegeSource`**: cached veCTM privilege hint (`vectm_attach`). Enabling VPN requires `GET /getNodePrivilegeStatus` `entitled: true` (403 otherwise).

- **`available`**: **`true`** when **`MPC_AUTH_VPN_PENDING_FILE`** / **`MpcAuthVpnPendingPath`** is configured in compose (host apply via systemd on VPS/Linux Docker Desktop, or WSL/macOS watcher on Docker Desktop).
- **`active`**: read from host **`vpn-state.json`** (written by **`mpc-auth-vpn-enable.sh`** / **`disable`**).
- **`profile`**: **`full`** when active. Empty or retired **`split`** is treated as **`full`**.
- **`obfuscation`**: **`none`** or **`shadowsocks`** — from **`vpn-state.json`** when active; **`none`** when inactive.
- **`obfuscationAvailable`**: **`true`** when host has **`ssserver`** on **`PATH`** and host profile supports obfuscation (**VPS**, **Linux Docker Desktop**). **`false`** on WSL/macOS desktop profiles until fully validated (panel should hide the toggle).
- **`shadowsocksListenPort`** / **`shadowsocksMethod`**: from **`configs.yaml`** **`Shadowsocks.*`** and persisted server config.
- **`directWireGuardBlocked`**: **`true`** when obfuscation is active and host blocks public UDP **`51820`** (iptables **`! -i lo`** DROP).
- **`dnsFilter`**: node-level resolver **`none`** (default), **`blocky`**, or **`dnsmasq`**. Applies to the operator full-tunnel profile and to peer egress.
- **`availableDnsFilters`**: engines the host can run (**`blocky`** and/or **`dnsmasq`**). Empty on desktop/WSL, when systemd automation is off, or until **`systemd/install-mpc-auth-docker-systemd.sh`** has written **`vpn-host-dns-filter.json`** and the binary is installed. **`none`** is always valid and is not listed.
- **`dnsFilterCapabilitiesPath`**: that capabilities file (empty when unset).
- **`endpointHost`**: public IP/hostname for the WireGuard client **`Endpoint`** on **this** node when **`obfuscation`** is **`none`**. When **`shadowsocks`**, client **`Endpoint`** is **`127.0.0.1:<localTunnelPort>`** (default **`51821`**) via **`sslocal`** tunnel — **`endpointHost`** still identifies the Shadowsocks server address for **`sslocal`** JSON.

**`GET /vpn/egress/status`** returns the same **`dnsFilter`** and **`availableDnsFilters`**. Change them with **`POST /vpn/setDnsFilter`** (no separate egress route).

**Host firewall:** on UFW + Docker VPS hosts, **`mpc-auth-vpn-enable.sh`** adds **`PostUp`** **`iptables`** rules so UDP **`51820`** reaches **`wg0`** when **`obfuscation`** is **`none`** (see **`systemd/README.md`**). With **`obfuscation: shadowsocks`**, public UDP **`51820`** is blocked and TCP/UDP **`Shadowsocks.ListenPort`** (default **`8388`**) must be open at UFW and the cloud provider. Some cloud panels also require **inbound UDP 51820** (direct mode) or **TCP+UDP 8388** (obfuscated mode) at the provider layer.

<a id="shadowsocks-transport-obfuscation"></a>
#### Shadowsocks transport obfuscation

When **`obfuscation`** is **`shadowsocks`**, WireGuard packets travel inside a [shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust) UDP tunnel:

1. **Node host** runs **`ssserver`** (systemd **`mpc-auth-shadowsocks.service`** on VPS/Linux Docker Desktop; background process on WSL/macOS).
2. **Operator client** runs **`sslocal`** in **tunnel** mode (`protocol: tunnel`, `mode: udp_only`) forwarding to **`127.0.0.1:51820`** on the server.
3. **WireGuard client** uses **`Endpoint = 127.0.0.1:51821`** (default local tunnel port) and reduced **MTU** (default **`1280`**).

Server config template: **`systemd/shadowsocks/ssserver.json.template`**. Client tunnel template: **`systemd/shadowsocks/sslocal-tunnel.json.template`**.

<a id="post-vpn-setenabled"></a>
#### `POST /vpn/setEnabled`

Management-signed JSON (canonical body with **`clientSig`** cleared for verification):

```json
{
  "nonce": 10,
  "clientSig": "0x… or 128-hex-ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "enabled": true,
  "profile": "full",
  "obfuscation": "shadowsocks"
}
```

- **`enabled`**: **`true`** to bring up **`wg0`** on the host; **`false`** to tear it down.
- **`profile`**: **`full`**. Empty or retired **`split`** becomes **`full`**. Client **`AllowedIPs = 0.0.0.0/0`**. Host enables NAT on **`wg0`**. Node attach stays on the SSH tunnel.
- **`obfuscation`**: **`none`** (default) — direct UDP **`51820`**. **`shadowsocks`** — generate/read Shadowsocks password, write **`/var/lib/mpc-auth-docker/shadowsocks/ssserver.json`**, include **`obfuscation`** in **`pending-vpn.json`**. Rejected with **`400`** when **`obfuscationAvailable`** is **`false`**.

On first enable, mpc-auth generates server/client WireGuard keypairs under **`/var/lib/mpc-auth-docker/wireguard/`**, writes **`wg0.conf`**, then atomically writes **`pending-vpn.json`**:

```json
{ "action": "enable", "profile": "full", "obfuscation": "shadowsocks", "dnsFilter": "none", "dnsUpstream": "1.1.1.1" }
```

**`dnsFilter`** and **`dnsUpstream`** are the current engine and **`WireGuard.FullTunnelDns`**. Host **`enable`** keeps the engine; it does not change it. Use **`POST /vpn/setDnsFilter`** to change the resolver without restarting WireGuard.

Host automation runs **`mpc-auth-apply-pending-vpn.sh`** (**`mpc-auth-vpn-pending.path`** on systemd hosts, WSL/macOS watcher on Docker Desktop). Profile or obfuscation changes trigger disable-then-enable.

**Response `data`:** **`pendingVpnWritten`**, **`pendingVpnFile`**, **`message`**, optional **`pendingVpnFileError`**.

<a id="post-vpn-setdnsfilter"></a>
#### `POST /vpn/setDnsFilter`

Management-signed JSON (canonical body with **`clientSig`** cleared for verification):

```json
{
  "nonce": 12,
  "clientSig": "0x… or 128-hex-ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "engine": "blocky"
}
```

**`engine`**: **`none`**, **`blocky`**, or **`dnsmasq`**. Sets the node-level DNS ad-blocking resolver without restarting WireGuard.

- **`none`** — full-tunnel and egress client configs use **`WireGuard.FullTunnelDns`** (default **`1.1.1.1`**). No local resolver.
- **`blocky`** or **`dnsmasq`** — full-tunnel admin **`DNS`** is the **`wg0`** gateway (host from **`ServerAddressCidr`**); egress client **`DNS`** is the **`wg-egress`** gateway. The resolver forwards other names to **`FullTunnelDns`**. Host INPUT allows DNS 53 from the VPN CIDR only while the filter is on.
- An engine other than **`none`** uses the same veCTM billing and **`peerTunnelCodecAligned`** gate as VPN enable. **`none`** does not.
- Writes **`dnsFilter`** into **`vpn-state.json`** and the egress store, then pending JSON with **`"action":"dnsFilter"`** and **`dnsUpstream`**. Host automation runs only **`mpc-auth-vpn-dns-filter.sh`**.
- One resolver, bound only to live WireGuard gateway IPv4s (**`mpc-auth-blocky.service`** or **`mpc-auth-dnsmasq.service`**). While filtering is on, iptables NAT redirects UDP/TCP **53** on **`wg0`** and **`wg-egress`** to local **:53**. DNS-over-HTTPS still bypasses that redirect.
- Blocklist: HaGeZi domains light. **`dnsmasq`** refreshes on **`mpc-auth-vpn-dns-blocklist.timer`** (daily). Blocky refreshes itself.
- Crossing **`none`** and an engine changes the **`DNS`** line; re-download the client config. Switching **`blocky`** and **`dnsmasq`** does not.
- **`400`** when **`engine`** is not **`none`** and is not in **`availableDnsFilters`**.
- Existing hosts must re-run **`systemd/install-mpc-auth-docker-systemd.sh`** to install binaries, units, and **`/var/lib/mpc-auth-docker/vpn-host-dns-filter.json`**.

<a id="post-vpn-clientconfig"></a>
#### `POST /vpn/clientConfig`

Management-signed JSON:

```json
{
  "nonce": 11,
  "clientSig": "…",
  "nodeKey": "<128-hex>",
  "profile": "full"
}
```

Returns WireGuard client configuration. When **`obfuscation`** is **`none`**, response **`data`** includes **`configText`** and **`filename`** (legacy shape). Empty or retired **`split`** is treated as **`full`**.

When **`obfuscation`** is **`shadowsocks`** (read from **`vpn-state.json`** or request body override), **`data`** includes:

| Field | Purpose |
|-------|---------|
| **`wireGuardConfigText`** | WG **`.conf`** with **`Endpoint = 127.0.0.1:51821`**, **`MTU = 1280`** |
| **`shadowsocksLocalConfigText`** | **`sslocal`** JSON (tunnel mode) |
| **`shadowsocksUri`** | Optional **`ss://…`** for mobile clients |
| **`setupInstructions`** | Operator steps: run **`sslocal`**, then **`wg-quick up`** |
| **`filename`** | Suggested WG filename (e.g. **`continuum-wg0-obfuscated.conf`**) |
| **`shadowsocksLocalFilename`** | e.g. **`continuum-sslocal.json`** |

Contains the **client private key** and **Shadowsocks password** — treat like secrets; only download over TLS or SSH tunnel.

**Admin client config:** **`AllowedIPs = 0.0.0.0/0`**, and **`DNS`** is the **`wg0`** gateway when **`dnsFilter`** is **`blocky`** or **`dnsmasq`**, otherwise **`WireGuard.FullTunnelDns`** (default **`1.1.1.1`**). Download name is **`cont-full.conf`**. Egress client configs use the same DNS rule with the **`wg-egress`** gateway when filtering is on.

<a id="post-vpn-rotatekeys"></a>
#### `POST /vpn/rotateKeys`

Management-signed JSON:

```json
{
  "nonce": 13,
  "clientSig": "…",
  "nodeKey": "<128-hex>"
}
```

Regenerates admin WireGuard server/client keys and any existing Shadowsocks / obfuscator passwords under **`/var/lib/mpc-auth-docker/`**, rewrites server configs, and rotates matching egress files when present. Previous client configs stop working. If VPN or egress sharing is active, host automation reloads the new server configs. Download a new **full-tunnel** config from the VPN Panel. Node attach stays on the SSH tunnel; VPN remains a network path only and cannot reach the node API, agent, or SSH. **`POST /vpn/clientConfig`** stays management-signed.

Logic reference: **`scripts/lib/mpc-auth-vpn-shadowsocks-config.py`** **`client`** subcommand.

<a id="peer-egress-vpn-wg-egress"></a>
### Peer egress VPN (`wg-egress`, Option 1)

Separate from admin **`wg0`**: optional **full-exit** routing through a configured peer’s public IP. Consumers receive WireGuard (+ optional Shadowsocks) only — **no management API** on **`10.9.0.1:8080`**. Access is scoped to **`GET /getConfiguredNodeKeys`** peers; **auto-revoke** when a peer disappears from the configured roster.

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| GET | `/vpn/egress/status` | Read (**ManagementAPIsPort**, **localhost only**) | Local egress state, `countryCode`, `sharingEnabled`, rate limits, node-level `dnsFilter` |
| GET | `/vpn/egress/availableExits` | Read | Configured peers offering active egress via **MQTT** (`VpnEgressStatusRequest` / `VpnEgressStatusReply`; peer pubkeys from **MQTT relay subscription topics** + **`nodeAddresses`**, or configs.yaml **`keyList`** when set — not HTTP to peer **8080**, PublicDiscoveryPort, or groupId DB lookups) |
| GET | `/vpn/egress/myAccessStatuses` | Read | This node's egress access on each peer exit via **MQTT** (`VpnEgressConsumerAccessRequest` / `VpnEgressConsumerAccessReply`) |
| POST | `/vpn/egress/setSharing` | Management sig | Enable/disable offering egress; `obfuscation`, `defaultRateLimitMbps` |
| POST | `/vpn/egress/requestClientConfig` | Management sig | On consumer node: `{ targetAddress }` → signed MQTT request to egress, returns config |
| POST | `/vpn/egress/issueClientConfig` | Node-key sig (management :8080 loopback) | `{ consumerNodeKey, issuedAt, clientSig }` — issues keys on egress. Remote peers use **MQTT** (`VpnEgressIssueRequest` / `VpnEgressIssueReply`), not PublicDiscoveryPort or ScannerRelayerPort. |
| POST | `/vpn/egress/revokePeer` | Management sig | Revoke consumer WireGuard access and keep the issued record |
| POST | `/vpn/egress/removePeer` | Management sig | Delete a revoked consumer record and free its VPN address |

Host automation: **`pending-vpn-egress.json`** → **`mpc-auth-vpn-egress-pending.path`** → **`wg-quick@wg-egress`** with NAT + optional **`tc`** per peer (**`peer-rate-limits.json`**). Env: **`MPC_AUTH_VPN_EGRESS_PENDING_FILE`**, **`MPC_AUTH_VPN_EGRESS_STATE_FILE`**.

**`process_config.sh`** (host firewall step): adds UFW allow for egress WireGuard UDP (**`WireGuardEgress.ListenPort`**, default **51830**), Shadowsocks egress TCP+UDP (**`ShadowsocksEgress.ListenPort`**, default **8390**), wg-obfuscator egress UDP (**`WgObfuscatorEgress.ListenPort`**, default **51832**), and udp2raw egress TCP (**`Udp2rawEgress.ListenPort`**, default **8443**), with provider-panel reminders for the same ports. After matching this host to **`nodeAddresses`**, it also sets **`WireGuardEgress.EndpointHost`** when missing so **`GET /vpn/egress/status`** and issued client configs expose a stable public endpoint without blocking on **`getPublicIP()`**.

Egress obfuscation options: **`none`**, **`shadowsocks`**, **`wg_obfuscator`**, **`udp2raw`** (LWO is admin VPN only). Client bundles include transport artifacts matching the provider's sharing setting (`cont-egss.json`, `cont-wgo.conf`, or `cont-u2r.sh`).

Default ports: WireGuard **`51830`**, Shadowsocks egress **`8390`** (separate from admin VPN).

<a id="mongodb-integrity-report-read-only"></a>
## MongoDB integrity report and automated repair

Read-only diagnostics (**`GET /checkDatabase`**) and optional **automated corrections** (**`POST /fixDatabase`**) share the same scanning logic on the server. Repairs run only under [**restart quiescence**](#restart-quiescence-maintenance-detail): while **`draining`** is **`true`**, **`POST /fixDatabase`** returns **`503`** until **`GET /maintenance/restartGate`** reports **`readyForProcessExit`** (`draining` **and** **`inFlight`** **`0`**), matching **`POST /backupDatabase`** / **`POST /restoreDatabase`** behavior.

These checks from **`GET /checkDatabase`** are **reports only** — that handler performs **no writes**. The scan is bounded by a **server-side timeout** (on the order of minutes on large databases).

**Authentication / eligibility:** **`GET /checkDatabase`** does **not** require **`VerifyMgtKeySig`** and does **not** use the same **deterministic nodeKey + bootstrap_key** gate as [`POST /backupDatabase`](#post-backupdatabase) and related backup routes. Treat it like other unsigned diagnostic **GET** routes on **`ManagementAPIsPort`**: restrict access with **firewall / VPN / SSH tunnel** as you would for the full management API.

**`POST /fixDatabase`** requires **`VerifyMgtKeySig`** and the **same deterministic-node eligibility** as **[MongoDB backup routes](#database-backup-maintenance)** (`403` when ineligible).

<a id="get-checkdatabase"></a>
#### `GET /checkDatabase`

**Success `data`:** a **`CheckDatabaseReport`** object (JSON), including:

- **`checkedAtUtc`**, **`baseDb`**
- **`summary`:** counts of **`error`** / **`warning`** / **`info`** issues, **`configuredGroupCount`**, **`groupDatabaseScanned`**
- **`issues`:** array of findings; each item has **`severity`**, **`scope`**, **`code`**, **`detail`**, optional **`hint`**, optional **`ref`** (e.g. `groupId`, `requestId`, collection name)
- **`baseCollectionSampleCounts`:** document counts for principal **base** database collections (Group, NewGroup, local chain/token/known-addresses, node key, etc.)
- **`perGroup`:** for each configured **GroupId**, counts and cross-checks for that shard’s **`KeyGen`**, **`KeyGenRequest`**, **`SignRequest`**, **`Sign`**, **`KeyGenMessage`**, plus a map of **`pubkeyhex` → keygen `requestid`** and sign requests that reference a missing keygen
- **`orphanGroupDatabases`**, **`otherMongoDatabasesMatchingBasePrefix`:** Mongo database names that look like per-group shards (`{DBName}_…`) but do not match any configured group’s resolved DB name (stale shard, truncation, or restore mismatch)

**What it validates (high level):**

- **`Group`** rows: **`GroupId`**, node keys in **`KeyList`**
- **Per-group `KeyGen` / `KeyGenRequest`:** embedded **`KeyGenRequestDataPb`** (including BSON field-name fallbacks), **`GroupId` matches the shard**, **`KeyType` / `MsgCheck`** vs node allowlists, **`pubkeyhex`** shape for **secp256k1** / **ed25519**, **`globalnonce` / `val`** for secp256k1 fee nonce integrity
- **`SignRequest` / `Sign`:** embedded **`SignRequestDataPb`**, **`PubKey` ↔ KeyGen` in that group**, **`KeyGenRequestId`** vs the keygen’s **`requestid`**, batch vs single message-hash consistency
- **Local-only docs:** **`LocalChainConfig`**, **`LocalTokenConfig`**, **`LocalKnownAddresses`**, plus light checks on **`ExtraPublicMgtKeys`**
- **KeyGen messaging:** **`keyGenId`** references a known keygen **`requestid`** in the shard

**Errors:** **`503`**-class if database services are unavailable; **`500`** if the scan fails (e.g. Mongo error). **`200`** with **`code: 0`** when the report is produced, even when the report lists many **`severity: "error"`** findings (those describe data issues, not HTTP failure).

<a id="post-fixdatabase"></a>
#### `POST /fixDatabase`

**When to use:** After **`GET /checkDatabase`** shows repairable issue codes and you have entered [**maintenance draining**](#restart-quiescence-maintenance-detail) (`POST /maintenance/requestRestartPrep`, poll **`GET /maintenance/restartGate`** until **`readyForProcessExit`**).

**Signing:** Canonical JSON with **`clientSig`** cleared for **`VerifyMgtKeySig`** — same **`nonce` / `clientSig` / `nodeKey`** pattern as **`POST /backupDatabase`** ([management signatures](#management-signatures-nodekey)).

**Body:**

- **`instruction`** (required): **`"error"`** — apply fixes only for issues with **`severity`** **`error`**; **`"error_and_warning"`** — **`error`** and **`warning`**; **`"all"`** — **`error`**, **`warning`**, and **`info`** (only codes that have an implementation are changed; most findings have no auto-fix).
- **`report`** (required): the **`data`** object from **`GET /checkDatabase`** (must include **`checkedAtUtc`**). The signature **binds the operator request** to that snapshot. The server **always re-runs the full integrity scan** before applying fixes; repairs are driven by **current** MongoDB state and the **`instruction`** filter, **not** by stale entries in the submitted report alone.

**Automated fixes (current implementation):**

| Issue `code` | Action |
|--------------|--------|
| **`keygen_globalnonce_val_mismatch`** | **`$set`** **`val`** **`= hash(globalnonce)`** on the **`KeyGen`** row (secp256k1) when it still mismatches |
| **`sign_request_keygen_id_mismatch`** | Set embedded **`SignRequestDataPb.KeyGenRequestId`** to **`expectedKeyGenRequestId`** from the scan (**`SignRequest`** collection) |
| **`sign_result_keygen_id_mismatch`** | Same for **`Sign`** / **`SignResult`** |

Other finding codes are **skipped** until a repair is implemented. Failed repair attempts appear in **`fixesFailed`** with an error message.

**Success `data`:** **`instruction`**, **`inputReportCheckedAtUtc`**, **`fixesApplied`**, **`fixesFailed`**, **`summaryBefore`**, **`summaryAfter`**, **`issueCountBefore`**, **`issueCountAfter`**, **`reportAfter`** (full second **`GET /checkDatabase`**-shaped report).

**HTTP errors:** **`400`** validation; **`401`** / **`403`** signature or backup eligibility; **`503`** while **`draining`** and not yet **`readyForProcessExit`**; **`500`** scan or internal error.

<a id="database-backup-maintenance"></a>
## MongoDB backup, restore, and bootstrap key (maintenance)

These routes require **`VerifyMgtKeySig`** (Ethereum **`NodeMgtKey`** and/or allowed **Ed25519** keys). **Additional gate:** the node’s stored **`nodeKey`** must match the **P-256 public key** derived from **`configs.yaml` `PublicMgtKey`** and the on-disk **`bootstrap_key/ed25519_private.hex`** (see **`DeterministicNodeKey`** in **`mpc-auth`** and **`docs-internal/DATABASE_BACKUP_RESTORE_PLAN.md`**). Legacy **random** `nodeKey` nodes receive **403** on **`POST /backupDatabase`**, **`POST /fetchDatabaseBackup`**, **`POST /postDatabaseBackup`**, **`POST /restoreDatabase`**, **`POST /fetchBootstrapKey`**, **`POST /fetchAddedManagementKey`**, and **`POST /fixDatabase`**. **`GET /listDatabaseBackups`** is read-only metadata only and does **not** require a management signature or this eligibility gate.

**Bootstrap file install/remove (separate):** **`POST /postBootstrapKey`** and **`POST /removeBootstrapKey`** are management-signed writes/deletes of **`bootstrap_key/ed25519_private.hex`** (see below). They use **`VerifyMgtKeySig`** but **not** the same deterministic-node / backup eligibility gate as the routes in the preceding paragraph, and they are **excluded** from [restart draining](#restart-quiescence-maintenance-detail) (no **503** while **`draining`**).

**Added management key files (separate):** Keys added via **`POST /addManagementKey`** are stored in Mongo and written once to **`/app/added_keys/added_key_<N>`** (PKCS#8 PEM) and **`added_key_<N>.pub`**. **`POST /fetchAddedManagementKey`**, **`POST /postAddedManagementKey`**, and **`POST /removeAddedManagementKey`** operate on those **disk files only** — they do **not** add/remove Mongo allowed-key rows (**`POST /addManagementKey`** / **`POST /removeManagementKey`** remain the lifecycle routes). **`fetchAddedManagementKey`** uses the same deterministic-node eligibility and TLS/loopback transport rule as **`fetchBootstrapKey`**. **`postAddedManagementKey`** / **`removeAddedManagementKey`** are **not** subject to backup eligibility or maintenance draining (same class as bootstrap post/remove).

**Config / layout (defaults):** beside **`configs.yaml`** — directory **`bootstrap_key/`** (private seed file **`ed25519_private.hex`**, `0600`), directory **`added_keys/`** ( **`added_key_<N>`** PEM + **`.pub`**, default **`/app/added_keys`** in Docker), and **`database_backups/`** (encrypted JSON envelopes). Override with **`BootstrapKeyDir`** / **`DatabaseBackupsDir`** in **`configs.yaml`** (absolute or relative to the configs.yaml parent directory). In **mpc-config** Docker Compose, **`./database_backups`** is bind-mounted to **`/app/database_backups`** so the default **`DatabaseBackupsDir: database_backups`** persists on the host next to the compose project. If **`bootstrap_key`** or **`added_keys`** is bind-mounted **read-only** into the container, **`POST /postBootstrapKey`**, **`POST /removeBootstrapKey`**, **`POST /postAddedManagementKey`**, and **`POST /removeAddedManagementKey`** cannot change files from inside the container — use a read-write mount (or change files on the host) for API-driven provisioning.

**Provisioning:** **`process_config.sh`** always runs **`tools/bootstrap_key_provision.py`**. If **`PublicMgtKey`** is still empty after the management-key step, it writes **`bootstrap_key/ed25519_private.hex`**, sets **`PublicMgtKey`**, and sets **`DeterministicNodeKey: true`**. If **`PublicMgtKey`** is **already set** but **`DeterministicNodeKey`** was never written (common with **`provision-node.sh --public-mgt-key`**), the same script **verifies **`bootstrap_key/ed25519_private.hex`** matches **`configs.yaml`** and sets **`DeterministicNodeKey: true`**. Operators must archive **`bootstrap_key/`** securely (or call **`POST /fetchBootstrapKey`** over TLS after the node is up). For reinstallations, **`bootstrap_key/`** must exist **before** provisioning finishes so mpc-auth initializes Mongo with deterministic **`nodeKey`** (or wipe Mongo after **`DeterministicNodeKey`** plus seed are correct).

<a id="post-backupdatabase"></a>
#### `POST /backupDatabase`

**Body (signed JSON, `sig` cleared for verification; include `nonce`, optional `nodeKey` binding):**  
- **`includeGroupIds`** / **`excludeGroupIds`:** mutually exclusive; omit both to back up all **configured** group DBs plus the main **`DBName`** database.  
- **`mongoRootUsername`** / **`mongoRootPassword`:** optional; merged into **`MongodbUri`** when MongoDB uses auth (**`mongodump`**).
- **`notes`** (optional): Operator comment, **at most 256 Unicode code points**; stored in plaintext in the backup JSON envelope and echoed in the API **`data`**; must be part of the signed payload if sent.

**Process:** **`mongodump`** to an in-memory archive → **AES-256-GCM** encrypt (key from HKDF on bootstrap seed) → write JSON envelope under **`database_backups/`** (`ciphertextSha256`, `backupGroupFilter`, etc.).

**Success `data`:** includes **`backupId`** (backup filename), **`path`** (full path written), `backupUtc`, `ciphertextSha256`, `ciphertextByteLength`, `backupFileSizeBytes`, plus identifying fields (`notes`, filter, etc.).

<a id="get-listdatabasebackups"></a>
#### `GET /listDatabaseBackups`

**Auth:** none (read-only metadata; same class as [`GET /checkDatabase`](#get-checkdatabase)). Returns only **`backupId`**, **`backupUtc`**, and operator **`notes`** from envelope headers — not ciphertext or bootstrap material.

**Success `data`:** `{ "backups": [ { "backupId", "backupUtc", "notes" }, ... ] }` sorted **newest first** (by envelope `backupUtc`, with filename tie-break). Only files named `{first 20 chars of nodeKeyPublic}.backup.*.json` under **`database_backups/`** are listed (legacy `{full nodeKeyPublic}.backup.*.json` still recognized). Malformed files are skipped.

<a id="post-fetchdatabasebackup"></a>
#### `POST /fetchDatabaseBackup`

**Transport:** **`403`** unless the request is **TLS** or **loopback** (same rule as **`POST /fetchBootstrapKey`**). The file is ciphertext, but transport should still be protected.

**Body:** management-signed JSON with **exactly one** of **`backupId`** or **`backupPath`** (same rules as **`POST /restoreDatabase`**; no Mongo fields).

**Success response (not `APIResponse` JSON):** raw bytes of the backup file. The server sets **`Accept-Ranges: bytes`** and uses Go’s **`http.ServeContent`** so clients can resume with an HTTP **`Range`** header (e.g. `bytes=1048576-` for the tail after the first megabyte).

**Notification headers (inspect before/during download):**

- **`X-Mpc-Auth-Database-Backup-Total-Bytes`** — full file size on disk (for progress UI).
- **`X-Mpc-Auth-Database-Backup-Id`** — backup filename.
- **`X-Mpc-Auth-Database-Backup-Resume-Hint`** — reminder to repeat the **same signed POST** and send **`Range`** to continue.

**Stopping:** Close the HTTP client (Ctrl-C in **`curl`**); the server stops reading once the client disconnects. There is **no** configured upper size limit on the stream.

**Example (resume with curl):** use **`curl -C -`** against this POST so **`curl`** sends **`Range`** based on the partially written local file. **Each** request needs a **fresh management nonce/signature** (same as any other POST). Build a **new** signed JSON body for every attempt, including retries after a partial download.

<a id="post-postdatabasebackup"></a>
#### `POST /postDatabaseBackup`

**Purpose:** Copy an encrypted backup JSON from an operator machine onto the node’s **`database_backups/`** directory (same on-disk format as **`POST /backupDatabase`**).

**Quiescence:** Same as **`POST /backupDatabase`** — use **`POST /maintenance/requestRestartPrep`** and poll **`GET /maintenance/restartGate`** until **`readyForProcessExit`** before calling this endpoint while the node is busy.

**Request:** **`multipart/form-data`** with:

- **`meta`:** string holding management-signed JSON (**`PostDatabaseBackupPost`**): **`nonce`**, **`clientSig`**, **`nodeKey`**, **`contentSha256`** (hex **SHA-256** of the raw bytes sent in **`file`**).
- **`file`:** the backup **`.json`** file (UTF-8), unchanged from download or from another node that shares the same **`PublicMgtKey`** / **`bootstrap_key`** identity.

**Validation:** The server checks **`contentSha256`** matches **`file`**, verifies **`VerifyMgtKeySig`** on **`meta`**, then parses the envelope and applies the same logical checks as **`POST /restoreDatabase`** through successful **AES-GCM decrypt** with this node’s **bootstrap** seed (without writing to Mongo yet). **`publicMgtKey`** / **`nodeKeyPublic`** in the envelope must match this node.

**Filename:** Same rule as **`POST /backupDatabase`**, but the timestamp segment is taken from the envelope’s **`backupUtc`** (when the snapshot was created), **not** the upload time — so downloading a backup and **`POST /postDatabaseBackup`** it back yields the **same** `backupId` whenever the envelope is unchanged. The stem is the first **20** characters of **`nodeKeyPublic`** (or this node’s key if the field was omitted in older envelopes). If a file at that path **already exists**, the server returns **`code: 0`** with **`data.message`** `"Database backup was already present"` and **`data.alreadyPresent: true`** (no write; existing file unchanged).

**Success `data`:** **`backupId`**, **`path`**, **`backupFileSizeBytes`**, **`contentSha256`** (hash of uploaded bytes). **`alreadyPresent`** is **`false`** when a new file was written. When **`alreadyPresent`** is **`true`**, **`message`** is **`Database backup was already present`**, **`backupFileSizeBytes`** is the **existing** file on disk, and the file was not modified (**`contentSha256`** is still the uploaded payload hash).

**Errors:** **`400`** for multipart/sha/envelope/decrypt issues; **`401`** for signature failure; **`503`** while draining and not yet **`readyForProcessExit`** (same as other tracked backup POSTs).

**Size:** The server accepts large backup files via **`multipart/form-data`** (parsed with a generous in-memory buffer, then spillover to disk — suitable for typical encrypted snapshots).

<a id="post-restoredatabase"></a>
#### `POST /restoreDatabase`

**Body:** management-signed JSON with **exactly one** of **`backupId`** or **`backupPath`**, plus optional Mongo credentials as above.

- **`backupId`:** the backup **filename only** (no `/` or `..`), e.g. the **`backupId`** from **`POST /backupDatabase`** or **`GET /listDatabaseBackups`**.
- **`backupPath`:** legacy form — relative to **`database_backups/`** or absolute path still constrained to that directory.

**Semantics:** **`mongorestore --archive --drop`** from decrypted payload — **destructive** for databases present in the backup. **`publicMgtKey`** / **`nodeKeyPublic`** in the envelope must match this node.

**Success `data`:** `restoredFrom` (absolute path) and **`backupId`** (basename).

<a id="post-fetchbootstrapkey"></a>
#### `POST /fetchBootstrapKey`

**Body:** management-signed JSON (e.g. `{ "nonce", "sig" }`).

**Transport:** **`403`** when the request is **not** TLS and **not** to **loopback** (`127.0.0.1` / `localhost` / `::1`).

**Success `data`:** `publicMgtKey`, `ed25519PrivateSeedHex` (32-byte seed as 64 hex), `format` discriminator. **Never log** the private material.

<a id="post-postbootstrapkey"></a>
#### `POST /postBootstrapKey`

**Purpose:** Create **`ed25519_private.hex`** under **`EffectiveBootstrapKeyDir`** (default **`bootstrap_key/`** next to **`configs.yaml`**) when it does **not** already exist.

**Quiescence:** **None** — this route is **not** in **`maintenancePathsCritical`**; it is **not** refused with **503** while **`draining`**.

**Body:** management-signed JSON (**`PostBootstrapKeyPost`**): **`nonce`**, **`clientSig`**, **`nodeKey`**, **`ed25519PrivateSeedHex`** (64 hex chars, 32-byte seed). Canonical JSON for verification uses **`clientSig` cleared.

**Success when absent:** writes the file with mode **`0600`** (and creates the directory **`0700`** if needed). **`data`:** **`path`**, **`wrote: true`**, **`alreadyPresent: false`**.

**Success when already present:** **`code: 0`**, **`data.message`** **`Bootstrap key already in place`**, **`alreadyPresent: true`**, **`wrote: false`** — existing file is **not** overwritten.

**Errors:** **`400`** validation/signature payload issues; **`401`** signature verification failure.

<a id="post-removebootstrapkey"></a>
#### `POST /removeBootstrapKey`

**Purpose:** Delete **`ed25519_private.hex`** under **`EffectiveBootstrapKeyDir`** if it exists.

**Quiescence:** **None** — same as **`POST /postBootstrapKey`** (not tracked for restart draining).

**Body:** management-signed JSON (**`RemoveBootstrapKeyPost`**): **`nonce`**, **`clientSig`**, **`nodeKey`**.

**Success when file existed:** **`data`:** **`path`**, **`removed: true`**, **`message`** **`Bootstrap key file removed`**.

**Success when file missing:** **`code: 0`**, **`removed: false`**, **`message`** **`Bootstrap key file was not present`**.

**Errors:** **`401`** signature failure; **`500`** if **`stat`**/**`remove`** fails unexpectedly.

<a id="post-fetchaddedmanagementkey"></a>
#### `POST /fetchAddedManagementKey`

**Purpose:** Export the on-disk private key for an **added** Ed25519 management signer (**`added_keys/added_key_<N>`**), not the bootstrap **`PublicMgtKey`**.

**Body:** management-signed JSON (**`FetchAddedManagementKeyPost`**): **`nonce`**, **`clientSig`**, **`nodeKey`**, **`publicKeyHex`** (64 hex; must match an active extra key in Mongo — use **`GET /getAllowedEd25519MgtKeys`**).

**Transport:** **`403`** when the request is **not** TLS and **not** to **loopback** (same rule as **`POST /fetchBootstrapKey`**).

**Eligibility:** Same deterministic-node gate as backup routes.

**Quiescence:** Tracked — requires **`readyForProcessExit`** while **`draining`**.

**Success `data`:** **`publicKeyHex`**, **`slotN`**, **`privateKeyPem`** (PKCS#8), **`ed25519PrivateSeedHex`**, **`format`**, **`path`**. **Never log** private material.

**Errors:** **`400`** if **`publicKeyHex`** is bootstrap **`PublicMgtKey`** (use bootstrap routes); **`404`** if pubkey is not an active added key or PEM file is missing.

<a id="post-postaddedmanagementkey"></a>
#### `POST /postAddedManagementKey`

**Purpose:** Create **`added_key_<N>`** (PKCS#8 PEM, `0600`) and **`added_key_<N>.pub`** when absent. **`publicKeyHex`** must already exist as an active extra key in Mongo (from **`POST /addManagementKey`**).

**Quiescence:** **None** — not tracked for restart draining.

**Body:** management-signed JSON (**`PostAddedManagementKeyPost`**): **`nonce`**, **`clientSig`**, **`nodeKey`**, **`publicKeyHex`**, and **exactly one** of **`privateKeyPem`** (PKCS#8) or **`ed25519PrivateSeedHex`**. Seed/PEM must match **`publicKeyHex`**.

**Success when absent:** **`data`:** **`path`**, **`wrote: true`**, **`alreadyPresent: false`**, **`publicKeyHex`**, **`slotN`**.

**Success when already present:** **`code: 0`**, **`message`** **`Added management key file already in place`**, **`alreadyPresent: true`**, **`wrote: false`**.

<a id="post-removeaddedmanagementkey"></a>
#### `POST /removeAddedManagementKey`

**Purpose:** Delete **`added_key_<N>`** and **`added_key_<N>.pub`** on disk if present. Does **not** soft-remove the key from Mongo — use **`POST /removeManagementKey`** for that lifecycle.

**Quiescence:** **None** — same as **`POST /postAddedManagementKey`**.

**Body:** management-signed JSON (**`RemoveAddedManagementKeyPost`**): **`nonce`**, **`clientSig`**, **`nodeKey`**, **`publicKeyHex`**.

**Success when files existed:** **`data`:** **`path`**, **`removed: true`**, **`message`** **`Added management key file removed`**, **`publicKeyHex`**, **`slotN`**.

**Success when files missing:** **`code: 0`**, **`removed: false`**, **`message`** **`Added management key file was not present`**.

<a id="endpoint-categories"></a>
## Endpoint Categories

### 1. Node Information Endpoints

<a id="get-version"></a>
#### `GET /version`
Returns the current **application release** version (semver string) and the date it was set for that release.

**Docker tag vs. `data.version`:** Your compose file may pull **`continuumdao/mpc-auth:latest`** (default in mpc-config templates) or any other registry tag you set via **`MPC_AUTH_COMPOSE_APP_IMAGE`**. That tag only selects **which image** to run. The **`version`** field here is **not** the Docker tag: it is the **mpc-auth build version** compiled into the binary when that image was produced (e.g. **`v1.1`**). So after **`docker compose pull`** and **`docker compose up -d`**, use **`GET /version`** on the management or public discovery port (per your deployment) to read the **semver of the running app**. Official **`latest`** builds should still embed a normal semver in the binary (so operators see **`v1.1`** in **`data.version`** even though the image reference is **`…:latest`**).

Also served on **PublicDiscoveryPort** (e.g. **18080**) when that listener is split from **ManagementAPIsPort**. Use discovery or management URL.

**Diagnostics:** `data.cggmp24UpstreamGitRev` and **`data.givreUpstreamGitRev`** are git revisions of the Lockness **cggmp21** and **givre** crates pinned in the build (via CGO FFI). Each is **non-empty** only when the binary was built with **`-tags rust`** and the corresponding FFI library is linked; default builds omit them (empty string). Use them to confirm which upstream revision an image was compiled against.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "version": "v1.1",
    "versionDate": "2024-01-15",
    "cggmp24UpstreamGitRev": "",
    "givreUpstreamGitRev": ""
  }
}
```

**Field Descriptions:**
- `version`: The current node **application** version string (e.g. **`v1.12`**) — from the running binary, not necessarily the Docker image tag (`latest`, `v1.0`, etc.).
- `versionDate`: The date when this version was set/changed (ISO 8601 date format, e.g., "2024-01-15")
- `cggmp24UpstreamGitRev`: Pinned upstream git revision for the CGGMP24 Rust stack when built with **`-tags rust`**; otherwise `""` (see **Diagnostics** above).
- `givreUpstreamGitRev`: Pinned upstream git revision for the FROST/givre Rust stack when built with **`-tags rust`**; otherwise `""`.

<a id="get-getmachineinfo"></a>
#### `GET /getMachineInfo`
Returns machine information (CPU, memory, disk, etc.). By default, returns cached data from MongoDB. Automatically refreshes if data doesn't exist or is older than 1 month.

**Query Parameters:**
- `refresh` (optional): If `true`, forces a fresh fetch and updates MongoDB. If `false` (default), returns cached data from MongoDB, but automatically refreshes if:
  - No cached data exists, or
  - Last refresh was more than 1 month ago

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "cpu": {
      "cores": 8,
      "usagePercent": 0.0
    },
    "memory": {
      "totalGB": "16.00 GB",
      "usedGB": "8.50 GB",
      "availableGB": "7.50 GB"
    },
    "disk": {
      "totalGB": "500.00 GB",
      "usedGB": "250.00 GB",
      "availableGB": "250.00 GB"
    },
    "os": {
      "version": "linux 6.5.0"
    },
    "cpuInfo": {
      "version": "Intel Core i7-9700K",
      "physicalCores": 4,
      "logicalCores": 8
    },
    "vps": {
      "isVPS": true,
      "provider": "AWS EC2"
    },
    "countryCode": "US"
  }
}
```

**Field Descriptions:**
- `cpu.cores`: Number of logical CPU cores
- `cpu.usagePercent`: CPU usage percentage (currently always 0.0, requires periodic sampling)
- `memory.totalGB`: Total system memory (formatted as string with "GB" suffix)
- `memory.usedGB`: Used system memory (formatted as string with "GB" suffix)
- `memory.availableGB`: Available system memory (formatted as string with "GB" suffix)
- `disk.totalGB`: Total disk space (formatted as string with "GB" suffix)
- `disk.usedGB`: Used disk space (formatted as string with "GB" suffix)
- `disk.availableGB`: Available disk space (formatted as string with "GB" suffix)
- `os.version`: Operating system version
- `cpuInfo.version`: CPU model name/version
- `cpuInfo.physicalCores`: Number of physical CPU cores
- `cpuInfo.logicalCores`: Number of logical CPU cores
- `vps.isVPS`: Boolean indicating if the machine is detected as a VPS
- `vps.provider`: VPS provider name (e.g., "AWS EC2", "Google Cloud", "Contabo", "DigitalOcean", etc.) or empty string if not a VPS or provider cannot be detected
- `countryCode`: ISO 3166-1 alpha-2 country code (e.g., "US", "DE", "GB") detected from the machine's public IP address, or empty string if detection fails

**Field Descriptions:**
- `cpu.cores`: Number of logical CPU cores
- `cpu.usagePercent`: CPU usage percentage (currently always 0.0, requires periodic sampling)
- `memory.totalGB`: Total system memory (formatted as string with "GB" suffix)
- `memory.usedGB`: Used system memory (formatted as string with "GB" suffix)
- `memory.availableGB`: Available system memory (formatted as string with "GB" suffix)
- `disk.totalGB`: Total disk space (formatted as string with "GB" suffix)
- `disk.usedGB`: Used disk space (formatted as string with "GB" suffix)
- `disk.availableGB`: Available disk space (formatted as string with "GB" suffix)
- `os.version`: Operating system version
- `cpuInfo.version`: CPU model name/version
- `cpuInfo.physicalCores`: Number of physical CPU cores
- `cpuInfo.logicalCores`: Number of logical CPU cores
- `vps.isVPS`: Boolean indicating if the machine is detected as a VPS
- `vps.provider`: VPS provider name (e.g., "AWS EC2", "Google Cloud", "Contabo", "DigitalOcean", etc.) or empty string if not a VPS or provider cannot be detected

**Examples:**
```bash
# Get cached machine info from MongoDB (default)
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getMachineInfo"

# Refresh and fetch fresh machine info
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getMachineInfo?refresh=true"
```

**Notes:**
- Machine info is stored in MongoDB keyed by node's public key
- Automatic refresh occurs if:
  - No cached data exists (first call), or
  - Last refresh was more than 1 month ago
- Use `refresh=true` to force a fresh fetch regardless of cache age
- Fresh data includes VPS detection and country code lookup (may take a few seconds)
- Cached data is returned immediately for fast responses

<a id="get-getnodekey"></a>
#### `GET /getNodeKey`
Returns the node's unique public key (node ID). This is the 128-character hex string that identifies the node in MPC operations.

Also served on **PublicDiscoveryPort** (e.g. **18080**) when that listener is split from **ManagementAPIsPort** — see [Public discovery HTTP](#public-discovery-http). Use discovery or management URL.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": "1711c3077fc974b538fe6a786aae141f35f07e0ae7a91e89ebd1aed67f16846fea83a3d3b51a0c30d1d908dbf3f5ddfe71e0c03a0a0afa200a1e4cacfe223c3e"
}
```

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getNodeKey"
curl "http://localhost:18080/getNodeKey"   # when PublicDiscoveryPort is split (e.g. 18080)
```

<a id="get-getnodemgtkey"></a>
#### `GET /getNodeMgtKey`
Returns the **`NodeMgtKey`** configured for this node (Ethereum address: `0x` plus 40 hex from `configs.yaml` / `NodeMgtKey` env). **`data`** is that string. **No authentication** on the management HTTP port. Remote operators reach management over the SSH tunnel. Not served on **PublicDiscoveryPort**.

Use this address with [`GET /getNodeMgtKeyNonce`](#get-getnodemgtkeynonce) and Ethereum wallet **`personal_sign`** for management API requests signed by the Ethereum key.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": "0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb5"
}
```

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getNodeMgtKey"
```

<a id="get-getnodeuptime"></a>
#### `GET /getNodeUptime`
Returns node uptime statistics including first start date, last restart date, total uptime hours, and current session uptime hours.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "firstStartDate": "2024-01-15",
    "lastRestartDate": "2024-01-20T10:30:00Z",
    "totalUptimeHours": "120.50",
    "currentSessionUptimeHours": "48.25"
  }
}
```

**Field Descriptions:**
- `firstStartDate`: Date when the node was first started (ISO 8601 date format, e.g., "2024-01-15"). This value is set once and never updated, even if the code is upgraded.
- `lastRestartDate`: Date and time of the last restart (ISO 8601 timestamp format, e.g., "2024-01-20T10:30:00Z"). Updated every time the node starts.
- `totalUptimeHours`: Total cumulative uptime in hours since the node was first started (formatted as string with 2 decimal places). This is calculated as the time elapsed since `firstStartDate` and does not account for downtime periods.
- `currentSessionUptimeHours`: Hours since the last restart (formatted as string with 2 decimal places). This is calculated as the time elapsed since `lastRestartDate`.

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getNodeUptime"
```

**Notes:**
- Uptime tracking is automatically initialized when the node starts (in `StartManagementAPIs`).
- If the node has never been started before, `firstStartDate` and `lastRestartDate` will be set to the current date/time.
- `totalUptimeHours` represents the total time elapsed since first start, not actual running time (it doesn't subtract downtime periods).
- `currentSessionUptimeHours` is calculated in real-time on each API call.

<a id="get-getnodemgtkeynonce"></a>
#### `GET /getNodeMgtKeyNonce`
Returns the **next nonce to use** for the **Ethereum NodeMgtKey** from config (the same address as [`GET /getNodeMgtKey`](#get-getnodemgtkey)). The server stores one monotonic nonce sequence **per signer key** in `NodeMgtKeyHistory`; this endpoint only reports the sequence for the configured `NodeMgtKey` address, not for Ed25519 keys.

**Response (success):**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "key": "0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb5",
    "nonce": 0
  }
}
```

(Live JSON may use capitalized `Code`, `Error`, `Data`; `data` is always an object with `key` and `nonce`.)

**Field descriptions (`data`):**
- `key`: The node’s **NodeMgtKey** (Ethereum address, `0x`-prefixed). Same value as `GET /getNodeMgtKey`. Confirms which key this nonce applies to.
- `nonce`: The **expected next nonce** for that Ethereum key in signed management requests. If there is **no** history yet for this address in the DB, this is **`0`** (first signature uses nonce `0`). After each successful authenticated request, the next call returns the previous value plus one.

**Ed25519 vs Ethereum (`NodeMgtKey`):** If you authenticate with an **Ed25519** management key (config `PublicMgtKey` or keys from `addManagementKey`), nonce consumption is tracked under that **64-hex public key**, not under the Ethereum `NodeMgtKey`. In that case **`GET /getNodeMgtKeyNonce` can stay at `0`** even after many Ed25519-signed operations. Use [`GET /getPublicMgtKeyNonce`](#get-getpublicmgtkeynonce) (and `?publicKey=<64_hex>` for added keys) for the nonce that matches your signing key.

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getNodeMgtKeyNonce"
```

**Note:** Always fetch the latest nonce immediately before building the payload to sign; do not manually increment—use the value returned by this endpoint (Ethereum) or by `getPublicMgtKeyNonce` (Ed25519).

<a id="get-haspublicmgtkey"></a>
#### `GET /hasPublicMgtKey`
Returns whether at least one Ed25519 management key is allowed. This is true if `PublicMgtKey` is set in config with valid structure, or any keys have been added via `POST /addManagementKey`. When true, node runners can use an Ed25519 key pair for direct API management without a frontend (in addition to Ethereum wallet / NodeMgtKey).

**Validation:** The config key (if set) must be exactly 64 hex characters (32-byte Ed25519 public key). When no key is configured and none have been added, `data` is `false`.

**Response (valid key configured):**
```json
{
  "code": 0,
  "error": "",
  "data": true
}
```

**Response (no key or invalid key):**
```json
{
  "code": 0,
  "error": "PublicMgtKey not configured",
  "data": false
}
```
or when a value is set but invalid:
```json
{
  "code": 0,
  "error": "PublicMgtKey invalid: must be 64 hex characters (32-byte Ed25519 public key)",
  "data": false
}
```
`data` is `true` if at least one Ed25519 management key is allowed (config or added via addManagementKey). When `data` is `false`, `error` describes why.

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/hasPublicMgtKey"
```

<a id="get-getalloweded25519mgtkeys"></a>
#### `GET /getAllowedEd25519MgtKeys`
Returns the list of Ed25519 public keys allowed for management API auth (config `PublicMgtKey` plus keys added via `POST /addManagementKey`), each with a short label so the app can show "Which key are you using?" without the user needing to know the hex. Keys removed with [`POST /removeManagementKey`](#post-removemanagementkey) still occupy their **Added key N** slot: those entries have **`"deleted": true`**, empty **`publicKey`**, and **`removedPublicKey`** set to the retired 64-hex value. Used by continuumdao-node-app when the user clicks "Attach with Ed25519". Served on **`ManagementAPIsPort`**. Not served on **`PublicDiscoveryPort`**.

**Response (success):**
```json
{
  "code": 0,
  "error": "",
  "data": [
    { "publicKey": "64hex...", "label": "Bootstrap (config)" },
    { "publicKey": "64hex...", "label": "Added key 1" },
    { "publicKey": "", "label": "Added key 2", "deleted": true, "removedPublicKey": "64hex..." }
  ]
}
```

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getAllowedEd25519MgtKeys"
```

<a id="get-getpublicmgtkey"></a>
#### `GET /getPublicMgtKey`
Returns every allowed Ed25519 public key for management API auth as a **plain array of strings** (each 64 hex characters, no `0x` prefix): config **`PublicMgtKey`** (if valid) plus keys added via **`POST /addManagementKey`**. Same keys as **`GET /getAllowedEd25519MgtKeys`**, but without labels. Served on **`ManagementAPIsPort`**. Not served on **`PublicDiscoveryPort`**.

**Use cases:** discovery for JWKS issuers, DAO apps, or scripts that need the public key(s) to verify Ed25519 challenges or to populate **`NODE_PUBLIC_MGT_KEYS_JSON`**, without reading the node config file.

**Response (success):**
```json
{
  "code": 0,
  "error": "",
  "data": ["a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456"]
}
```

When no Ed25519 key is configured, `data` is `[]`.

**Examples:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getPublicMgtKey"
```

<a id="get-getpublicmgtkeynonce"></a>
#### `GET /getPublicMgtKeyNonce`
Returns the current nonce for an Ed25519 management key. Optional query param `publicKey` (64 hex) selects which key; if omitted, uses config `PublicMgtKey`. Use when authenticating management API requests with an Ed25519 key pair. Returns `400` if no key is specified or the key is not in the allowed set (config or added via `addManagementKey`).

**Response (success):**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "key": "a1b2c3...",
    "nonce": 1
  }
}
```

**Examples:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getPublicMgtKeyNonce"
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getPublicMgtKeyNonce?publicKey=YOUR_64_HEX_KEY"
```

<a id="post-verifymgtkey"></a>
#### `POST /verifyMgtKey`
Verify-only endpoint for Ed25519 management key ownership. Accepts **`nonce`**, **`clientSig`**, and **`nodeKey`** (128-hex Ed25519 signature over the exact JSON `{"nonce":<n>,"clientSig":"","nodeKey":"<128-hex>"}`). The node verifies the signature with one of the allowed Ed25519 keys (config `PublicMgtKey` or keys added via `addManagementKey`), consumes the nonce (same semantics as other management endpoints), and returns `code: 0` on success. No other state is changed. Used by the continuumdao-node-app when the user clicks "Attach with Ed25519" to prove key ownership at attach time without performing any other action.

**Request body:**
- `nonce` (required): Current nonce from `GET /getPublicMgtKeyNonce` (or `?publicKey=<your_key>`).
- `clientSig` (required): Ed25519 signature, 128 hex characters, over the exact message with `clientSig` cleared (same nonce and `nodeKey` as in the body).
- `nodeKey` (required): This node's MPC public key from `GET /getNodeKey` (128 hex).

**Response (success):** `{ "code": 0, "error": "", "data": null }`

**Response (failure):** `code` non-zero, `error` describes the reason (e.g. invalid signature, nonce mismatch, nonce already used, missing/wrong `nodeKey`, or no Ed25519 key configured).

**Example flow:** 1) `GET /getNodeKey` and `GET /getPublicMgtKeyNonce` → get `nodeKey` and nonce. 2) Build message `{"nonce":<n>,"clientSig":"","nodeKey":"<128-hex>"}` and sign with your Ed25519 private key. 3) `POST /verifyMgtKey` with body including `clientSig`.

<a id="post-signlocaled25519message"></a>
#### `POST /signLocalEd25519Message`
Management listener only (**not** on **`PublicDiscoveryPort`**). Signs the exact UTF-8 management JSON the SPA already built as **`messageToSign`** (canonical body with **`clientSig`** empty) using the **header-selected** allowed Ed25519 key **when that key’s private file is on this node**.

Used so the node-app management modal can **OK** without **`sign-clipboard`**. The returned 128-hex is then sent on the original management **`POST`**, which still runs **`VerifyMgtKeySig`** and consumes the nonce.

**This route does not take a management signature** (that would recreate the chicken-and-egg). It is **not** a general Ed25519 oracle.

**Auth (do not skip):**

- **Management port** (e.g. **`:8080`**, SSH-tunnel attach): allow **loopback `RemoteAddr`**, or **`Host` `127.0.0.1` / `localhost` / `::1`** (same Host gate as `fetchBootstrapKey`; needed when Docker publishes `127.0.0.1:8080:8080` and the container sees a bridge `RemoteAddr`). Do not allow WAN hosts. Keep the management port published on host loopback only.
- Never logs seed, PEM, or the signature.

**Request body:**

- **`message`** (required): exact UTF-8 string to sign. Must parse as JSON, **`clientSig`** (and **`nodeMgtKeySig`** if present) must be empty, and **`nodeKey`** must equal this node’s MPC public key from **`GET /getNodeKey`**. Arbitrary / non-management strings are rejected (`message not a management body for this node`).
- **`publicKey`** (required): 64-hex Ed25519 the operator selected. Must be an **active allowed** key (`PublicMgtKey` or an extra slot).

**Server checks before signing:**

1. **`publicKey`** is allowed.
2. That key has a readable private file: **`bootstrap_key/ed25519_private.hex`** if it matches bootstrap **`PublicMgtKey`**; otherwise **`added_keys/added_key_<N>`** for that slot. The node does **not** silently fall back to bootstrap if the requested key has no file.
3. **`message`** is a management body for **this** **`nodeKey`** (see above).
4. Sign only that UTF-8 message. **Do not** consume a nonce here.

**Response (success):** `{ "code": 0, "error": "", "data": { "signature": "<128 hex>" } }`

**Response (failure):** `403` if the loopback gate fails (`requires loopback HTTP`). `400` with short **`error`**: **`public key not allowed`**, **`no local private key`**, or **`message not a management body for this node`**.

**Swagger:** **`#/definitions/node.SignLocalEd25519MessagePost`**, **`#/definitions/node.SignLocalEd25519MessageResult`**.

**Example:**
```bash
# Loopback / SSH-tunnel attach to management :8080
curl -sS -X POST "http://127.0.0.1:$MANAGEMENT_PORT/signLocalEd25519Message" \
  -H 'Content-Type: application/json' \
  -d '{"message":"{\"nonce\":1,\"clientSig\":\"\",\"nodeKey\":\"<128-hex>\"}","publicKey":"<64-hex>"}'
```

<a id="get-localed25519privatekeyavailable"></a>
#### `GET /localEd25519PrivateKeyAvailable`
Management listener only (**not** on **`PublicDiscoveryPort`**). Same loopback gate as [`POST /signLocalEd25519Message`](#post-signlocaled25519message). Returns whether the requested allowed Ed25519 key has a readable private file on this node. Never returns paths or key material.

**Query:** **`publicKey`** (64 hex). Missing / disallowed / no file → **`localPrivateKeyAvailable`: false** (still `code: 0` when the gate passes).

**Response (success):** `{ "code": 0, "error": "", "data": { "localPrivateKeyAvailable": true } }`

**Swagger:** **`#/definitions/node.LocalEd25519PrivateKeyAvailableResult`**.

**Example:**
```bash
curl -sS "http://127.0.0.1:$MANAGEMENT_PORT/localEd25519PrivateKeyAvailable?publicKey=<64-hex>"
```

<a id="post-addmanagementkey"></a>
#### `POST /addManagementKey`
Generates a **new Ed25519 key pair on the node**, adds its public key to the allowed set used for Ed25519 management signatures (alongside bootstrap **`PublicMgtKey`** in `configs.yaml` and keys already added via this endpoint), and writes local key material for automation (**continuum-mcp-server** layout):

| File | Content | Mode |
|------|---------|------|
| `/app/added_keys/added_key_<N>` | PKCS#8 PEM private key | `0600` |
| `/app/added_keys/added_key_<N>.pub` | 64-hex public key + newline | `0644` |

`<N>` is the **Added key N** slot (1-based index among Mongo **`ExtraPublicMgtKeys`** rows, including soft-removed slots). In **Docker** (mpc-config compose), **`app`** and **`continuum-mcp`** bind-mount host **`./added_keys`** and **`./bootstrap_key`** at **`/app/added_keys`** and **`/app/bootstrap_key`** (bootstrap read-only on continuum-mcp). Both services use **`WORKDIR /app`**; key paths are always under **`/app`**.

The client **does not** supply `newPublicKey` or a private key. Any **currently allowed** signer may authorize — **either** an allowed **Ed25519** management key **or** the configured **`NodeMgtKey`** (EIP‑191), as below.

At least **one** Ed25519 allowance must exist on the node (bootstrap **`PublicMgtKey`** and/or previously added keys).

##### Canonical payload (same bytes for Ed25519 and EIP‑191 modes)

Compute the canonical UTF‑8 JSON string (**field order**, **`clientSig`** exactly **`""`**, **`nodeKey`** required):

```json
{"nonce":N,"clientSig":"","nodeKey":"<128-hex>"}
```

##### Mode A — Ed25519 signer

1. Obtain **`nonce`** from [`GET /getPublicMgtKeyNonce`](#get-getpublicmgtkeynonce); add **`?publicKey=<your_64_hex_signer>`** when the signer is an **Added key** rather than the default config key.

2. Set **`clientSig`** to the raw Ed25519 signature (**128 hex**, optional **`0x`** stripped).

3. **Do not** set **`signedMessage`**.

Example POST shape:

```json
{
  "nonce": 7,
  "clientSig": "<128_hex>",
  "nodeKey": "<128-hex>"
}
```

##### Mode B — Ethereum `NodeMgtKey`

1. Requires non-empty **`NodeMgtKey`** in `configs.yaml`.

2. Obtain **`nonce`** from [`GET /getNodeMgtKeyNonce`](#get-getnodemgtkeynonce).

3. Set **`signedMessage`** to the **exact** canonical UTF‑8 string (must byte‑match mpc-auth — i.e. the same UTF‑8 as Go `encoding/json.Marshal` would emit for **`{nonce, clientSig: "", nodeKey}`**).

4. Set **`clientSig`** to EIP‑191 **`personal_sign(signedMessage)`** (`0x` prefix allowed).

Example POST shape:

```json
{
  "nonce": 3,
  "nodeKey": "<128-hex>",
  "signedMessage": "{\"nonce\":3,\"clientSig\":\"\",\"nodeKey\":\"...\"}",
  "clientSig": "0x..."
}
```

**Swagger:** **`#/definitions/node.AddManagementKeyPost`**

**Response (success):** [`APIResponse`](#response-format) **`code`** `0`; **`data`** includes:

| Field | Description |
|-------|-------------|
| `addedPublicKey` | 64-hex lowercase public key (server-generated) |
| `keySlot` | Added key N slot (`N` in `added_key_<N>`) |
| `fileName` | Base name (e.g. `added_key_1`) |
| `privateKeyPath` | Absolute path to PKCS#8 PEM file |
| `publicKeyPath` | Absolute path to `.pub` file |
| `privateKeyPem` | PKCS#8 PEM of the new private key (returned once in the API response so the operator can save a local backup; also written to `privateKeyPath`) |

Confirm via [`GET /getAllowedEd25519MgtKeys`](#get-getalloweded25519mgtkeys) / [`GET /getPublicMgtKey`](#get-getpublicmgtkey).

**Response (failure):** invalid body, **`signedMessage`** not equal canonical JSON (EIP‑191 mode), wrong nonce bucket, **`NodeMgtKey`** missing while using EIP‑191, ambiguous **`sig`**+**`clientSig`**, signer not authorized, or filesystem error writing key files.

<a id="post-removemanagementkey"></a>
#### `POST /removeManagementKey`
Soft-removes an Ed25519 public key **only among keys previously added via** [`POST /addManagementKey`](#post-addmanagementkey). The Mongo row keeps its **Added key N** label: **`publicKey`** clears, **`removedPublicKey`** retains the retired 64‑hex. The bootstrap **`PublicMgtKey`** from `configs.yaml` **cannot** be removed here.

Also deletes **`/app/added_keys/added_key_<N>`** and **`added_key_<N>.pub`** when present (same `<N>` as the slot; no error if files are already missing).

**Auth:** Dual pattern **identical conceptually** to [`POST /addManagementKey`](#post-addmanagementkey):

##### Canonical UTF‑8 string

```json
{"publicKey":"<64_hex_lowercase_of_key_being_removed>","nonce":N,"clientSig":"","nodeKey":"<128-hex>"}
```

##### Mode A — Ed25519

The **signer must be allowed** AND **≠** **`publicKey`** (you cannot authorize removal by signing **as** the key you are retiring). Nonce comes from **`GET /getPublicMgtKeyNonce?publicKey=<signer_hex>`**.

Post `{ publicKey, nonce, clientSig, nodeKey }` (omit **`signedMessage`**).

##### Mode B — Ethereum `NodeMgtKey`

Use **`GET /getNodeMgtKeyNonce`**; **`signedMessage`** canonical string must match server encoding; **`clientSig`** EIP‑191; include **`nodeKey`**.

**Swagger:** **`#/definitions/node.RemoveManagementKeyPost`**

**Response (success):** **`data`** includes **`removedPublicKey`** (64‑hex lowercase) and, when the slot was resolved:

| Field | Description |
|-------|-------------|
| `keySlot` | Added key N slot |
| `fileName` | Base name (e.g. `added_key_1`) |
| `privateKeyPath` | Path to PEM file that was removed (or expected path) |
| `publicKeyPath` | Path to `.pub` file |
| `privateKeyRemoved` | `true` if at least one local file was deleted |

**Errors:** **`404`** — target hex not currently present as an active added key (`PublicMgtKey` / wrong hex / soft-already‑removed races); **`401`** — signing rules failed (wrong signer pairing in Ed25519 mode, mismatching **`signedMessage`**, etc.).

#### `POST /getMessageToSign` **NEW**
Returns the exact message format that needs to be signed with your Ethereum wallet (`personal_sign`, EIP-191) for management API requests. The signature must be from the NodeMgtKey address.

**Request Body:**
Send the request body (without the `sig` field) that you want to sign. For example, for a `keyGenRequest`:
```json
{
  "nonce": 1,
  "clientPk": "08caf50811eb4c2bed7b3f8dc9c292b5cf521ba3774ea49dcd949e8235a48b22e8c1f16b356710aae4095e498bfff8385eada1e53a47dbdd984d32ae4d20a5de",
  "threshold": 2,
  "groupId": "566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9",
  "msgCheck": "multi-agree",
  "keyType": "secp256k1"
}
```

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "messageToSign": "{\"nonce\":1,\"clientPk\":\"08caf50811eb4c2bed7b3f8dc9c292b5cf521ba3774ea49dcd949e8235a48b22e8c1f16b356710aae4095e498bfff8385eada1e53a47dbdd984d32ae4d20a5de\",\"threshold\":2,\"groupId\":\"566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9\",\"msgCheck\":\"multi-agree\",\"keyType\":\"secp256k1\"}",
    "nodeMgtKey": "0x1234567890ABCDEF1234567890ABCDEF12345678",
    "currentNonce": 1,
    "signingInstructions": "Sign this message using personal_sign (EIP-191) from your Ethereum wallet. The signature must be from the NodeMgtKey address. You may use eth_signTypedData or personal_sign, depending on your wallet.",
    "example": {
      "javascript": "const message = '...'; const signature = await ethereum.request({ method: 'personal_sign', params: [message, account] });",
      "web3js": "const signature = await web3.eth.personal.sign(message, account);"
    }
  }
}
```

**Example:**
```bash
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/getMessageToSign \
  -H "Content-Type: application/json" \
  -d '{
    "nonce": 1,
    "clientPk": "08caf50811eb4c2bed7b3f8dc9c292b5cf521ba3774ea49dcd949e8235a48b22e8c1f16b356710aae4095e498bfff8385eada1e53a47dbdd984d32ae4d20a5de",
    "threshold": 2,
    "groupId": "566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9",
    "msgCheck": "multi-agree",
    "keyType": "secp256k1"
  }'
```

### Using an Ethereum wallet or Ed25519 for Management API Authentication

Management API endpoints (like `/keyGenRequest`, `/keyGenRequestRetry`, `/newGroupRequest`, `/newGroupRequestRetry`, etc.) require authentication. The node accepts **either** of the following:

- **NodeMgtKey (Ethereum wallet)**: Ethereum address in config; sign with `personal_sign` (EIP-191).
- **PublicMgtKey (Ed25519)**: Bootstrap **`PublicMgtKey`** in config plus keys added via **`POST /addManagementKey`** (and soft-removed via **`POST /removeManagementKey`** for **Added key N** rows only — see headings). Typical management POST bodies use **`sig`**; **add**/ **remove extra Ed25519 management keys** also accept **`signedMessage` + `clientSig`** (**EIP‑191** from **`NodeMgtKey`**) alongside the **`sig`** (Ed25519) path — canonical JSON documented under each endpoint (**Swagger**: **`#/definitions/node.AddManagementKeyPost`**, **`RemoveManagementKeyPost`**).

You only need one. If both are configured, either signature type is accepted.

---

#### Using NodeMgtKey (Ethereum wallet)

**How it works:**
1. The request body (excluding the `sig` field) is JSON-marshaled to create a message string
2. This message is signed using Ethereum's personal_sign format (EIP-191): `"\x19Ethereum Signed Message:\n<length><message>"`
3. The signature is verified by recovering the address from the signature and comparing it to `NodeMgtKey`
4. The signature must be from the same address as `NodeMgtKey`

**Steps to sign with your Ethereum wallet:**

1. **Get the NodeMgtKey and current nonce:**
   ```bash
   curl $MPC_AUTH_URL:$MANAGEMENT_PORT/getNodeMgtKey
   curl $MPC_AUTH_URL:$MANAGEMENT_PORT/getNodeMgtKeyNonce
   ```

2. **Get the message to sign** (optional, but helpful):
   ```bash
   curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/getMessageToSign \
     -H "Content-Type: application/json" \
     -d '{...your request body without "sig"...}'
   ```

3. **Sign with Ethereum wallet `personal_sign`:**
   ```javascript
   // In your dApp/frontend
   const message = '{"nonce":1,"clientPk":"...","threshold":2,...}';
   const account = '0x1234567890ABCDEF1234567890ABCDEF12345678'; // Must match NodeMgtKey
   
   // Browser wallet (e.g. EIP-1193 provider)
   const signature = await ethereum.request({
     method: 'personal_sign',
     params: [message, account]
   });
   
   // Or using web3.js
   const signature = await web3.eth.personal.sign(message, account);
   ```

4. **Include the signature in your API request:**
   ```bash
   curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/keyGenRequest \
     -H "Content-Type: application/json" \
     -d '{
       "nonce": 1,
       "sig": "0x...",  # Signature from your Ethereum wallet
       "clientPk": "...",
       ...
     }'
   ```

**Important Notes:**
- The signature must be from the **same address** as `NodeMgtKey` (configured in `configs.yaml`)
- The message to sign is the **JSON string** of the request body (without the `sig` field)
- The signature format is Ethereum's `personal_sign` (EIP-191), as implemented by typical Ethereum wallets
- Each request requires a unique nonce (obtained from `/getNodeMgtKeyNonce`)
- The nonce increments automatically after each successful request

---

#### Using Ed25519 (PublicMgtKey)

When the node has `PublicMgtKey` configured (check with `GET /hasPublicMgtKey`), you can authenticate management API requests with an Ed25519 key pair instead of an Ethereum wallet. This allows scripts and backends to manage the node without a browser.

**How it works:**
1. The request body (excluding the `sig` field) is JSON-marshaled to produce the **exact message string** to sign. **Do not** add the EIP-191 prefix; sign the raw JSON string.
2. Sign that string with your Ed25519 private key. Signature must be 64 bytes (128 hex characters).
3. Put the signature in the `sig` field (hex string, optional `0x` prefix). The node detects Ed25519 by signature length (128 hex chars) and verifies with one of the allowed Ed25519 keys (config `PublicMgtKey` or keys added via `addManagementKey`).
4. Use the nonce from `GET /getPublicMgtKeyNonce` or `GET /getPublicMgtKeyNonce?publicKey=<your_key>` (each key has its own nonce sequence).

**Steps:**

1. **Check that the node accepts Ed25519 and get nonce:**
   ```bash
   curl $MPC_AUTH_URL:$MANAGEMENT_PORT/hasPublicMgtKey    # must be true
   curl $MPC_AUTH_URL:$MANAGEMENT_PORT/getPublicMgtKeyNonce
   ```

2. **Build the request body** (include `nonce`, omit `sig`), then produce the **exact** JSON string (byte-for-byte, e.g. no extra spaces). Sign that string with Ed25519.

3. **Example (Go):**
   ```go
   // message = exact JSON string of request body without "sig"
   message := `{"nonce":1,"clientPk":"...","threshold":2,"groupId":"...","msgCheck":"multi-agree","keyType":"secp256k1"}`
   sigBytes := ed25519.Sign(privKey, []byte(message))
   sigHex := hex.EncodeToString(sigBytes) // 128 hex chars
   // POST body: same JSON with "sig": "<sigHex>"
   ```

4. **Example (curl):**
   ```bash
   curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/keyGenRequest \
     -H "Content-Type: application/json" \
     -d '{"nonce":1,"sig":"<128-hex-char-ed25519-sig>","clientPk":"...",...}'
   ```

**Important Notes:**
- Message to sign is the **raw** request body JSON string (no `\x19Ethereum Signed Message:\n` prefix).
- Signature must be **64 bytes**, encoded as **128 hex characters** (optional `0x` prefix).
- Allowed Ed25519 keys are the config `PublicMgtKey` (64 hex) plus any added via `POST /addManagementKey`.
- Nonce is from `/getPublicMgtKeyNonce` (or `?publicKey=<key>` for added keys); each key has its own nonce sequence, separate from NodeMgtKey.

<a id="get-getallowedkeytypes"></a>
#### `GET /getAllowedKeyTypes`
Returns list of allowed key types supported by the node.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": ["secp256k1", "ed25519", "bitcoin-taproot", "stark"]
}
```

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getAllowedKeyTypes"
```

**Key Types:**
- `secp256k1`: EVM ECDSA (CGGMP24 MPC); also yields Bitcoin P2WPKH derived addresses
- `ed25519`: FROST Schnorr (givre) — Solana, Stellar/Soroban, NEAR, TON, Sui, etc.
- `bitcoin-taproot`: FROST BIP-340 Taproot key-path (givre); **`bc1p…`** P2TR when derivable
- `stark`: CGGMP24 Stark-curve ECDSA; `pubkeyhex` is uncompressed x||y (128 hex). Signatures are `(r, s)` with no Ethereum recovery byte.

Nodes only accept key types listed in **`AllowedKeyTypeList`** in `configs.yaml`. FROST types require a **`-tags rust`** mpc-auth image with givre FFI linked.

**Example `configs.yaml` (all four types enabled):**
```yaml
AllowedKeyTypeList:
  - "secp256k1"
  - "ed25519"
  - "bitcoin-taproot"
  - "stark"
```

After changing `AllowedKeyTypeList`, restart the node so `GET /getAllowedKeyTypes` and `POST /keyGenRequest` pick up the new list. To use Bitcoin Taproot in Multi-Sign Compose, create a **multi-agree** KeyGen with `keyType: "bitcoin-taproot"` (separate from `ed25519`, which targets Solana/Sui/NEAR-style chains). Paradex trades use a **multi-agree** KeyGen with `keyType: "stark"`.

<a id="get-getallowedmsgchecktypes"></a>
#### `GET /getAllowedMsgCheckTypes`
Returns list of allowed message check types for key generation and signing operations.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": ["multi-agree", "single-agree"]
}
```

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getAllowedMsgCheckTypes"
```

**Message Check Types:**
- `multi-agree`: Requires agreement from multiple nodes (default)
- `single-agree`: Requires agreement from a single node

<a id="get-getsuccessrate"></a>
#### `GET /getSuccessRate`
Returns node success rate statistics for keygen and signing operations. Counts total requests and successful results across all groups this node participates in.

**Query Parameters:**
- `hours` (optional, integer): Time window in hours to filter statistics. If provided, only counts requests and results within the specified time window. If omitted or set to 0, returns statistics for all time.

**Examples:**
- `GET /getSuccessRate` - Returns statistics for all time
- `GET /getSuccessRate?hours=24` - Returns statistics for the last 24 hours
- `GET /getSuccessRate?hours=168` - Returns statistics for the last week (168 hours)

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "keygen": {
      "total": 100,
      "success": 95,
      "failed": 5,
      "successRate": 0.95
    },
    "signing": {
      "total": 500,
      "success": 490,
      "failed": 10,
      "successRate": 0.98
    }
  }
}
```

**Field Descriptions:**
- `keygen.total`: Total number of keygen requests across all groups
- `keygen.success`: Number of successful keygen operations (KeyGenResult with savedata and pubkeyhex)
- `keygen.failed`: Number of failed keygen operations (total - success)
- `keygen.successRate`: Success rate as a decimal (0.0 to 1.0)
- `signing.total`: Total number of signing requests across all groups (excludes test transactions)
- `signing.success`: Number of successful signing operations (SignResult with sigdata or sigr/sigs, excludes test transactions)
- `signing.failed`: Number of failed signing operations (total - success)
- `signing.successRate`: Success rate as a decimal (0.0 to 1.0)

**Note:** Test transactions (identified by `IsTestTransaction = true`, which occurs when `SourceTxHash` or `SourceChainID` is empty) are excluded from all signing statistics to provide accurate production transaction success rates. For backwards compatibility, records without the `IsTestTransaction` field are treated as real transactions (not test transactions).

**Note:** Test transactions (identified by empty `SourceTxHash`) are excluded from all signing statistics to provide accurate production transaction success rates.

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getSuccessRate"
```

**Notes:**
- Statistics are aggregated across all groups this node participates in
- Success is determined by the presence of a result with valid data (savedata for keygen, sigdata/sigr/sigs for signing)
- Failed operations are calculated as: `total - success`
- If no requests exist, success rate will be 0.0

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getSuccessRate"
```

<a id="get-getpresigningverificationstatus"></a>
#### `GET /getPreSigningVerificationStatus`
Returns the status and configuration of pre-signing verification.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "enabled": true,
    "relayerAPIURL": "https://relayer.continuumdao.org",
    "verificationMode": "strict"
  }
}
```

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getPreSigningVerificationStatus"
```

<a id="get-getclientsigstatus"></a>
#### `GET /getClientSigStatus`
Returns whether client signature verification is ignored (`IgnoreClientSigCheck`). When `true`, client signatures during MPC coordination are not verified; should be `false` in production.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "ignoreClientSigCheck": true
  }
}
```

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getClientSigStatus"
```

<a id="get-getsubscriptions"></a>
#### `GET /getSubscriptions`
Returns information about all current MQTT topic subscriptions.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": [
    {
      "groupId": "566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9",
      "brokers": ["ssl://82.180.145.77:8883"],
      "topics": ["566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9", "1711c3077fc974b538fe6a786aae141f35f07e0ae7a91e89ebd1aed67f16846f..."],
      "clientId": "1711c3077fc974b538fe6a786aae141f35f07e0ae7a91e89ebd1aed67f16846f...",
      "isConnected": true
    }
  ]
}
```

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getSubscriptions"
```

<a id="get-getmqttkey"></a>
#### `GET /getMSQTTKey`

Returns the MQTT broker TLS CA certificate as PEM text.

**`data`:** `{ "path", "caCertPem" }`. **Error** if the file is missing.

**Resolved `path` (in order):** env **`MQTT_BROKER_CA_HOST_PATH`**; **`MQTTTLS.CAFile`** from merged config (including **`MQTT_TLS_CA_FILE`**); else **`mosquitto/config/certs/ca.crt`** relative to the process working directory.

**Attach:** Call this on the loopback management port (SSH tunnel). MQTT TLS CA material is unchanged.

**Response (`code === 0`):**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "path": "/mosquitto/config/certs/ca.crt",
    "caCertPem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"
  }
}
```

**Examples:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getMSQTTKey"
```

<a id="post-postmqttkey"></a>
#### `POST /postMSQTTKey`

**Auth:** Management key (`clientSig`), same family as **`POST /postChainDetails`**. Sign the **`caCertPem`** bytes (opaque PEM, not JSON). Include **`nonce`**, **`clientSig`**, and **`nodeKey`** (128 hex from `GET /getNodeKey`) in the JSON body. **`caCertPem`:** valid X.509 **CERTIFICATE** PEM, max **512 KiB**.

**`data` on success:** `{ "path", "message" }` (e.g. `"MQTT broker CA PEM written"`). Write is atomic; parent directories may be created. Service reload is **not** automatic.

**Example JSON body:**

```json
{
  "nonce": 0,
  "clientSig": "0x... or 128-hex Ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "caCertPem": "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----\n"
}
```

**Example:**
```bash
curl -X POST "$MPC_AUTH_URL:$MANAGEMENT_PORT/postMSQTTKey" \
  -H "Content-Type: application/json" \
  -d '{"nonce":0,"clientSig":"...","nodeKey":"<128-hex>","caCertPem":"-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"}'
```

<a id="get-getmqttauth"></a>
#### `GET /getMQTTAuth`

Returns this node's MQTT broker login. **`data`:** `{ "username", "password" }`. Served on **`ManagementAPIsPort`**.

```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getMQTTAuth"
```

<a id="post-postmqttauth"></a>
#### `POST /postMQTTAuth`

Writes the MQTT broker login. Requires a management key signature. Body: **`nonce`**, **`clientSig`**, **`nodeKey`**, **`username`**, **`password`**.

```bash
curl -X POST "$MPC_AUTH_URL:$MANAGEMENT_PORT/postMQTTAuth" \
  -H "Content-Type: application/json" \
  -d '{"nonce":0,"clientSig":"...","nodeKey":"<128-hex>","username":"continuum","password":"..."}'
```

<a id="get-restrictrelaymqttcaaccess"></a>
#### `GET /restrictRelayMqttCAAccess`

Returns whether public discovery of the relay MQTT CA is Closed. **`data`:** `{ "restricted": false }` by default, including when a node is first created, so configured peers set up at the same time can copy the certificate. Served on **`ManagementAPIsPort`**.

When **`restricted`** is **false** (Open), **`GET /getRelayMqttCA`** and **`GET /getRelayMqttAuth`** on **`PublicDiscoveryPort`** are served only by the Relay node, and only when the caller source IP appears in **`nodeAddresses`**. Forwarded-IP headers are ignored. When **true** (Closed), every caller is refused. A database read error is treated as Closed.

```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/restrictRelayMqttCAAccess"
```

<a id="post-restrictrelaymqttcaaccess"></a>
#### `POST /restrictRelayMqttCAAccess`

Sets **`restricted`**. Requires a management key signature. Body: **`nonce`**, **`clientSig`**, **`nodeKey`**, **`restricted`**.

```bash
curl -X POST "$MPC_AUTH_URL:$MANAGEMENT_PORT/restrictRelayMqttCAAccess" \
  -H "Content-Type: application/json" \
  -d '{"nonce":0,"clientSig":"...","nodeKey":"<128-hex>","restricted":true}'
```

<a id="post-rotaterelaymqttkey"></a>
#### `POST /rotateRelayMqttKey`

Relay only. Writes a new MQTT CA and broker certificate, then asks host automation to restart Mosquitto and mpc-auth. Requires a management key signature. Body: **`nonce`**, **`clientSig`**, **`nodeKey`**. Peers keep the old CA until they copy the new key or fetch it while relay discovery is Open.

```bash
curl -X POST "$MPC_AUTH_URL:$MANAGEMENT_PORT/rotateRelayMqttKey" \
  -H "Content-Type: application/json" \
  -d '{"nonce":0,"clientSig":"...","nodeKey":"<128-hex>"}'
```

**Why `configUpdatePlan` and `configUpdateImplement`?** mpc-auth uses two steps on purpose:

1. **Preview before write** — The plan returns **`plannedYaml`** and **`preview`** but does **not** merge into **`configs.yaml`**. Review derived **`mqttBroker`**, peer URLs, and **`implementSignSteps`**; abandon if incorrect.
2. **Sign a short binding** — Implement signs **`plannedShaMessage`** (`configUpdateImplement|` + SHA-256 of **`plannedYaml`**), binding the approval to exact bytes without signing a large YAML file in a wallet.
3. **Current keys vs. extra proofs** — **Implement** verifies **`clientSig`** against **on-disk** **`NodeMgtKey`** / allowed Ed25519 keys. When the plan adds the **first** **`PublicMgtKey`**, **`rotationPublicMgtKeyClientSig`** is required (Ed25519 from that new key). **`rotationNodeMgtKeyClientSig`** is **optional**: if supplied when **`NodeMgtKey`** changes, it must verify as **`personal_sign(signedMessage)`** from the **new** Ethereum address (callers may omit it when **`clientSig`** already proves control, e.g. Ed25519-only tooling).
4. **Apply boundary** — Backup, merge, and optional compose run only on successful **implement**.

<a id="post-configupdateplan"></a>
#### `POST /configUpdatePlan`

**Auth:** `VerifyMgtKeySig` over the **canonical JSON** of the request body with **`sig` set to the empty string** (then compare to **`sig`** in the body)—same pattern as **`POST /newGroupRequest`**. Uses **`configs.yaml` on disk** for **`NodeMgtKey`** / allowed Ed25519 keys when **`IgnoreMgtKeySigCheck`** is false.

**Body (mpc-auth `ConfigUpdatePlanPost`):**

| Field | Role |
|-------|------|
| `nonce`, `sig` | Required for signed requests (unless sig check ignored). |
| `nodeMgtKey` | Optional. New Ethereum **`NodeMgtKey`** (checksum address). |
| `publicMgtKey` | Optional **only if** `PublicMgtKey` is **currently empty** in `configs.yaml` (first bootstrap). Otherwise use **`POST /addManagementKey`**. Value: 64-hex Ed25519 public key or `ssh-ed25519` line. |
| `MSQTTRelayIP` | Required when **`nodeAddresses`** is non-empty. Must be the **relay** host (same as the **first** entry in `nodeAddresses` after ordering). |
| `nodeAddresses` | Optional string array of peer **public** hostnames/IPs (order: relay first). Forbidden: doc-example IPs **203.0.113.10–12**, loopback/private per server validation. |
| `managementHttpPort` | Optional; default = current **`ManagementAPIsPort`** (or 8080). Used in generated `http://host:port` management URLs. |

**Validation:** At least one of `nodeMgtKey`, `publicMgtKey`, `MSQTTRelayIP`, `nodeAddresses`, or `managementHttpPort` must be set. **`MSQTTRelayIP` is required whenever `nodeAddresses` is non-empty.**

**What the plan changes in YAML:**

- **`nodeMgtKey`** → top-level `NodeMgtKey`.
- **`publicMgtKey`** → top-level `PublicMgtKey` (bootstrap only).
- **`MSQTTRelayIP` + `nodeAddresses`** → **`MPCGroups[0].nodeAddresses`**: map `node001_key` … `node00N_key` → `http://<host>:<managementHttpPort>` (relay = first host), and **`MPCGroups[0].mqttBroker`** → `ssl://<first-host>:8883` (TLS MQTT to relay). This is the **configured peers** list; **`GET /getConfiguredNodeKeys`** probes those URLs (plus **`getNodeKey`** on discovery/management ports)—it does **not** have its own POST; change peers via this plan.

**Response `data`:** `configsPath`, `planTempPath`, **`plannedYaml`** (full YAML text), **`plannedShaMessage`** = `configUpdateImplement\|<sha256-hex-of-plannedYaml>`, **`preview`** (human-readable diff hints, `mqttBrokerRelay`, `nodeAddressUrlsOrdered`, **`implementSignSteps`**, etc.).

**Examples (plan body only—fill `sig` with your wallet/tool):**

**Example 1 — Change `NodeMgtKey`:** implement requires only a valid **`clientSig`** over **`plannedShaMessage`** from an authorized management key (existing **`NodeMgtKey`** or allowed Ed25519). **`rotationNodeMgtKeyClientSig`** is optional extra proof from the new Ethereum address if you choose to send it.

```json
{
  "nonce": 1,
  "sig": "0x…",
  "nodeMgtKey": "0xYourNewManagementAddress…"
}
```

**Example 2 — Set bootstrap `PublicMgtKey`** (only when it is still empty in `configs.yaml`); implement requires **`rotationPublicMgtKeyClientSig`** from that Ed25519 key.

```json
{
  "nonce": 2,
  "sig": "0x…",
  "publicMgtKey": "<64-hex-ed25519-public>"
}
```

**Example 3 — Relay, peer management URLs, and MQTT broker:** there is no separate `mqttBroker` field in the POST; the server sets **`MPCGroups[0].mqttBroker`** to `ssl://<first-host>:8883` when you pass **`MSQTTRelayIP`** and **`nodeAddresses`** (relay first).

```json
{
  "nonce": 3,
  "sig": "0x…",
  "MSQTTRelayIP": "198.51.100.10",
  "nodeAddresses": [
    "198.51.100.10",
    "198.51.100.11",
    "198.51.100.12"
  ],
  "managementHttpPort": 8080
}
```

**Example 4 — Combined:** one plan can include **`nodeMgtKey`** and topology fields; call **`configUpdateImplement`** once, supplying **`clientSig`** and any extra signatures listed in **`preview.implementSignSteps`** (e.g. first-time **`PublicMgtKey`** needs **`rotationPublicMgtKeyClientSig`**).

```json
{
  "nonce": 4,
  "sig": "0x…",
  "nodeMgtKey": "0x…",
  "MSQTTRelayIP": "198.51.100.10",
  "nodeAddresses": ["198.51.100.10", "198.51.100.11"],
  "managementHttpPort": 8080
}
```

**Note:** If `configs.yaml` is missing or empty, the server may seed it from a relay/client template **before** verifying the plan signature, then merge your fields.

<a id="post-configupdateimplement"></a>
#### `POST /configUpdateImplement`

**Auth:** **`clientSig`** is a management signature over **`signedMessage`**, where **`signedMessage` must exactly equal `data.plannedShaMessage`** from the plan response (i.e. prefix **`configUpdateImplement|`** + **64-hex SHA-256** of the **`plannedYaml`** bytes). Verification uses **on-disk** **`NodeMgtKey`** / Ed25519 allow list **before** apply.

**Rotation fields:** **`rotationPublicMgtKeyClientSig`** is **required** when the plan introduces the **first** **`PublicMgtKey`** (was empty in `configs.yaml`). **`rotationNodeMgtKeyClientSig`** is **optional** when **`NodeMgtKey`** changes: if present, it must be **`personal_sign(signedMessage)`** from the **new** Ethereum address; if omitted, **`clientSig`** alone (e.g. Ed25519 from an allowed key) is sufficient. See **`preview.implementSignSteps`** for bootstrap **`PublicMgtKey`** and the primary **`clientSig`** step.

**Body:** `plannedYaml` (**exact** string from **`configUpdatePlan`**), `nonce`, `clientSig`, `nodeKey`, `signedMessage` (opaque `configUpdateImplement|<sha256>` line); **`rotationPublicMgtKeyClientSig`** when bootstrapping Ed25519; **`rotationNodeMgtKeyClientSig`** only if you supply the optional extra proof.

**Example:**

```json
{
  "plannedYaml": "NodeMgtKey: …\nMPCGroups:\n  - …\n",
  "nonce": 10,
  "clientSig": "0x… or 128-hex-ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "signedMessage": "configUpdateImplement|<copy data.plannedShaMessage from plan response>",
  "rotationPublicMgtKeyClientSig": "128-hex-ed25519 (only when first PublicMgtKey in plan)",
  "rotationNodeMgtKeyClientSig": "0x… (optional when NodeMgtKey changes)"
}
```

(Omit unused `rotation*` fields. Replace `signedMessage` with the real **`plannedShaMessage`** from your plan response.)

**Response:** Successful merge; **`composeWarning`** may be present. **Restart** the process so in-memory config matches the file.

<a id="get-health"></a>
#### `GET /health` **NEW**
Returns comprehensive health status including MQTT connection, subscriptions, and MongoDB connection on **`ManagementAPIsPort`**. **`PublicDiscoveryPort`** serves a reduced payload: overall status, MQTT connected/channel/readiness, Mongo connected, and subscription topics plus connected flags. Public health omits VPN state, CA file paths, broker URLs, client IDs, and group IDs. The JSON example below is the management payload.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "status": "healthy",
    "timestamp": 1704110400,
    "mqtt": {
      "connected": true,
      "channels": 2,
      "errors": [],
      "warnings": []
    },
    "mongodb": {
      "connected": true,
      "error": ""
    },
    "subscriptions": [
      {
        "groupId": "566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9",
        "brokers": ["ssl://82.180.145.77:8883"],
        "topics": ["566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9", "1711c3077fc974b538fe6a786aae141f35f07e0ae7a91e89ebd1aed67f16846f..."],
        "clientId": "1711c3077fc974b538fe6a786aae141f35f07e0ae7a91e89ebd1aed67f16846f...",
        "isConnected": true
      }
    ]
  }
}
```

**Health Status Values:**
- `status`: `"healthy"` or `"unhealthy"`
- `mqtt.connected`: `true` if at least one MQTT channel is connected
- `mqtt.channels`: Number of active MQTT channels
- `mqtt.errors`: Array of error messages (if any)
- `mqtt.warnings`: Array of warning messages (if any)
- `mongodb.connected`: `true` if MongoDB connection is healthy
- `mongodb.error`: Error message if MongoDB connection failed
- `vpn.available`: `true` when VPN host automation is configured (`MPC_AUTH_VPN_PENDING_FILE` in compose)
- `vpn.active`: `true` when host WireGuard **`wg0`** is up (from **`vpn-state.json`**)
- `vpn.profile`: `"full"` when active; empty when inactive
- `vpn.obfuscation`: `"none"` or `"shadowsocks"` when active (informational)
- `vpn.directWireGuardBlocked`: `true` when obfuscation blocks public UDP **`51820`**

**Note:** VPN health is informational only — an inactive VPN does **not** mark the node **`unhealthy`**.

**HTTP status:** Always **`200 OK`** with a JSON body. When the node is unhealthy, **`code`** is **`1`**, **`error`** is non-empty, and **`data.status`** is **`"unhealthy"`** (do not rely on HTTP 503 — browsers and proxies often return a non-JSON body for 503, which breaks JSON consumers).

**Example Usage:**
```bash
# Check node health
curl $MPC_AUTH_URL:$MANAGEMENT_PORT/health

# Response when healthy
{
  "code": 0,
  "error": "",
  "data": {
    "status": "healthy",
    ...
  }
}

# Response when unhealthy
{
  "code": 1,
  "error": "one or more health checks failed",
  "data": {
    "status": "unhealthy",
    "mqtt": {
      "connected": false,
      "errors": ["no MQTT channels connected"]
    },
    ...
  }
}
```

<a id="get-connectivityhealth"></a>
<a id="get-connectivityhealth"></a>
#### `GET /connectivityHealth` **NEW**
Pings all nodes in a group (or all groups if groupId not provided) and reports connectivity status and latency with speed categorization.

**Query Parameters:**
- `groupId` (optional): Specific group ID to check. If not provided, checks all groups this node is part of.
- `timeout` (optional): Timeout in seconds for each ping (default: 5)

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": [
    {
      "groupId": "566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9",
      "nodeCount": 3,
      "results": [
        {
          "nodeKey": "1711c3077fc974b538fe6a786aae141f35f07e0ae7a91e89ebd1aed67f16846fea83a3d3b51a0c30d1d908dbf3f5ddfe71e0c03a0a0afa200a1e4cacfe223c3e",
          "responded": true,
          "latencyMs": 45.2,
          "speed": "very_good",
          "error": ""
        },
        {
          "nodeKey": "167b2b7a21bd62d87ad9237f0f103f131469bb9849b238f003e508570f89aa122b64262248c94da97e7f5ddf2a26b3f8a66b810b7d1a81d708d0ed803cee295a",
          "responded": true,
          "latencyMs": 350.8,
          "speed": "good",
          "error": ""
        },
        {
          "nodeKey": "a14ed80f88e0ce9cca05e3e11fe5475430d0908536dfc9584bb4544f5029a271a74b743f3865ce4f5c6e6f0ea3079ed040404bdb366eedd2bac7f460f2db2e1a",
          "responded": false,
          "speed": "",
          "error": "timeout waiting for reply"
        }
      ],
      "summary": {
        "very_good": 1,
        "good": 1,
        "medium": 0,
        "slow": 0,
        "very_slow": 0,
        "no_response": 1
      }
    }
  ]
}
```

**Speed Categories:**
- `very_good`: < 100ms
- `good`: 100-500ms
- `medium`: 500ms-1s
- `slow`: 1-2s
- `very_slow`: > 2s
- `no_response`: No reply within timeout

**Example Usage:**
```bash
# Check connectivity for all groups
curl $MPC_AUTH_URL:$MANAGEMENT_PORT/connectivityHealth

# Check specific group
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/connectivityHealth?groupId=566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9"

# Check with custom timeout (10 seconds)
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/connectivityHealth?timeout=10"

# Check specific group with custom timeout
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/connectivityHealth?groupId=566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9&timeout=10"
```

**Response Fields:**
- `groupId`: The group ID that was checked
- `nodeCount`: Total number of nodes in the group
- `results`: Array of connectivity results for each node
  - `nodeKey`: The node's public key (128 hex characters)
  - `responded`: `true` if the node responded within timeout
  - `latencyMs`: Response latency in milliseconds (only present if `responded` is `true`)
  - `speed`: Speed category (only present if `responded` is `true`)
  - `error`: Error message if the node didn't respond or ping failed
- `summary`: Count of nodes by speed category

**Notes:**
- The endpoint pings nodes individually to measure per-node latency
- Self-ping (current node) always returns `very_good` with 0ms latency
- Nodes that don't respond within the timeout are marked with `responded: false` and included in `no_response` count
- If no groups are found, returns an error response

<a id="get-getlogs"></a>
#### `GET /getLogs` **NEW**
Retrieves log entries from the node's log files for a specified time period.

**Query Parameters:**
- `hours` (optional, number): Number of hours to look back. Default: `12`

**Examples:**
- `GET /getLogs` - Returns logs from last 12 hours
- `GET /getLogs?hours=24` - Returns logs from last 24 hours
- `GET /getLogs?hours=0.5` - Returns logs from last 30 minutes

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "hours": 12,
    "cutoffTime": "2024-01-01T12:00:00Z",
    "count": 150,
    "logs": [
      {
        "time": "2024-01-01T23:59:59Z",
        "level": "error",
        "msg": "error message",
        ... // All other log fields from logrus
      },
      ...
    ]
  }
}
```

**Implementation Details:**
- Reads current log file and rotated backup files (up to 100 backups)
- Log files are parsed as JSON (logrus JSONFormatter)
- Filters entries by timestamp (only returns entries after cutoff time)
- Results are sorted by time (newest first)
- Supports both RFC3339 and RFC3339Nano time formats
- Handles missing log files gracefully
- Skips invalid JSON lines

**Error Responses:**
- `400 Bad Request`: Invalid `hours` parameter (must be positive number)
- `500 Internal Server Error`: Failed to read log files

### 2. Node Registration

<a id="post-noderegister"></a>
#### `POST /nodeRegister`
One-time registration of the node. Requires a `NodeMgtKey` signature; rejected if the node is already registered. Relayer authorization is handled separately via the RelayerWhitelist (e.g. auto-registration from RelayerAPIURL at management startup or `POST /admin/registerRelayer`).

**Note:** This endpoint automatically calls `getMachineInfo` with `refresh=true` to populate `vpsProvider`, `ramGB`, and `cpuCores` from the machine's actual hardware/VPS information. User-provided values for these fields will be ignored if machine info is successfully retrieved.

Request body (NodeRegisterRequest):
```json
{
  "nodeName": "my-node-name",
  "forumHandle": "telegram_or_x_handle",
  "forumType": "Telegram|X",
  "email": "operator@example.com",
  "vpsProvider": "aws|gcp|azure|self-hosted|...",
  "ramGB": 16,
  "cpuCores": 8,
  "didType": "optional",
  "did": "optional",
  "nodeMgtKeySig": "<signature over request payload>",
  "nonce": 1
}
```

**Field Descriptions:**
- `nodeName` (required): Node name, at least 6 characters
- `forumHandle` (required): Telegram or X handle
- `forumType` (required): "Telegram" or "X"
- `email` (required): Email address
- `vpsProvider` (required, but auto-populated): VPS provider (e.g., "AWS EC2", "Google Cloud", "Contabo", "self-hosted", etc.). **Automatically populated from machine info if available.**
- `ramGB` (required, but auto-populated): RAM in GB. **Automatically populated from machine info if available.**
- `cpuCores` (required, but auto-populated): CPU core count. **Automatically populated from machine info if available.**
- `didType` (optional): DID type
- `did` (optional): DID identifier
- `nodeMgtKeySig` (required): Signature from NodeMgtKey over the request payload (excluding `nodeMgtKeySig` field)
- `nonce` (required): Current nonce from `/getNodeMgtKeyNonce`

**Field Requirements:**
- `nodeName` (required): String with at least 6 characters

Response:
```json
{ "code": 0, "error": "", "data": "Node registered successfully" }
```

Notes:
- Enforced once; subsequent attempts return "node registration is disabled: node has already been registered."
- No update endpoint is implemented yet (docs mention `updateNodeData`, but it is not present).
- `/getMachineInfo` returns live host stats (CPU/memory/disk) without needing stored metadata.

<a id="get-fetchnodedata"></a>
#### `GET /fetchNodeData`
Fetches node registration data for the current node.

**Query Parameters:**
None. Returns the stored registration data for the current node.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "nodeName": "my-node-name",
    "nodeId": "http://192.168.1.10:8080",
    "nodePublicKey": "<128-hex>",
    "nodeMgtKey": "0x...",
    "relayerPublicKey": "",
    "forumHandle": "telegram_or_x_handle",
    "forumType": "Telegram",
    "email": "operator@example.com",
    "vpsProvider": "aws",
    "ramGB": 16,
    "cpuCores": 8,
    "countryCode": "US",
    "didType": "optional",
    "did": "optional",
    "mpcGroups": [...],
    "createdAt": "2024-01-01T00:00:00Z"
  }
}
```

- `relayerPublicKey` in the response is legacy: it may be empty for nodes registered after relayerPublicKey was removed from `POST /nodeRegister`. Relayer authorization is via RelayerWhitelist only.

### Local Chain Config

Chain config details are stored on the local node only (not propagated to other nodes). Used by apps (e.g. continuumdao-node-app) to add custom chain RPC and gas settings per node.

<a id="post-postchaindetails"></a>
#### `POST /postChainDetails`
Stores or updates chain config for one chain on this node. Requires management key signature ([Management signatures (`nonce`, `clientSig`, `nodeKey`)](#management-signatures-nodekey)): marshal the **full request JSON with `clientSig` cleared** and sign that string (Ed25519 128 hex or Ethereum `personal_sign`). Both **Ethereum (`NodeMgtKey`)** and **Ed25519** management keys are supported.

**Request Body (PostChainDetailsPost):**
```json
{
  "nonce": 1,
  "clientSig": "0x... or 128-hex Ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "chainName": "Ethereum Mainnet",
  "chainId": "1",
  "rpcGateway": "https://eth.llamarpc.com",
  "explorer": "https://etherscan.io",
  "legacy": false,
  "testnet": false,
  "gasName": "ETH",
  "gasLimit": 21000,
  "baseFee": 30,
  "priorityFee": 2,
  "baseFeeMultiplier": 200,
  "gasPrice": 25,
  "defaultGetSigFeeSpeed": "normal"
}
```

**Field Descriptions:**
- `nonce` (required): Current nonce from `/getNodeMgtKeyNonce` (or `/getPublicMgtKeyNonce` for Ed25519).
- `clientSig` (required): Management signature over canonical JSON with `clientSig` cleared (see [Management signatures](#management-signatures-nodekey)).
- `nodeKey` (required): This node's MPC public key (128 hex from `GET /getNodeKey`); binds the signature to this node.
- `chainName` (required): Human-readable chain name.
- `chainId` (required): Chain ID (number or string in JSON; stored as string).
- `rpcGateway` (required): RPC URL (e.g. HTTPS).
- `explorer` (optional): Blockchain explorer URL (e.g. https://etherscan.io). Must be a valid http or https URL if provided.
- `legacy` (optional): If true, legacy gas model (gas multiplier, optional gasPrice); if false, EIP-1559 (baseFee/priorityFee).
- `testnet` (optional): If true, chain is a testnet; if false, mainnet. Defaults to false when omitted.
- `gasName` (optional): Native gas token symbol (e.g. "ETH", "BNB").
- `gasLimit` (optional): Default gas limit.
- `baseFee` (optional): Default base fee in gwei (EIP-1559). Omit or send `null` to leave unset so the client can refetch (e.g. "Use custom gas config").
- `priorityFee` (optional): Default priority fee in gwei (EIP-1559). Omit or send `null` to leave unset so the client can refetch.
- `baseFeeMultiplier` (optional): EIP-1559 only. Percentage applied to base fee for the base component of `maxFeePerGas` (e.g. 200 = 2× base). Must be ≥ 100 so that `maxFeePerGas ≥ baseFee + maxPriorityFeePerGas`. Omitted or 200 preserves previous default behaviour.
- `gasMultiplier` (optional): Gas multiplier for legacy chains.
- `gasPrice` (optional): Gas price in gwei for legacy chains.
- `defaultGetSigFeeSpeed` (optional): Default fee tier for the Execute tab **Get Sig / Get Sigs** step on this chain: `slow`, `normal`, or `fast` (RPC `eth_feeHistory`–based). Omit on older nodes; clients should treat missing as `normal`. Not used for `advanced` (user-edited gwei).

**Response:**
```json
{ "code": 0, "error": "", "data": "Chain config stored" }
```

**Error Responses:**
- `400 Bad Request`: Missing required fields (chainName, rpcGateway, chainId, nodeKey).
- `401 Unauthorized`: Invalid or missing management key signature / nonce.
- `500 Internal Server Error`: Database error.

**Example (Ethereum wallet flow):**
```bash
# 1. Get nonce and nodeKey
curl -s "$MPC_AUTH_URL:$MANAGEMENT_PORT/getNodeMgtKeyNonce" | jq .data
curl -s "$MPC_AUTH_URL:$MANAGEMENT_PORT/getNodeKey" | jq .data

# 2. Build JSON body (clientSig ""), personal_sign the canonical string, then POST full body with clientSig filled in:
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/postChainDetails \
  -H "Content-Type: application/json" \
  -d '{
    "nonce": 1,
    "clientSig": "0x...",
    "nodeKey": "<128-hex>",
    "chainName": "Ethereum Mainnet",
    "chainId": "1",
    "rpcGateway": "https://eth.llamarpc.com",
    "legacy": false,
    "testnet": false,
    "gasName": "ETH"
  }'
```

<a id="get-getchaindetails"></a>
#### `GET /getChainDetails`
Returns chain config details stored on this node. Optional query parameter selects a single chain or all chains. Response `data` is either a single object (when `chain_id` is provided) or an array of objects (when omitted). Each object has the following optional fields.

**Response data fields (per chain):**
- `chainId` (string): Chain ID.
- `chainName` (string): Human-readable chain name.
- `rpcGateway` (string): RPC URL (e.g. HTTPS).
- `explorer` (string, optional): Blockchain explorer URL (e.g. https://etherscan.io).
- `legacy` (boolean): If true, legacy gas model; if false, EIP-1559.
- `testnet` (boolean): If true, chain is a testnet; if false, mainnet.
- `gasName` (string, optional): Native gas token symbol (e.g. "ETH", "BNB").
- `gasLimit` (number, optional): Default gas limit.
- `baseFee` (number or null, optional): Default base fee in gwei (EIP-1559). Omitted or `null` when not stored so the client can refetch.
- `priorityFee` (number or null, optional): Default priority fee in gwei (EIP-1559). Omitted or `null` when not stored so the client can refetch.
- `baseFeeMultiplier` (number, optional): EIP-1559 only. Percentage for base component of maxFeePerGas (e.g. 200 = 2× base); must be ≥ 100.
- `gasMultiplier` (number, optional): Gas multiplier for legacy chains (%).
- `gasPrice` (number, optional): Gas price in gwei for legacy chains.
- `defaultGetSigFeeSpeed` (string, optional): `slow` | `normal` | `fast` — default Get Sig(s) fee tier for this chain in continuumdao-node-app. Omitted on legacy stored configs; clients default to `normal`.
- `updatedAt` (string): Last update time (RFC3339).

**Query Parameters:**
- `chain_id` (optional): If set, returns the config for that chain only. If omitted, returns all stored chain configs.

**Response (single chain, when `chain_id` is provided):**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "chainId": "1",
    "chainName": "Ethereum Mainnet",
    "rpcGateway": "https://eth.llamarpc.com",
    "explorer": "https://etherscan.io",
    "legacy": false,
    "testnet": false,
    "gasName": "ETH",
    "gasLimit": 21000,
    "baseFee": 30,
    "priorityFee": 2,
    "baseFeeMultiplier": 200,
    "gasMultiplier": 0,
    "gasPrice": 0,
    "defaultGetSigFeeSpeed": "normal",
    "updatedAt": "2026-02-25T12:00:00Z"
  }
}
```

**Response (all chains, when `chain_id` is omitted):**
```json
{
  "code": 0,
  "error": "",
  "data": [
    {
      "chainId": "1",
      "chainName": "Ethereum Mainnet",
      "rpcGateway": "https://eth.llamarpc.com",
      "explorer": "https://etherscan.io",
      "legacy": false,
      "testnet": false,
      "gasName": "ETH",
      "gasLimit": 21000,
      "baseFee": 30,
      "priorityFee": 2,
      "baseFeeMultiplier": 200,
      "gasMultiplier": 0,
      "gasPrice": 0,
      "defaultGetSigFeeSpeed": "normal",
      "updatedAt": "2026-02-25T12:00:00Z"
    },
    {
      "chainId": "11155111",
      "chainName": "Sepolia",
      "rpcGateway": "https://rpc.sepolia.org",
      "legacy": false,
      "testnet": true,
      "gasName": "ETH",
      "updatedAt": "2026-02-25T12:05:00Z"
    }
  ]
}
```

**Error Responses:**
- `404 Not Found`: When `chain_id` is provided but no config exists for that chain.
- `500 Internal Server Error`: Database error.

**Examples:**
```bash
# Get all chain configs
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getChainDetails"

# Get config for a specific chain
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getChainDetails?chain_id=1"
```

<a id="post-removechaindetails"></a>
#### `POST /removeChainDetails`
Removes the stored chain config for one chain on this node. Requires management key signature (same [`nonce`, `clientSig`, `nodeKey`](#management-signatures-nodekey) pattern as `POST /postChainDetails`).

**Request Body (RemoveChainDetailsPost):**
```json
{
  "nonce": 2,
  "clientSig": "0x... or 128-hex Ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "chainId": "1"
}
```

**Field Descriptions:**
- `nonce`, `clientSig`, `nodeKey` (required): Management signature envelope (sign full JSON with `clientSig` cleared).
- `chainId` (required): Chain ID to remove (number or string in JSON).

**Response:**
```json
{ "code": 0, "error": "", "data": "Chain config removed" }
```

**Error Responses:**
- `400 Bad Request`: Missing required fields (e.g. chainId, nodeKey).
- `401 Unauthorized`: Invalid or missing management key signature / nonce.
- `404 Not Found`: No chain config exists for the given chainId.
- `500 Internal Server Error`: Database error.

**Example:**
```bash
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/removeChainDetails \
  -H "Content-Type: application/json" \
  -d '{
    "nonce": 2,
    "clientSig": "0x...",
    "nodeKey": "<128-hex>",
    "chainId": "1"
  }'
```

### Local Non-EVM Chain Config

Non-EVM chain config is stored on the local node only (not propagated). Used for Solana, NEAR, Sui, TON, and Stellar networks. Identity is **`(chainType, chainId)`** — the same model as [`getTokens`](#get-gettokens) and [`getKnownAddresses`](#get-getknownaddresses). `chainId` is a string network id (e.g. `mainnet-beta` for Solana mainnet, `public` for Stellar).

<a id="post-postnonevmchaindetails"></a>
#### `POST /postNonEvmChainDetails`
Stores or updates non-EVM chain config for one network on this node. Requires management key signature ([`nonce`, `clientSig`, `nodeKey`](#management-signatures-nodekey) — sign full JSON with `clientSig` cleared).

**Request Body (PostNonEvmChainDetailsPost):**
```json
{
  "nonce": 1,
  "clientSig": "0x... or 128-hex Ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "chainType": "solana",
  "chainId": "mainnet-beta",
  "chainName": "Solana",
  "rpcGateway": "https://api.mainnet-beta.solana.com",
  "endpointKind": "json-rpc",
  "explorer": "https://solscan.io",
  "testnet": false,
  "nativeSymbol": "SOL",
  "nativeDecimals": 9,
  "signingDefaults": { "commitment": "confirmed" }
}
```

**Field Descriptions:**
- `nonce`, `clientSig`, `nodeKey` (required): Management signature envelope.
- `chainType` (required): One of `solana`, `near`, `sui`, `ton`, `stellar` (stored lowercase).
- `chainId` (required): Network id within `chainType` (string, e.g. `mainnet-beta`, `testnet`, `devnet`, `public`).
- `chainName` (required): Human-readable name (e.g. "Solana", "Solana testnet").
- `rpcGateway` (required): Primary HTTPS endpoint (JSON-RPC, Horizon REST, or TON HTTP depending on `endpointKind`).
- `endpointKind` (required): `json-rpc` | `horizon` | `ton-http`.
- `explorer` (optional): Block explorer base URL.
- `testnet` (optional): `true` for test/dev networks; defaults to `false`.
- `nativeSymbol` (required): Native gas token symbol (e.g. `SOL`, `NEAR`, `XLM`).
- `nativeDecimals` (required): Native token decimals for balance display (e.g. `9` for SOL, `24` for NEAR, `7` for XLM).
- `wsGateway` (optional): WebSocket URL (e.g. Solana subscriptions).
- `tonVendor` (optional): For TON HTTP endpoints: `toncenter` | `tonapi` | `custom`.
- `signingDefaults` (optional): Chain-specific fee/priority defaults for compose/sign (object). Examples: Solana `{ "commitment": "confirmed", "computeUnitLimit": 200000, "priorityFeeMicroLamports": 1000 }`; Stellar `{ "baseFeeStroops": 100 }`.

**Response:**
```json
{ "code": 0, "error": "", "data": "Non-EVM chain config stored" }
```

<a id="get-getnonevmchaindetails"></a>
#### `GET /getNonEvmChainDetails`
Returns non-EVM chain configs stored on this node.

**Query Parameters:**
- `chain_type` (optional): Filter by chain family (e.g. `solana`).
- `chain_id` (optional): Filter by network id within the chain type.

When **both** `chain_type` and `chain_id` are set, returns a single object or **404**. When omitted, returns all matching configs (array).

**Response data fields (per chain):**
- `chainType`, `chainId`, `chainName`, `rpcGateway`, `endpointKind`, `explorer`, `testnet`, `nativeSymbol`, `nativeDecimals`, `wsGateway`, `tonVendor`, `signingDefaults`, `updatedAt`.

**Examples:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getNonEvmChainDetails"
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getNonEvmChainDetails?chain_type=solana"
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getNonEvmChainDetails?chain_type=solana&chain_id=mainnet-beta"
```

<a id="post-removenonevmchaindetails"></a>
#### `POST /removeNonEvmChainDetails`
Removes stored non-EVM chain config for one `(chainType, chainId)`. Requires management key signature ([`nonce`, `clientSig`, `nodeKey`](#management-signatures-nodekey)).

**Request Body (RemoveNonEvmChainDetailsPost):**
```json
{
  "nonce": 2,
  "clientSig": "0x... or 128-hex Ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "chainType": "solana",
  "chainId": "mainnet-beta"
}
```

**Response:**
```json
{ "code": 0, "error": "", "data": "Non-EVM chain config removed" }
```

### Local Token Config

Token contracts are stored on the local node only (not propagated). Used so the frontend wallet can display and interact with tokens per chain. Supports multiple `chainType` values (e.g. `ethereum`, `solana`, `NEAR`, `stellar`, `TON`) and per-chain `chainId` (integer for Ethereum, string for others; stored as string). Token types for Ethereum include `ERC20`, `ERC721`, `CTMERC20`, `CTMRWA1`; new chain and token types can be added later.

<a id="post-addtoken"></a>
#### `POST /addToken`
Adds a token contract for the given `chainType`, `chainId` and `tokenType`. Requires management key signature ([`nonce`, `clientSig`, `nodeKey`](#management-signatures-nodekey) — sign full JSON with `clientSig` cleared).

**Request Body (AddTokenPost):**
```json
{
  "nonce": 1,
  "clientSig": "0x... or 128-hex Ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "chainType": "ethereum",
  "chainId": 1234,
  "tokenType": "ERC20",
  "contract": {
    "contractAddress": "0x1234567890123456789012345678901234567890",
    "name": "My Token",
    "symbol": "MTK",
    "symbolURL": "https://example.com/icon.png"
  }
}
```

**Field Descriptions:**
- `nonce`, `clientSig`, `nodeKey` (required): Management signature envelope.
- `chainType` (required): e.g. `ethereum`, `solana`, `NEAR`, `stellar`, `TON` (stored lowercase for lookup).
- `chainId` (required): Number (Ethereum) or string; normalized to string when stored.
- `tokenType` (required): e.g. `ERC20`, `ERC721`, `CTMERC20`, `CTMRWA1`.
- `contract` (required): Object with at least `contractAddress`. Other fields by token type:
  - **ERC20 / CTMERC20**: `name`, `symbol`, `symbolURL` (optional, can be empty string). Optional `decimals` (number, e.g. 18) for display/formatting; stored and returned by `GET /getTokens`.
  - **ERC721**: `name`, `symbol`, `tokenURI`, and `tokenId` (required; identifies the specific NFT). If the same (contractAddress, tokenId) already exists for that chain/token type, that entry is updated; otherwise a new contract entry is appended.
  - **CTMRWA1**: same as ERC20/ERC721 plus any RWA-specific fields (transfer sigs are set by server).
- `transferSig`, `transferNames` (optional): Used when creating a new token-type entry; omitted for known types (server uses defaults).

**Response:** `{ "code": 0, "error": "", "data": "Token added" }`

**Errors:** `400` missing/invalid fields; `401` invalid signature; `500` database error.

<a id="post-removetoken"></a>
#### `POST /removeToken`
Removes the token contract with the given `contractAddress` for `chainType`, `chainId` and `tokenType`. For **ERC721**, `tokenId` is required so that only the specific (contractAddress, tokenId) entry is removed. Requires management key signature ([`nonce`, `clientSig`, `nodeKey`](#management-signatures-nodekey)).

**Request Body (RemoveTokenPost):**
- `nonce`, `clientSig`, `nodeKey`, `chainType`, `chainId`, `tokenType`, `contractAddress` (all required).
- **`tokenId`** (required for ERC721): The token ID of the NFT to remove. Omit or leave empty for ERC20 and other token types.

Example (ERC20):
```json
{
  "nonce": 2,
  "clientSig": "0x... or 128-hex Ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "chainType": "ethereum",
  "chainId": "1234",
  "tokenType": "ERC20",
  "contractAddress": "0x1234567890123456789012345678901234567890"
}
```

Example (ERC721):
```json
{
  "nonce": 2,
  "clientSig": "0x...",
  "nodeKey": "<128-hex>",
  "chainType": "ethereum",
  "chainId": "1234",
  "tokenType": "ERC721",
  "contractAddress": "0x221EC90B3B083A8501A37bdeb7035CeaedF3C31f",
  "tokenId": "18"
}
```

**Response:** `{ "code": 0, "error": "", "data": "Token removed" }`  
**Errors:** `400` missing fields (including `tokenId` for ERC721); `401` invalid signature; `404` token contract not found; `500` database error.

<a id="get-gettokens"></a>
#### `GET /getTokens`
Returns all token configs stored on this node, grouped by `chainType`. Response shape: `{ "ethereum": [ { "chainId": "...", "ERC20": { "transferSig": "...", "transferNames": [...], "contracts": [ { "contractAddress", "name", "symbol", "symbolURL", "decimals"?, ... } ] }, ... }, ... ], "solana": [], ... }`. Each contract in `contracts` includes whatever fields were stored (e.g. `decimals` if provided on addToken).

**Query Parameters:**
- `chainType` (optional): Filter by chain type (e.g. `ethereum`, `solana`).
- `chain_id` (optional): Filter by chain ID.

**Response:** `{ "code": 0, "error": "", "data": { "ethereum": [ ... ], "solana": [ ... ], ... } }`

See `./TOKEN_STORAGE_SCHEMA.md` for the full JSON structure and CTMRWA1 transfer signatures.

### Known Addresses (local node only)

Known addresses are stored on the local node only (not propagated). Each entry is scoped by chain type (e.g. `ethereum`, `solana`) and includes an address, optional `name`, optional `chainIds` (empty = valid on all chains of that type), `isContract` (false = EOA), and an optional `railgunAddress` (`0zk`) on Ethereum contacts that are not contracts. See `./KNOWN_ADDRESSES_SCHEMA.md`.

<a id="post-addknownaddress"></a>
#### `POST /addKnownAddress`
Adds or updates a known address for the given `chainType`. Requires management key signature ([`nonce`, `clientSig`, `nodeKey`](#management-signatures-nodekey)).

**Request Body (AddKnownAddressPost):**
```json
{
  "nonce": 1,
  "clientSig": "0x... or 128-hex Ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "chainType": "ethereum",
  "address": "0x1234567890123456789012345678901234567890",
  "name": "My Wallet",
  "chainIds": ["1", "137"],
  "isContract": false,
  "railgunAddress": "0zk1…"
}
```

**Field Descriptions:**
- `nonce`, `clientSig`, `nodeKey` (required): Management signature envelope.
- `chainType` (required): e.g. `ethereum`, `solana` (stored lowercase).
- `address` (required): The address; normalized server-side (e.g. lowercase for 0x-prefixed).
- `name` (optional): Display name for the address.
- `chainIds` (optional): Array of chain IDs this address is valid on. **Omit or empty = no restrictions** (valid on all chains of that type).
- `isContract` (optional, default false): `true` = contract address, `false` = EOA.
- `railgunAddress` (optional): contact `0zk` address. Allowed only when `chainType` is `ethereum` and `isContract` is false. The value must start with `0zk`, contain no whitespace, and be at least 8 characters. It is stored as sent, aside from trimming. `""` clears a stored `0zk`. Omit the field on an Ethereum contact that is not a contract to leave a stored `0zk` unchanged. Omit the field when the contact is a contract or not Ethereum and any stored `0zk` is cleared. A non-empty value on a contract or a non-Ethereum contact is rejected before the management signature is checked, so the nonce is not consumed.

**Response:** `{ "code": 0, "error": "", "data": "Known address added" }`

**Errors:** `400` missing/invalid fields, including `railgunAddress is only allowed on an Ethereum contact that is not a contract` and `railgunAddress must be a 0zk address`; `401` invalid signature; `500` database error.

<a id="post-removeknownaddress"></a>
#### `POST /removeKnownAddress`
Removes the known address for the given `chainType` and `address`, including any stored contact `0zk`. Requires management key signature ([`nonce`, `clientSig`, `nodeKey`](#management-signatures-nodekey)). Clearing only the `0zk` is an [`POST /addKnownAddress`](#post-addknownaddress) upsert with `railgunAddress` set to `""`.

**Request Body (RemoveKnownAddressPost):**
- `nonce`, `clientSig`, `nodeKey`, `chainType`, `address` (all required).

Example:
```json
{
  "nonce": 2,
  "clientSig": "0x...",
  "nodeKey": "<128-hex>",
  "chainType": "ethereum",
  "address": "0x1234567890123456789012345678901234567890"
}
```

**Response:** `{ "code": 0, "error": "", "data": "Known address removed" }`

**Errors:** `400` missing fields; `401` invalid signature; `404` known address not found; `500` database error.

<a id="get-getknownaddresses"></a>
#### `GET /getKnownAddresses`
Returns all known addresses stored on this node, grouped by chain type. Each entry includes `address`, `name`, `chainIds`, `isContract`, `updatedAt`, and `railgunAddress` when set. Optional query parameters filter the result set.

**Query Parameters:**
- `chain_type` (optional): Filter by chain type (e.g. `ethereum`, `solana`).
- `chain_id` (optional): Filter by chain ID — only addresses that are valid on this chain are returned (i.e. documents where `chainIds` is empty or contains `chain_id`).
- `is_contract` (optional): Filter by contract flag — `1` = contract addresses only, `0` = EOAs only. Omit to return both.

**Response:** `{ "code": 0, "error": "", "data": { "ethereum": [ { "address": "0x...", "name": "My Wallet", "chainIds": ["1", "137"], "isContract": false, "railgunAddress": "0zk1…", "updatedAt": "..." }, ... ], "solana": [ ... ], ... } }`. `railgunAddress` is present only when that contact has a `0zk`. Contract and non-Ethereum entries omit it.

See `./KNOWN_ADDRESSES_SCHEMA.md` for the full document shape.

### Agent preferred signer (local node only)

Operators can persist a single **Ed25519 public key** (64 hex) per MPC node process that automation (for example AI agents calling the management API) should treat as the default key when obtaining nonces and signing **management POST** requests. The value is stored in MongoDB on this node only; it is **not** propagated to peers. **`publicKey` must always be an active allowed management key:** the bootstrap **`PublicMgtKey`** from `configs.yaml` or a key added via **`POST /addManagementKey`** that has **not** been soft-removed with **`POST /removeManagementKey`**. **`GET /getPreferredSigner`** (served on **`ManagementAPIsPort`**) returns **`publicKeyHex` only while that stored key is still in the active allow-list** (same definition); if the key was removed or is otherwise no longer allowed, the response uses an empty string.

<a id="get-getpreferredsigner"></a>
#### `GET /getPreferredSigner`

**Where served:** **`ManagementAPIsPort`**. **Not** a substitute for `POST /setPreferredSigner` (that remains management-only with signed auth).

**Auth:** None (same class as `GET /getChainDetails`).

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "publicKeyHex": ""
  }
}
```

- `publicKeyHex`: Lowercase 64-hex Ed25519 public key when a value is stored **and** that key is still an active allowed Ed25519 management key (bootstrap or non-removed added key). **Empty string** when nothing is stored, or when the stored key is no longer allowed (e.g. after `removeManagementKey`).

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getPreferredSigner"
```

<a id="post-setpreferredsigner"></a>
#### `POST /setPreferredSigner`

**Auth:** Management key ([`nonce`, `clientSig`, `nodeKey`](#management-signatures-nodekey) — sign full JSON with `clientSig` cleared).

**Request body (SetPreferredSignerPost):**
```json
{
  "nonce": 1,
  "clientSig": "0x... or 128-hex Ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "publicKey": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

**Validation:**
- `publicKey` (required): **64 hexadecimal characters** (32-byte Ed25519 public key); optional `0x` prefix (stripped server-side). Must pass **`IsValidEd25519PublicKeyHex`** and must be **currently present** in the active Ed25519 management allow-list: **`PublicMgtKey`** from config and/or keys from **`addManagementKey`** that have **not** been removed with **`removeManagementKey`** (see **`GET /getPublicMgtKey`** / **`GET /getAllowedEd25519MgtKeys`** for active keys).
- Invalid length, non-hex, malformed keys, or key not in the allow-list → **`400`**.

**Response:** `{ "code": 0, "error": "", "data": "Preferred signer stored" }`

**Errors:** `400` invalid body, invalid `publicKey`, or `publicKey` not an active allowed Ed25519 management key; `401` invalid management signature; `500` database error.

**Example:**
```bash
curl -X POST "$MPC_AUTH_URL:$MANAGEMENT_PORT/setPreferredSigner" \
  -H "Content-Type: application/json" \
  -d '{"nonce":1,"publicKey":"<64-hex>","clientSig":"...","nodeKey":"<128-hex>"}'
```

### Agent preferred KeyGen (local node only)

Operators can persist a single **multi-agree KeyGen request id** (`requestid`, same value as **`GET /getKeyGenResultById?id=`**) per MPC node process that automation (for example AI agents composing **`POST /multiSignRequest`**) should treat as the default key. The value is stored in MongoDB on this node only; it is **not** propagated to peers. **`keyGenId` must refer to a KeyGen that is eligible for multiSignRequest:** the keygen request must exist with **`MsgCheck`** **`multi-agree`**, the keygen **result** must exist with a non-empty **`pubkeyhex`**, and the result must **not** be **ejected**. **`GET /getPreferredKeyGen`** (served on **`ManagementAPIsPort`**) returns **`keyGenId`**, **`pubKey`**, and **`keyType` only while the stored KeyGen is still eligible**; if the key was ejected, deleted, or is otherwise invalid, the response uses empty strings.

<a id="get-getpreferredkeygen"></a>
#### `GET /getPreferredKeyGen`

**Where served:** **`ManagementAPIsPort`**. **Not** a substitute for **`POST /postPreferredKeyGen`** (that remains management-only with signed auth).

**Auth:** None (same class as `GET /getPreferredSigner`).

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "keyGenId": "",
    "pubKey": "",
    "keyType": ""
  }
}
```

| Field | Notes |
|-------|--------|
| `keyGenId` | KeyGen request id when stored **and** still eligible (multi-agree, non-ejected, public key present). Empty when nothing is stored or the stored id is no longer valid. |
| `pubKey` | **`pubkeyhex`** from the keygen result when eligible; empty otherwise. Agents can pass this as **`pubKey`** on **`POST /multiSignRequest`**. |
| `keyType` | Key type from the keygen request/result (e.g. `secp256k1`, `ed25519`, `bitcoin-taproot`, `stark`) when eligible; empty otherwise. |

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getPreferredKeyGen"
```

<a id="post-postpreferredkeygen"></a>
#### `POST /postPreferredKeyGen`

**Auth:** Management key ([`nonce`, `clientSig`, `nodeKey`](#management-signatures-nodekey) — sign full JSON with `clientSig` cleared).

**Request body (PostPreferredKeyGenPost):**
```json
{
  "nonce": 1,
  "clientSig": "0x... or 128-hex Ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "keyGenId": "KeyGen20260111003720999cf104d0f"
}
```

**Validation:**
- `keyGenId` (required): KeyGen **request id** (same as [`GET /getKeyGenResultById`](#get-getkeygenresultbyid) `id` query parameter).
- The keygen request must exist with **`MsgCheck`** **`multi-agree`**.
- The keygen **result** must exist on this node with a non-empty public key (**`pubkeyhex`**).
- **Ejected** keys are rejected → **`400`**.

**Response:** `{ "code": 0, "error": "", "data": "Preferred KeyGen stored" }`

**Errors:** `400` invalid body or KeyGen not eligible; `401` invalid management signature; `500` database error.

**Example:**
```bash
curl -X POST "$MPC_AUTH_URL:$MANAGEMENT_PORT/postPreferredKeyGen" \
  -H "Content-Type: application/json" \
  -d '{"nonce":1,"keyGenId":"KeyGen20260111003720999cf104d0f","clientSig":"...","nodeKey":"<128-hex>"}'
```

<a id="optional-bitcoin-security-check"></a>
### Bitcoin Core and optional transfer check (local node)

A Bitcoin transfer on a multi-agree key can ask a Bitcoin Core to check the coin before the group signs it, and to broadcast the signed transaction. The checker is this node's Core when it is caught up for that payment network. Otherwise it is the first other member of the KeyGen that answers caught up. The check is optional. `bitcoinSecurityCheck` on the transfer's `extraJSON` turns it on for that transfer. It is not its own HTTP route.

These routes configure the Core and the local default. They are stored on this node only and are not copied to peers. Add, stop, save, and clear require a management signature. The reads do not.

**Which Core this node uses** (`activeSource` on [`GET /getBitcoinCoreStatus`](#get-getbitcoincorestatus)):

| Source | When |
|--------|------|
| `external` | A saved RPC address from [`POST /setBitcoinSecurityRpc`](#post-setbitcoinsecurityrpc) is set. This wins over the container and over config. |
| `local` | The container on this node has an RPC file, and no saved address is set. |
| `config` | `BitcoinSecurityRPCURL` in config, and only when the container is not installed. |
| `none` | No address is configured. |

**Caught up** (`synced`): Bitcoin Core is not in initial block download, `blocks` is greater than 0, `blocks` equals `headers`, `verificationProgress` is at least `0.999`, and `chain` matches the network (`main` / `test` / `signet`). There is no separate blocks-remaining field. Remaining against the current header tip is `headers - blocks`. `verificationProgress` is the fraction of the way through verification.

<a id="get-getbitcoinsecuritydefault"></a>
#### `GET /getBitcoinSecurityDefault`

**Where served:** **`ManagementAPIsPort`**.

**Auth:** None.

**Response `data`:** `{ "enabled": false, "set": false }`

| Field | Notes |
|-------|--------|
| `enabled` | Stored default. `false` when nothing has been stored. |
| `set` | `true` after [`POST /setBitcoinSecurityDefault`](#post-setbitcoinsecuritydefault). `false` when this node has never stored a default. |

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getBitcoinSecurityDefault"
```

<a id="post-setbitcoinsecuritydefault"></a>
#### `POST /setBitcoinSecurityDefault`

**Auth:** Management key ([`nonce`, `clientSig`, `nodeKey`](#management-signatures-nodekey)). Sign `json.Marshal` of the body with `clientSig` set to `""`. Field order is `nonce`, `clientSig`, `nodeKey`, `enabled`.

**Request body (SetBitcoinSecurityDefaultPost):**
```json
{
  "nonce": 1,
  "clientSig": "0x... or 128-hex Ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "enabled": true
}
```

**Response `data`:** `{ "enabled": true, "set": true }`

**Errors:** `400` invalid body; `401` invalid management signature; `500` database error.

**Example:**
```bash
curl -X POST "$MPC_AUTH_URL:$MANAGEMENT_PORT/setBitcoinSecurityDefault" \
  -H "Content-Type: application/json" \
  -d '{"nonce":1,"clientSig":"...","nodeKey":"<128-hex>","enabled":true}'
```

<a id="get-getbitcoincorestatus"></a>
#### `GET /getBitcoinCoreStatus`

**Auth:** None. Management port only. The RPC password is never returned.

The handler probes the active Core for up to 8 seconds. When nothing is configured, or Core does not answer, `synced` is `false` and `blocks` and `headers` are `0`.

**Response `data`:**
```json
{
  "freeBytes": 214748364800,
  "requiredBytes": 107374182400,
  "canInstall": true,
  "localInstalled": false,
  "localRunning": false,
  "network": "mainnet",
  "activeSource": "none",
  "externalPasswordSet": false,
  "blocks": 0,
  "headers": 0,
  "verificationProgress": 0,
  "synced": false,
  "chain": "",
  "image": "continuumdao/bitcoin-core:v28.4"
}
```

| Field | Notes |
|-------|--------|
| `freeBytes` | Free bytes on the chain-data disk (`BitcoinCoreDiskPath`, default under `/var/lib/mpc-auth-docker`). `0` when the disk could not be read. |
| `requiredBytes` | `107374182400` (100 GiB). Start is refused below this. |
| `canInstall` | `true` when free space is at least `requiredBytes`. |
| `diskError` | Present when free space could not be read. |
| `diskMessage` | Present when the disk is short of 100 GB. The text says how many GB more are needed. |
| `localInstalled` / `localRunning` | Whether the container is installed or running on this node. |
| `network` | `mainnet`, `testnet`, or `signet`. Taken from the Core `chain` when a probe succeeds, otherwise from the host state, otherwise `mainnet`. |
| `activeSource` | `external`, `local`, `config`, or `none`. See the table above. |
| `externalUrl` / `externalUser` | Saved RPC address and user, when set. Omitted when empty. |
| `externalPasswordSet` | `true` when a saved RPC password is stored. The password itself is not returned. |
| `blocks` / `headers` | Verified height and header tip from `getblockchaininfo`. |
| `verificationProgress` | `0` to `1`. |
| `synced` | Caught up for `network`, as defined above. |
| `chain` | Core's chain name (`main`, `test`, or `signet`). Empty when Core was not probed. |
| `error` | Probe error, when Core did not answer. Omitted when empty. |
| `image` | `continuumdao/bitcoin-core:v28.4`. |

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getBitcoinCoreStatus"
```

<a id="post-startbitcoincore"></a>
#### `POST /startBitcoinCore`

**Auth:** Management key. Sign the body with `clientSig` cleared and HTML escaping disabled (`<`, `>`, and `&` stay literal). Field order is `nonce`, `clientSig`, `nodeKey`, `network`.

Writes a pending start for the host helper. The HTTP call returns when that file is written. It does not wait for the container to finish syncing. The container is `continuumdao/bitcoin-core:v28.4`. Start needs **100 GiB** (`100 × 2^30` bytes) free on the chain-data disk. A short disk returns **`400`** and does not install.

**Request body (StartBitcoinCorePost):**
```json
{
  "nonce": 1,
  "clientSig": "0x... or 128-hex Ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "network": "mainnet"
}
```

`network` is `mainnet`, `testnet`, or `signet`. `main` and `test` are accepted and stored as `mainnet` and `testnet`.

**Response `data`:** `{ "action": "start", "network": "mainnet" }`

**Errors:** `400` invalid body, unknown network, or not enough free disk; `401` invalid management signature; `500` the pending file could not be written (including when this process is not the Docker host layout).

**Example:**
```bash
curl -X POST "$MPC_AUTH_URL:$MANAGEMENT_PORT/startBitcoinCore" \
  -H "Content-Type: application/json" \
  -d '{"nonce":1,"clientSig":"...","nodeKey":"<128-hex>","network":"mainnet"}'
```

<a id="post-stopbitcoincore"></a>
#### `POST /stopBitcoinCore`

**Auth:** Management key. Sign the body with `clientSig` cleared and HTML escaping disabled. Field order is `nonce`, `clientSig`, `nodeKey`.

Stops the local container. Chain data is kept.

**Request body (StopBitcoinCorePost):**
```json
{
  "nonce": 1,
  "clientSig": "0x... or 128-hex Ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>"
}
```

**Response `data`:** `{ "action": "stop", "network": "mainnet" }`

`network` is the network already recorded for the container, or `mainnet` when none is recorded.

**Errors:** `400` invalid body; `401` invalid management signature; `500` the pending file could not be written.

**Example:**
```bash
curl -X POST "$MPC_AUTH_URL:$MANAGEMENT_PORT/stopBitcoinCore" \
  -H "Content-Type: application/json" \
  -d '{"nonce":1,"clientSig":"...","nodeKey":"<128-hex>"}'
```

<a id="post-setbitcoinsecurityrpc"></a>
#### `POST /setBitcoinSecurityRpc`

**Auth:** Management key. Sign the body with `clientSig` cleared and HTML escaping disabled. Field order is `nonce`, `clientSig`, `nodeKey`, `password`, `rpcUser`, `url`.

Saves an external Bitcoin Core address on this node. A saved address is used before the local container and before config. The password is stored and is not returned by status.

**Request body (SetBitcoinSecurityRpcPost):**
```json
{
  "nonce": 1,
  "clientSig": "0x... or 128-hex Ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "password": "<rpc password>",
  "rpcUser": "bitcoin",
  "url": "http://bitcoind.example:8332"
}
```

**Validation:**
- `url` must be `http://` or `https://` and must include a host.
- `rpcUser` and `password` are required.

**Response `data`:** `{ "url": "http://bitcoind.example:8332", "rpcUser": "bitcoin", "passwordSet": true }`

**Errors:** `400` invalid body, URL, or missing user or password; `401` invalid management signature; `500` database error.

**Example:**
```bash
curl -X POST "$MPC_AUTH_URL:$MANAGEMENT_PORT/setBitcoinSecurityRpc" \
  -H "Content-Type: application/json" \
  -d '{"nonce":1,"clientSig":"...","nodeKey":"<128-hex>","password":"<rpc password>","rpcUser":"bitcoin","url":"http://bitcoind.example:8332"}'
```

<a id="post-clearbitcoinsecurityrpc"></a>
#### `POST /clearBitcoinSecurityRpc`

**Auth:** Management key. Sign the body with `clientSig` cleared and HTML escaping disabled. Field order is `nonce`, `clientSig`, `nodeKey`.

Removes the saved RPC address. The local container, if installed, becomes the active source again.

**Request body (ClearBitcoinSecurityRpcPost):** same shape as [`POST /stopBitcoinCore`](#post-stopbitcoincore).

**Response `data`:** `{ "cleared": true }`

**Errors:** `400` invalid body; `401` invalid management signature; `500` database error.

<a id="get-getbitcoinsecurityavailability"></a>
#### `GET /getBitcoinSecurityAvailability`

**Auth:** None. Management port only.

**Query:**

| Name | Required | Notes |
|------|----------|--------|
| `network` | yes | `mainnet`, `testnet`, or `signet`. `main` and `test` are accepted. |
| `keyGenId` | yes | KeyGen request id. This node must be in that key's **KeyList**. |

This node is used when its active Core is caught up for `network`. Otherwise the node asks the other KeyGen members and returns the first that answers caught up. The handler waits up to about 20 seconds. A peer that does not answer is treated as not ready.

**Response `data` when one is ready:**
```json
{
  "available": true,
  "network": "mainnet",
  "providerNodeKey": "<128-hex node key>",
  "providerLabel": "This node",
  "message": ""
}
```

`providerLabel` is `This node` when the provider is this node. For a peer it is a shortened node key.

**Response `data` when none is ready:** HTTP **200**, `code` **0**, `available` **false**, and `message` `No node in this signing group has a Bitcoin Core that is online and caught up. Add Bitcoin Core on a node in the group and wait until it is up to date.`

**Errors:** `400` missing or unknown network, missing `keyGenId`, or unknown KeyGen; `403` this node is not in that KeyList.

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getBitcoinSecurityAvailability?network=mainnet&keyGenId=KeyGen20260111003720999cf104d0f"
```

### Agent LLM config (local filesystem)

Cloud LLM settings for the **node agent** (MCP chat / in-app agent) are stored in a **bind-mounted JSON file** on the host, not in MongoDB. The browser and automation never receive the full API key on read; only the node agent runtime loads the file when calling the model.

| Piece | Value |
|-------|--------|
| **Default host path** | `<compose-project>/agent_llm_config/agent-llm-config.json` (beside **`configs.yaml`**, same layout as **`database_backups/`**) |
| **Container path** | `/app/agent_llm_config/agent-llm-config.json` |
| **Config key** | **`AgentLlmConfigDir`** in **`configs.yaml`** (default **`agent_llm_config`**; relative paths resolve next to **`configs.yaml`**) |
| **Env override** | **`MPC_AUTH_AGENT_LLM_CONFIG_FILE`** (wins over YAML dir resolution) |
| **Docker** | **`./agent_llm_config`** bind-mounted to **`/app/agent_llm_config`** (same pattern as **`database_backups/`**) |
| **Provisioning** | **`process_config.sh`** sets **`AgentLlmConfigDir`**, creates runtime **`./agent_llm_config/`** (gitignored on nodes; seeded from **`agent_llm_config.defaults/`** once per file if missing), including **`Skills/`**, **`trade-desk.yaml`**, **`protocol-trade.yaml`**, **`cron/trade-cron.yaml`**, **`cron/`**, **`cron/runs/`**, **`conversations/`** at runtime), and sets compose env by default; use **`--no-agent-llm-config-path`** or **`PROCESS_CONFIG_SKIP_AGENT_LLM_CONFIG_PATH=1`** to skip |
| **Write** | Atomic temp file + `rename`; file mode **0640**; parent dirs **0755** |
| **Listeners** | **ManagementAPIsPort** (loopback; SSH-tunnel attach) — same route registration as other management APIs |

**Where served:** Management port over loopback / SSH-tunnel attach. **`POST`** routes use **management-key signature** like `POST /postChainDetails`.

<a id="get-agentllmconfigstatus"></a>
#### `GET /agentLlmConfigStatus`

**Auth:** Loopback / SSH-tunnel attach to **ManagementAPIsPort**.

**Response `data`:**
```json
{
  "configured": true,
  "provider": "openai",
  "model": "gpt-4.1",
  "baseUrl": null,
  "apiKeyPresent": true,
  "apiKeyMasked": "…4f2a",
  "updatedAt": "2026-05-19T12:00:00.000000000Z"
}
```

| Field | Notes |
|-------|--------|
| `configured` | `true` when `provider` and `model` are non-empty in the file |
| `provider`, `model`, `baseUrl` | Current non-secret fields (`baseUrl` may be `null`) |
| `apiKey` | **Never** returned in full |
| `apiKeyPresent` | `true` when a non-empty key is stored |
| `apiKeyMasked` | Last four characters only, prefixed with `…` (e.g. `…4f2a`) |
| `updatedAt` | RFC3339Nano timestamp from last write |

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/agentLlmConfigStatus"
```

<a id="post-agentllmconfig"></a>
#### `POST /agentLlmConfig`

**Does not include `apiKey`.** Use **`POST /agentLlmApiKey`** to set or clear the secret.

**Auth:** Management key ([`nonce`, `clientSig`, `nodeKey`](#management-signatures-nodekey)). Sign canonical JSON (see below) with `clientSig` cleared.

**Request body (AgentLlmConfigPost):**
```json
{
  "nonce": 42,
  "clientSig": "0x... or 128-hex Ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "provider": "openai",
  "model": "gpt-4.1",
  "baseUrl": null
}
```

**Canonical signed bytes:** Server verifies signature over exactly:
```json
{"action":"agentLlmConfig","baseUrl":<string|null>,"clientSig":"","model":"<model>","nonce":<int>,"nodeKey":"<128-hex>","provider":"<provider>"}
```
Field order must match (as produced by the Go marshaller / continuumdao-node-app). `baseUrl` is `null` when omitted or empty.

**Behavior:** Read-merge-write `agent-llm-config.json`; updates `provider`, `model`, `baseUrl` only; **preserves** existing `apiKey` unless **`POST /agentLlmApiKey`** runs.

**Response:** `{ "code": 0, "error": "", "data": { ...same shape as GET /agentLlmConfigStatus... } }`

**Errors:** `400` invalid body or nodeKey mismatch; `401` invalid management signature; `500` filesystem error.

<a id="post-agentllmapikey"></a>
#### `POST /agentLlmApiKey`

**Auth:** Management signature (same as **`POST /agentLlmConfig`** — [`nonce`, `clientSig`, `nodeKey`](#management-signatures-nodekey)).

**Request body (AgentLlmApiKeyPost):**
```json
{
  "nonce": 43,
  "clientSig": "0x... or 128-hex Ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "apiKey": "sk-…"
}
```

**Clear key:** Same route with **`"apiKey": ""`** (exact empty string). Whitespace-only values are rejected. There is **no** `DELETE` route.

**Canonical signed bytes:**
```json
{"action":"agentLlmApiKey","apiKey":"<string>","clientSig":"","nonce":<int>,"nodeKey":"<128-hex>"}
```
For clear, `apiKey` in both body and signed JSON is `""`.

**Behavior:** Updates only `apiKey` in the file (merge-write). Agent must not call the LLM until a new key is set after clear.

**Response:** `{ "code": 0, "error": "", "data": { ...status object... } }`

**Example (clear):**
```bash
curl -X POST "$MPC_AUTH_URL:$MANAGEMENT_PORT/agentLlmApiKey" \
  -H "Content-Type: application/json" \
  -d '{"nonce":44,"apiKey":"","clientSig":"...","nodeKey":"<128-hex>"}'
```

### Agent Technocore (local filesystem)

Same storage pattern as the LLM API key: file next to `agent-llm-config.json` (`agent-technocore.json`), masked status, management-signed writes. **Never** store the Ed25519 private key in Variables or paste it into Agent Chat. The node signs room posts (`POST /agentTechnocoreAnnounce`) and detached payloads (`POST /agentTechnocoreSign`) in-process; MCP/SDK tools never receive the private key.

**Where served:** Same attach URL family as LLM config. **`POST`** routes use **management-key signature**.

<a id="get-agenttechnocorestatus"></a>
#### `GET /agentTechnocoreStatus`

**Auth:** Same as **`GET /agentLlmConfigStatus`**.

**Response `data`:**
```json
{
  "did": "did:key:z…",
  "room": "continuum-mpa",
  "posting": false,
  "keyPresent": true,
  "keyMasked": "…4f2a",
  "updatedAt": "2026-09-03T12:00:00.000000000Z"
}
```

`did` / `keyMasked` are omitted when no key is stored. The private key is **never** returned.

<a id="post-agenttechnocoreconfig"></a>
#### `POST /agentTechnocoreConfig`

**Auth:** Management key ([`nonce`, `clientSig`, `nodeKey`](#management-signatures-nodekey)).

**Canonical signed bytes:**
```json
{"action":"agentTechnocoreConfig","clientSig":"","nonce":N,"nodeKey":"<128-hex>","posting":false,"room":"continuum-mpa"}
```

Field order must match Go / continuumdao-node-app. Updates `room` and `posting` only; preserves the stored key.

**Response:** `{ "code": 0, "error": "", "data": { ...same shape as GET /agentTechnocoreStatus... } }`

<a id="post-agenttechnocorekey"></a>
#### `POST /agentTechnocoreKey`

**Auth:** Management signature (same as config).

**Request:** `privateKey` (PEM or hex) to import, `generate: true` to create a new Ed25519 key, or empty `privateKey` with `generate: false` to clear.

**Canonical signed bytes:**
```json
{"action":"agentTechnocoreKey","clientSig":"","generate":false,"nonce":N,"nodeKey":"<128-hex>","privateKey":"..."}
```

**Never** returns the private key. Response status matches GET.

<a id="post-agenttechnocoreannounce"></a>
#### `POST /agentTechnocoreAnnounce`

**Auth:** Management signature.

**Canonical signed bytes** (`room` omitted when empty):
```json
{"action":"agentTechnocoreAnnounce","clientSig":"","nonce":N,"nodeKey":"<128-hex>","text":"..."}
```

When `room` is set, it is included between `nodeKey` and `text`:
```json
{"action":"agentTechnocoreAnnounce","clientSig":"","nonce":N,"nodeKey":"<128-hex>","room":"other-room","text":"..."}
```

**Request:** `text` (required). Optional `room` (`^[A-Za-z0-9._-]{1,128}$`) selects the room for this post only and does not change the saved room in `agent-technocore.json`. Omit `room` to post to the saved room (default `continuum-mpa`).

**Behavior:** Refuses if posting is off or no key is stored. The management signature covers the original `text` (and `room` only when the caller sent one). The node then signs `{room}|{unix-nano nonce}|{swept text}` with the stored Ed25519 key and POSTs to `https://technocore.chat/r/{room}`. Max 4096 characters after sweep.

**Response `data`:** `{ "did", "room", "status", "body" }` (Technocore HTTP status + body). `room` is the room that was posted to, which may differ from the saved room. Private key is never included.

<a id="post-agenttechnocoresign"></a>
#### `POST /agentTechnocoreSign`

**Auth:** Management signature.

**Canonical signed bytes:**
```json
{"action":"agentTechnocoreSign","clientSig":"","nonce":N,"nodeKey":"<128-hex>","payload":"..."}
```

**Request:** `payload` is the exact UTF-8 string to sign (1–4096 characters). It is not trimmed, so the signature matches those bytes.

**Behavior:** Does not POST to technocore.chat. Refuses if posting is off or no key is stored. Refuses a payload that matches a room envelope (`<room>|<nonce>|<text>`, middle segment 1–19 digits) — use **`POST /agentTechnocoreAnnounce`** for those. Returns a base64url (unpadded) Ed25519 signature of the exact payload.

**Response `data`:** `{ "did", "signature" }`. Private key is never included.

### ContinuumDAO forum session (local MongoDB)

Stored in **`LocalForumSession`**, one document per KeyGen address (local node only; not propagated). Web chat and Telegram webhook turns share this row. The continuum MCP server reads it with **`GET /getForumSession`** on the **management port**. Loopback / SSH-tunnel attach is required for GET. Writes accept loopback or a management signature. Forum sign-out deletes the row so a revoked ticket is not reused.

<a id="get-getforumsession"></a>
#### `GET /getForumSession`

**Auth:** Loopback / SSH-tunnel attach.

**Query:** `address` (required). Normalized to lowercase `0x` + 40 hex.

**Response `data`:** `{ "found": false }` or `{ "found": true, "address", "ticket", "username"?, "uid"?, "updatedAt" }`.

<a id="post-setforumsession"></a>
#### `POST /setForumSession`

**Auth:** Loopback, or a management signature over canonical JSON with **`clientSig` cleared**.

**Canonical signed bytes** (optional `uid` / `username` omitted when empty; field order is struct order):
```json
{"nonce":1,"clientSig":"","nodeKey":"<128-hex>","address":"0x…","ticket":"…"}
```

**Request:** `address` (required), `ticket` (required, max 256 characters). Optional `username` (max 16) and `uid`.

**Response `data`:** `{ "ok": true, "address" }`.

<a id="post-clearforumsession"></a>
#### `POST /clearForumSession`

**Auth:** Same as **`POST /setForumSession`**.

**Canonical signed bytes** — include `address`, `ticket`, or both. Empty fields are omitted:
```json
{"nonce":1,"clientSig":"","nodeKey":"<128-hex>","address":"0x…"}
```
```json
{"nonce":1,"clientSig":"","nodeKey":"<128-hex>","ticket":"…"}
```

**Behavior:** Deletes the row for `address` and/or every row whose `ticket` matches. Missing rows are success. `ctm_continuum_dao_forum_sign_out` calls this after the Forum logout so the node copy is gone. The node-app Sign out button does the same.

**Response `data`:** `{ "ok": true }`.

### Railgun wallet on the KeyGen record

The Railgun viewing key, spending shares, shielded balances, and shield-key signature for one KeyGen live on that key’s **`keygenresult`** document, field **`railgun`**. Each node can decrypt only its own viewing key and its own spending share. The viewing key scans balances and cannot spend. The spending key is recoverable only when the KeyGen signing quorum of shares is collected for one agreed spend. A **`KeyGenRailgunUpdate`** message copies the ciphertexts, the shield-key signature, spends, and balance rows to the other nodes. A **`KeyGenRailgunShare`** message carries one share, encrypted to the node that started the spend. The node agent and the Telegram bot call the same continuum-mcp tools (`ctm_railgun_ensure_wallet`, `ctm_railgun_fetch_private_balances`, `ctm_railgun_fee_quote`, `ctm_railgun_list_broadcasters`, `ctm_railgun_list_spends`, `ctm_railgun_private_transfer`, `ctm_railgun_unshield`, `ctm_railgun_agree_spend`, `ctm_railgun_build_shield_multisign`, `ctm_railgun_build_unwrap_multisign`). Those tools sign **`POST /putKeyGenRailgunWallet`**, **`POST /getKeyGenRailgunWallet`**, **`POST /putKeyGenRailgunBalances`**, **`POST /keyGenRailgunPrivateTransferSign`** (private transfer), **`POST /keyGenRailgunUnshieldSign`** (unshield), **`POST /keyGenRailgunSpendAgree`**, and **`POST /keyGenRailgunSpendExecute`**. A shield is **`POST /multiSignRequest`** (management signature), including the shield-key `personal_sign` when `shieldSignature` is not stored yet. The browser dialogue uses the routes below and does not keep a spending key.

The shield key is a `personal_sign` of the text `RAILGUN_SHIELD`. When that sign result is saved, the node writes `shieldSignature` onto the KeyGen (`0x` + `r` + `s` + `v`, with `v` `1b` or `1c`) and broadcasts it with the Railgun record. [`GET /getSignResultById`](#get-getsignresultbyid) for that request returns the same signature and the KeyGen `0zk` address.

<a id="get-getkeygenrailgun"></a>
#### `GET /getKeyGenRailgun`

**Auth:** Loopback / SSH-tunnel attach.

**Query:** `id` (KeyGen request id).

**Response `data`:** `{ "walletConfigured", "railgunAddress", "shieldSignature", "quorum", "chains", "spends", "updatedAt" }`. `railgunAddress` is the `0zk` address. `shieldSignature` is the stored shield key (`0x` + `r` + `s` + `v`). It is an empty string until the shield-key `personal_sign` has been saved. If the field is empty, this GET looks up that sign result, stores the signature, and broadcasts it. Each chain is `{ "chainId", "scanStatus", "balances", "notes", "updatedAt" }`. A balance is `{ "tokenAddress", "spendable", "pending", "symbol"? }` with amounts as decimal integer strings (wei). A spend is `{ "spendId", "originator", "kind", "chainId", "tokenAddress", "amountWei", "recipientAddress", "memoText"?, "Purpose"?, "Thoughts"?, "approvals", "status", "txHash"? }`. A completed private transfer or unshield has `status` `executed` and `txHash`. A spend saved earlier as `submitted` is returned as `executed`. `Purpose` is a node-key map. The originator’s entry is the purpose text, including an empty string. `Thoughts` is a node-key map of comments from accept and reject, the same shape as a normal sign request. Viewing keys and spending shares are not included. `GET /getKeyGenResultById` also omits them.

<a id="post-keygenrailgunensure"></a>
#### `POST /keyGenRailgunEnsure`

**Auth:** Loopback / SSH-tunnel attach.

**Request:** `{ "keyGenId", "chainId"? }`.

**Behavior:** Asks continuum-mcp to create the Railgun wallet when this KeyGen does not have one. Creation requires a signing quorum of at least 2. The spending key is split into one share per KeyGen node and only the viewing key is stored for scans. The response never includes a mnemonic or a spending key. Later calls return the existing `railgunAddress`.

**Response `data`:** `{ "railgunAddress", "created" }`.

<a id="post-keygenrailgunscan"></a>
#### `POST /keyGenRailgunScan`

**Auth:** Loopback / SSH-tunnel attach.

**Request:** `{ "keyGenId", "chainId" }`.

**Behavior:** continuum-mcp loads this node's viewing key, scans that chain through the node RPC gateway, and writes `scanStatus`, balances, and notes onto the KeyGen record. The viewing key cannot spend.

**Response `data`:** `{ "railgunAddress", "walletConfigured", "chainId", "scanned", "scanStatus", "balances", "notes" }`.

<a id="post-keygenrailgunprivatetransfersign"></a>
#### `POST /keyGenRailgunPrivateTransferSign`

**Auth:** Management signature (**Ed25519** or **EIP-191**). A read JWT is not accepted. The signature covers the JSON body with `clientSig` cleared. Omit empty `memoText` and `purpose`; the server omits those empty fields when it checks the signature.

**Request:** `{ "nonce", "clientSig", "nodeKey", "keyGenId", "chainId", "tokenAddress", "amountWei", "recipientAddress", "memoText"?, "purpose"? }`. `recipientAddress` is a `0zk` address. `amountWei` is a positive decimal integer string. `chainId` is the chain of that token contract. `purpose` is optional text, max 256 characters. It is stored as `Purpose[originator node key]` and shown on Join, Execute, and History. When a private memo is set, send the same text as `memoText`. The server assigns `spendId`.

**Behavior:** Records a pending private transfer on the KeyGen and counts this node's approval. It does not build a proof. Other nodes accept with [`POST /keyGenRailgunSpendAgree`](#post-keygenrailgunspendagree). The node-app dialog and `ctm_railgun_private_transfer` both call this route. `POST /keyGenRailgunPrivateTransfer` and `POST /keyGenRailgunSpendPropose` are not routes. The dialog closes once the signature is accepted. Shield and unshield close that dialog after their own submit succeeds.

**Response `data`:** `{ "status", "spendId", "approvals", "quorum", "txHash"? }`.

<a id="post-keygenrailgununshieldsign"></a>
#### `POST /keyGenRailgunUnshieldSign`

**Auth:** Management signature (**Ed25519** or **EIP-191**). A read JWT is not accepted. The signature covers the JSON body with `clientSig` cleared. Omit an empty `purpose`; the server omits that empty field when it checks the signature.

**Request:** `{ "nonce", "clientSig", "nodeKey", "keyGenId", "chainId", "tokenAddress", "amountWei", "recipientAddress", "purpose"? }`. `recipientAddress` is a public Ethereum address. `amountWei` is a positive decimal integer string. `purpose` is optional text, max 256 characters, stored as `Purpose[originator node key]`. The server assigns `spendId`. `POST /keyGenRailgunUnshield` is not a route.

**Behavior:** Records a pending unshield on the KeyGen and counts this node's approval. It does not build a proof. Other nodes accept with [`POST /keyGenRailgunSpendAgree`](#post-keygenrailgunspendagree). The node-app dialog and `ctm_railgun_unshield` both call this route. The dialog closes once the signature is accepted. When the tool omits `recipientAddress`, it signs the KeyGen Ethereum address.

**Response `data`:** `{ "status", "spendId", "approvals", "quorum", "txHash"? }`.

<a id="post-keygenrailgunfeequote"></a>
#### `POST /keyGenRailgunFeeQuote`

**Auth:** Loopback / SSH-tunnel attach.

**Request:** `{ "keyGenId", "chainId", "tokenAddress", "amountWei", "kind", "recipientAddress"?, "memoText"? }`. `kind` is `shield`, `transfer`, or `unshield`. `amountWei` is a decimal integer string and may be `0`.

**Behavior:** Reads the live Railgun `shieldFee` or `unshieldFee` basis points. A private transfer has no protocol fee. For `transfer` and `unshield`, the node also estimates the broadcaster token fee from the KeyGen viewing key. That fee is extra and does not reduce the amount the recipient receives. The quote does not submit a transaction.

**Response `data`:** `{ "kind", "amountWei", "protocolFeeBasisPoints", "protocolFeeWei", "receivedWei", "broadcasterFeeWei", "broadcasterTokenAddress", "totalDebitWei", "broadcasterError"? }`. `broadcasterError` is set when the broadcaster fee cannot be estimated; the protocol numbers are still returned. The broadcaster fee uses the cheapest advertisement whose fee ratio is at least 1:1.

<a id="post-keygenrailgunbroadcasters"></a>
#### `POST /keyGenRailgunBroadcasters`

**Auth:** Loopback / SSH-tunnel attach.

**Request:** `{ "keyGenId", "spendId" }`.

**Behavior:** Reads the pending private transfer or unshield and asks the Railgun broadcaster network which advertisements accept that token. Each row has `feesId`, `railgunAddress`, `feeWei` (estimated from a standard gas limit), `ratio` (`"1.05"` means 1.05:1), `coversGas`, `reliability`, `expiration`, and `tokenDecimals`. Rows that cover gas come first, cheapest first. A ratio under 1:1 is a discount the broadcaster may refuse. The list does not submit a transaction. Execute passes the chosen `feesId` and `railgunAddress`.

**Response `data`:** `{ "broadcasters": [ { "feesId", "railgunAddress", "feeWei", "ratio", "coversGas", "reliability", "expiration", "tokenDecimals" } ] }`. `ratio` is null when the token price is unavailable.

<a id="post-keygenrailgunspendagree"></a>
#### `POST /keyGenRailgunSpendAgree`

**Auth:** Management signature (**Ed25519** or **EIP-191**). A read JWT is not accepted. The signature covers `{ "nonce", "clientSig": "", "nodeKey", "keyGenId", "spendId", "thoughts"? }`. Omit an empty `thoughts`.

**Request:** `{ "nonce", "clientSig", "nodeKey", "keyGenId", "spendId", "thoughts"? }`. `thoughts` is optional text, max 256 characters. It is stored as `Thoughts[this node key]` on accept. [`POST /keyGenRailgunSpendReject`](#post-keygenrailgunspendreject) accepts the same field and stores it on reject.

**Behavior:** This node releases its spending share for that pending spend. The share is encrypted to the node that started the spend. The HTTP response does not contain the share.

**Response `data`:** `{ "status", "spendId", "approvals", "quorum", "txHash"? }`.

<a id="post-keygenrailgunspendreject"></a>
#### `POST /keyGenRailgunSpendReject`

**Auth:** Management signature (**Ed25519** or **EIP-191**). A read JWT is not accepted. Same signed fields as [`POST /keyGenRailgunSpendAgree`](#post-keygenrailgunspendagree).

**Request:** `{ "nonce", "clientSig", "nodeKey", "keyGenId", "spendId", "thoughts"? }`. `thoughts` is stored as `Thoughts[this node key]`.

**Behavior:** Marks the spend `rejected`. A rejected spend cannot be agreed or executed.

<a id="post-keygenrailgunspendexecute"></a>
#### `POST /keyGenRailgunSpendExecute`

**Auth:** Management signature (**Ed25519** or **EIP-191**). A read JWT is not accepted. The signature covers `{ "nonce", "clientSig": "", "nodeKey", "broadcasterAddress"?, "broadcasterFeesId"?, "keyGenId", "spendId" }`. Omit an empty broadcaster field.

**Request:** `{ "nonce", "clientSig", "nodeKey", "keyGenId", "spendId", "broadcasterAddress"?, "broadcasterFeesId"? }`. Both broadcaster fields come from [`POST /keyGenRailgunBroadcasters`](#post-keygenrailgunbroadcasters).

**Behavior:** The originator builds the Railgun proof for the chosen broadcaster and submits it. When those fields are omitted, the node uses the cheapest broadcaster whose fee ratio is at least 1:1. A fee advertisement expires while the spending wallet syncs. The node then uses that broadcaster's current advertisement, or the next covering ratio when that broadcaster is gone. If a broadcaster refuses because the gas cost is too high, the node proves the next covering ratio, up to three broadcasters. `status` becomes `executing`, then `executed` with `txHash`, or `failed` and can be retried. Other nodes do not call this route.

<a id="post-keygenrailgunspendshelve"></a>
#### `POST /keyGenRailgunSpendShelve`

**Auth:** Management signature (**Ed25519** or **EIP-191**). A read JWT is not accepted. Same signed fields as execute.

**Request:** `{ "nonce", "clientSig", "nodeKey", "keyGenId", "spendId" }`.

**Behavior:** The originator marks the spend `shelved`. A shelved spend is not agreed or executed. Other nodes do not call this route.

**Errors for these routes:** Ensure, scan, fee quote, and the broadcaster list return **401** `read JWT required` when the caller is not loopback. Private transfer, unshield, agree, reject, execute, and shelve return **401** when the management signature is missing or does not match the body. **400** when `keyGenId` is missing, the KeyGen quorum is below 2, or this node has no share. **502** when continuum-mcp is unreachable or returns an error (no wallet on the KeyGen, no RPC gateway, no broadcaster).

### Agent environment variables (local MongoDB)

Stored in the base MongoDB database collection **`LocalAgentEnvironmentVariables`** (local node only; not propagated). Used to inject environment variables into the **continuum-mcp** Docker service.

<a id="get-listenvironmentvariables"></a>
#### `GET /listEnvironmentVariables`

**Auth:** None on management port (same class as **`GET /getChainDetails`**).

**Response data:**
```json
{ "variables": [ { "name": "MY_API_KEY", "value": "…", "updatedAt": "…" } ] }
```

<a id="get-getenvironmentvariable"></a>
#### `GET /getEnvironmentVariable`

**Query:** `name` (required). Normalized to uppercase server-side.

**Response data:** `{ "name": "MY_API_KEY", "value": "…", "updatedAt": "…" }` or **`404`** if not found.

<a id="post-addenvironmentvariable"></a>
#### `POST /addEnvironmentVariable`

**Auth:** Management signature ([`nonce`, `clientSig`, `nodeKey`](#management-signatures-nodekey)) over JSON with **`clientSig` cleared** before verify (same as **`POST /addKnownAddress`**).

**Request body:**
```json
{ "nonce": 45, "clientSig": "…", "nodeKey": "<128-hex>", "name": "my_api_key", "value": "secret" }
```

**Name rules:** Trimmed and uppercased; must match `^[A-Z][A-Z0-9_]*$` (max 128 chars). **Value:** any string (max 8192 chars).

**Behavior:** Upsert by `name`.

<a id="post-removeenvironmentvariable"></a>
#### `POST /removeEnvironmentVariable`

**Auth:** Management signature (same as add).

**Request body:** `{ "nonce", "clientSig", "nodeKey", "name" }`

**Response:** `{ "code": 0, "data": "Environment variable removed" }` or **`404`** if not found.

### Agent user artefacts (`user_folder`)

| | |
|--|--|
| **Default host path** | `<compose-project>/user_folder/` (beside **`configs.yaml`**, same layout as **`agent_llm_config/`**) |
| **Container path** | `/app/user_folder` |
| **Docker** | **`./user_folder`** bind-mounted to **`/app/user_folder`**; env **`MPC_AUTH_USER_FOLDER=/app/user_folder`** |
| **Provisioning** | **`process_config.sh`** creates **`./user_folder/`** on provision |

STDIO MCP servers with **`useUserFolder`: true** (default **foundry**) run with **`HOME`** set to **`MPC_AUTH_USER_FOLDER`** so tools persist files on the host (e.g. Foundry MCP workspace at **`user_folder/.mcp-foundry-workspace/`** on the VPS). The **foundry** MCP package expects Foundry at **`$HOME/.foundry/bin/`**; mpc-auth symlinks the image’s **`/usr/local/bin/{forge,cast,anvil}`** into **`user_folder/.foundry/bin/`** before connect (the image tools alone are not enough when **`HOME`** is redirected).

Seeded layout (created on first native-tool / API use): **`skills/`** (workspace skills as `<name>/SKILL.md`), **`scripts/`** (+ `README.md` index), **`plans/`**, **`data/`** (`offloads/`, `artifacts/`, `vpn/`), **`memory/`**, chain roots **`evm/`** (Foundry: `src/`, `lib/`, `out/`, `broadcast/`), **`solana/`**, **`near/`**, **`stellar/`**, **`ton/`**, **`sui/`** (+ index `README.md` at `user_folder/` root). Operator catalog skills remain under **`agent_llm_config/Skills/`** (not this tree). Continuum MCP VPN download tools write under **`data/vpn/`**.

#### Workspace file management APIs

Paths are jailed to **`MPC_AUTH_USER_FOLDER`**. **Read** routes (`GET`) require no management signature (same class as **`GET /listEnvironmentVariables`**). **Write** routes require **`VerifyMgtKeySig`** ([`nonce`, `clientSig`, `nodeKey`](#management-signatures-nodekey) with **`clientSig` cleared** in canonical JSON before verify).

**Path rules:** **Loose files at `user_folder/` root are rejected** for writes — paths must be under an allowed subtree (`skills/`, `scripts/`, `plans/`, `data/`, `memory/`, `evm/`, `solana/`, `near/`, `stellar/`, `ton/`, `sui/`, `.foundry/`, `.svm/`, `.mcp-foundry-workspace/`). Protected exact paths include layout directory entries and their index READMEs (e.g. **`evm/`**, **`evm/README.md`**, **`skills/`**, root **`README.md`**). Protected prefixes (delete/write blocked): **`.foundry/bin`**, **`.mcp-runtime`**. Native tools **`agent_write_file`** / **`agent_edit_file`** enforce the same rules; non-read-only **`agent_bash`** requires **`cwd`** under an allowed subtree (not root).

**Size limits:** Read and write content is capped at **512 000 bytes** (`agentNativeMaxReadWriteBytes`). **`GET /listUserFolder`** returns at most **500** entries per directory. Oversized reads are **truncated** (not rejected).

**Continuum MCP (deferred group `agent_workspace`):** **`list_user_folder`**, **`get_user_folder_file`**, **`write_user_folder_file`** wrap the three primary routes below. Activate via **`activate_tool_group({ groupId: "agent_workspace" })`**.

Node app: AI Agent → **Workspace** tab (not Skills).

<a id="get-listuserfolder"></a>
#### `GET /listUserFolder`

**Purpose:** List entries in a directory under **`user_folder/`**.

**Auth:** Read-only; no management signature.

**Query:** **`path`** (optional) — relative path under **`user_folder`**; default **`.`** (workspace root).

**Success `data`:** `{ "path", "entries": [ { "name", "type": "file"|"dir", "size", "mtime"?, "sizeTruncated"? } ], "root": "user_folder" }`. For directories, **`size`** is the sum of regular files in the subtree (may set **`sizeTruncated: true`** when the walk exceeds 50 000 files).

**Errors:** **`400`** for path escape or invalid path.

<a id="get-getuserfolderfile"></a>
#### `GET /getUserFolderFile`

**Purpose:** Read (download) a **text** file from **`user_folder/`**.

**Auth:** Read-only; no management signature.

**Query:** **`path`** (required) — relative file path (e.g. **`data/backups/myfile.json`**, **`evm/src/Counter.sol`**).

**Success `data`:** `{ "path", "content" (UTF-8 string), "size" }`. Content longer than **512 000 bytes** is **truncated** to that cap.

**Errors:** **`400`** if **`path`** is missing or invalid; **`404`** if the file does not exist.

<a id="post-writeuserfolderfile"></a>
#### `POST /writeUserFolderFile`

**Purpose:** Create or overwrite a file (upload text content).

**Auth:** Management signature.

**Body:** management-signed JSON (**`WriteUserFolderFilePost`**): **`nonce`**, **`clientSig`**, **`nodeKey`**, **`path`**, **`content`**. **`path`** must be under an allowed write subtree (not root, not protected). **`content`** max **512 000 bytes**.

**Success `data`:** `{ "path", "size" }`.

**Errors:** **`400`** path/content validation (including protected paths and plan-mode workspace lock); **`401`** signature failure; **`409`** when plan workspace is locked for the path.

<a id="post-mkdiruserfolder"></a>
#### `POST /mkdirUserFolder`

**Purpose:** Create a directory (including parents via **`MkdirAll`**).

**Auth:** Management signature.

**Body:** management-signed JSON (**`MkdirUserFolderPost`**): **`nonce`**, **`clientSig`**, **`nodeKey`**, **`path`**.

**Success `data`:** `{ "path" }`.

**Errors:** **`400`** path validation; **`401`** signature failure.

<a id="post-deleteuserfolderpath"></a>
#### `POST /deleteUserFolderPath`

**Purpose:** Delete a file or directory.

**Auth:** Management signature.

**Body:** management-signed JSON (**`DeleteUserFolderPathPost`**): **`nonce`**, **`clientSig`**, **`nodeKey`**, **`path`**, optional **`recursive`** (boolean; required to delete a non-empty directory).

**Success `data`:** `{ "path", "deleted": true }`.

**Errors:** **`400`** if path is protected, is workspace root, or directory is non-empty without **`recursive`**; **`401`** signature failure; **`404`** if path missing.

| Endpoint | Auth | Role |
|----------|------|------|
| **`GET /listUserFolder?path=`** | read | List entries (`name`, `type`, `size`, `mtime`) |
| **`GET /getUserFolderFile?path=`** | read | Read file (size-capped) |
| **`POST /writeUserFolderFile`** | mgt sig | Create/overwrite file (`path`, `content`) |
| **`POST /mkdirUserFolder`** | mgt sig | Create directory (`path`) |
| **`POST /deleteUserFolderPath`** | mgt sig | Delete file/dir (`path`, optional `recursive`) |

### Agent MCP servers (node database + repository catalog)

| Storage | Purpose |
|---------|---------|
| **MongoDB `LocalAgentMcpServers`** | **Active** MCP server definitions on this node (included in database backups). Builtin **continuum** is seeded on first use; custom and catalog-activated servers are removable. |
| **`agent_llm_config.defaults/MCP_servers.json`** | **Repository catalog** of optional MCP templates (updated on `git pull` of mpc-config). Not active until the operator adds via UI or **`POST /addMcpServerFromCatalog`**. |
| **`agent_llm_config/MCP_default_servers.json`** | Legacy bootstrap file for **continuum**, **coinmarketcap-public**, and **coinbase-public** (seeded once by **`process_config.sh`**); used when mpc-auth first migrates/seeds the database. |

Each active server entry: `id`, `displayName`, optional **`kind`** (`search-engine` or `research-data` — catalog metadata so mpc-auth classifies the server without a binary rebuild), optional **`searchTags`** (host catalog search aliases; `id` and `displayName` are always indexed), optional **`setupUrl`** (catalog/UI only — setup documentation link for the **Name** column in the node app; not used at MCP connect time), **`initialLoad`** (connect at chat startup so tools are available in a new agent window), **`aiReady`** (include id in plan-mode orchestration prompts for `mpc-orchestrate` manifests; **continuum** is always ai-ready), optional `apiKey` (HTTP auth, stored in database; redacted in list responses), optional `apiKeyEnvVar` (HTTP auth loaded from agent environment variables), optional **`apiKeyHeader`** (HTTP header name when using `apiKeyEnvVar`; default Bearer), optional `envVars` (STDIO: inject named variables into the child process), optional **`useUserFolder`** (STDIO: set **`HOME`** to **`/app/user_folder`** for persistent artefacts), optional **`runtime`** (STDIO: install/check before connect or on add/activate). Adding a catalog MCP is an **mpc-config** change (`MCP_servers.json`); do not add per-server names to mpc-auth.

**`runtime` object (optional):**

| Field | Purpose |
|-------|---------|
| **`uvToolPackage`** | PyPI package installed at runtime via `uv tool install` (can take several minutes on first use). Marker under **`user_folder/.mcp-runtime/<id>/`**. |
| **`uvPython`** | Python version for uv (default `3.13`). |
| **`requireCommands`** | Commands that must exist on `PATH` before connect (e.g. `forge`, `npx`). Image must still provide heavy binaries (Foundry, Node); only **uv-installed** tools are fetched from JSON. |

The mpc-auth image ships **uv**, **Node**, **Foundry**, and **Heimdall** as platform tools; per-server PyPI installs are driven by JSON when a server is **added** or **loaded**.

**HTTP** (`transport`: `http`, default): `url` — Streamable HTTP MCP endpoint; empty `url` on default **continuum** uses compose **continuum-mcp** URL (`/mcp`). Auth: inline `apiKey` and/or `apiKeyEnvVar` (set the value via **`POST /addEnvironmentVariable`**). Catalog **coinmarketcap-public** (same **continuum-mcp** image, path **`/mcp/cmc-public`**): `http://continuum-mcp:8446/mcp/cmc-public`; wraps the [CoinMarketCap Keyless Public API](https://pro.coinmarketcap.com/api/documentation/pro-api-reference/keyless-public-api) (`get_kline_candles`, `get_global_metrics_latest`, `get_fear_and_greed_latest`, `get_fear_and_greed_historical`, `get_cmc100_latest`, `get_altcoin_season_index_latest`, `search_dex_tokens`, `get_dex_token`, `get_dex_token_pools`, `get_dex_pair_quotes`, `get_simple_price`, `get_crypto_quotes_latest`, `get_crypto_ohlcv_historical`); keyless tools need no API key; Pro OHLCV needs **`COINMARKETCAP_API_KEY`** on continuum-mcp; also seeded in **`MCP_default_servers.json`** with **`initialLoad`**: false — load via **`agent_load_mcp_server`** when needed (e.g. chart OHLCV). Catalog **coinbase-public** (same **continuum-mcp** image, path **`/mcp/coinbase-public`**): `http://continuum-mcp:8446/mcp/coinbase-public`; Coinbase Advanced Trade public market data (`get_product_candles`, `list_products`, `search_products`, `get_product_ticker`, `get_product_book`); keyless by default; optional Variables **`COINBASE_CDP_API_KEY_NAME`** + **`COINBASE_CDP_API_PRIVATE_KEY`** (ECDSA PEM) unlock authenticated brokerage routes without blocking public tools; seeded in **`MCP_default_servers.json`** with **`initialLoad`**: false. Catalog **vpn** (same **continuum-mcp** image, path **`/mcp/vpn`**): `http://continuum-mcp:8446/mcp/vpn`; admin WireGuard + peer egress MCP tools (`get_vpn_status`, `set_vpn_enabled`, `download_vpn_admin_client_config`, egress sharing/revoke/download); no API key; defaults **`initialLoad`**: false and **`aiReady`**: false. Catalog **technical-indicators** (path **`/mcp/ta`**): `http://continuum-mcp:8446/mcp/ta`; wraps [fast-technical-indicators](https://www.npmjs.com/package/fast-technical-indicators) (`list_technical_indicators`, `calculate_technical_indicator`); no API key; defaults **`initialLoad`**: false and **`aiReady`**: false (opt in via Node → AI Agent → MCP servers). Default **etherscan** ([official Etherscan MCP](https://docs.etherscan.io/build-with-ai/mcp)) uses `https://mcp.etherscan.io/mcp` with `apiKeyEnvVar`: `ETHERSCAN_API_KEY` (default Authorization Bearer; [create API key](https://docs.etherscan.io/set-up-your-api-key)). This is the only official Etherscan data MCP — marketplace or stdio listings that call themselves “Etherscan MCP” are unofficial and unaffiliated. Streamable HTTP; pass `chainid` per call (one key covers 60+ chains). 20 read-only tools: `get_native_balance`, `get_token_balances`, `get_transactions`, `get_internal_transactions`, `get_transaction_by_hash`, `get_transaction_receipt`, `get_transaction_status`, `get_transaction_receipt_status`, `get_token_transfers`, `get_token_info`, `get_token_top_holders`, `get_contract_source`, `get_contract_abi`, `get_contract_creation`, `get_logs`, `get_address_labels` (Pro), `get_funded_by`, `get_supported_chains`, `get_gas_oracle`, `get_block_by_timestamp`. Each tool call consumes Etherscan API quota. Do not confuse with the [Docs MCP](https://docs.etherscan.io/build-with-ai/docs-mcp) at `https://docs.etherscan.io/mcp` (no-key documentation search only). Default **blockscout** ([official Blockscout MCP](https://mcp.blockscout.com/)) uses `https://mcp.blockscout.com/mcp` with `apiKeyEnvVar`: `BLOCKSCOUT_PRO_API_KEY` and `apiKeyHeader`: `Blockscout-MCP-Pro-Api-Key` ([PRO API key](https://dev.blockscout.com); free tier, no card). Multi-chain Blockscout PRO gateway — use `get_chains_list` to resolve eligible chains; prefer over Etherscan MCP for `*.blockscout.com` explorers. Default **dune** ([Dune MCP](https://docs.dune.com/api-reference/agents/mcp)) uses `https://api.dune.com/mcp/v1` with `apiKeyEnvVar`: `DUNE_API_KEY` and `apiKeyHeader`: `x-dune-api-key` (API key from [dune.com/settings/api](https://dune.com/settings/api)). Default **gdelt-cloud** ([GDELT Cloud MCP](https://gdeltcloud.com/product/mcp), [quickstart](https://docs.gdeltcloud.com/mcp/quickstart)) uses `https://gdelt-cloud-mcp.fastmcp.app/mcp` with `apiKeyEnvVar`: `GDELT_API_KEY` (default Authorization Bearer; key `gdelt_sk_…` from [gdeltcloud.com/api-keys](https://gdeltcloud.com/api-keys)). Progressive discovery wrappers (`gdelt_cloud_tool_list` / `gdelt_cloud_tool_get` / `gdelt_cloud_tool_call`) plus Energy Data, macro finance, prediction markets, and web research. Requires a GDELT Cloud plan with API/MCP access. Catalog **business-latest** (same **continuum-mcp** image, path **`/mcp/business-latest`**): `http://continuum-mcp:8446/mcp/business-latest`; free RSS (BBC Business, CNBC Business, MarketWatch, Forbes Business, Reuters World via Google News, RT Business); tools `list_business_sources`, `get_business_latest`, `search_business_latest`; no API key; defaults **`initialLoad`**: false. Catalog **world-affairs** (same **continuum-mcp** image, path **`/mcp/world-affairs`**): `http://continuum-mcp:8446/mcp/world-affairs`; free RSS (BBC World, Al Jazeera, The Guardian World, DW, France 24, NPR, CNN World, RT News); tools `list_world_affairs_sources`, `get_world_affairs_latest`, `search_world_affairs_latest`; Guardian / NPR / CNN / RT carry `biasNote`; no API key; defaults **`initialLoad`**: false. Catalog **crypto-latest** (same **continuum-mcp** image, path **`/mcp/crypto-latest`**): `http://continuum-mcp:8446/mcp/crypto-latest`; free RSS (CoinDesk, The Block, Cointelegraph, Decrypt, Blockworks, The Defiant, Bitcoin Magazine, Crypto Potato, CryptoSlate, Good Morning Crypto, OpenZeppelin); tools `list_crypto_sources`, `get_crypto_latest`, `search_crypto_latest`; no API key; defaults **`initialLoad`**: false. Not CryptoPanic. Add more feeds in continuum-node-sdk `src/core/crypto-latest/sources.ts`. Catalog **crypto-security** (same **continuum-mcp** image, path **`/mcp/crypto-security`**): `http://continuum-mcp:8446/mcp/crypto-security`; free security RSS (QuillAudits, SlowMist, Immunefi, BlockSec, CertiK, Rekt, Trail of Bits); tools `list_crypto_security_sources`, `get_crypto_security_latest`, `search_crypto_security`; no API key; defaults **`initialLoad`**: false. Catalog **coin-bureau-newsletters** (same **continuum-mcp** image, path **`/mcp/coin-bureau-newsletters`**): `http://continuum-mcp:8446/mcp/coin-bureau-newsletters`; Coin Bureau weekly newsletter archive (no public RSS — archive HTML + `server-sitemap-newsletters.xml`); tools `get_coin_bureau_latest`, `search_coin_bureau_newsletters`; no API key; defaults **`initialLoad`**: false. Catalog **crypto-banter-newsletters** (same **continuum-mcp** image, path **`/mcp/crypto-banter-newsletters`**): `http://continuum-mcp:8446/mcp/crypto-banter-newsletters`; Crypto Banter Substack RSS (The Insider, Good Morning Crypto, The Daily Candle); tools `list_crypto_banter_sources`, `get_crypto_banter_latest`, `search_crypto_banter_newsletters`; no API key; defaults **`initialLoad`**: false. Catalog **arkham-intel** (path **`/mcp/arkham-intel`**): `http://continuum-mcp:8446/mcp/arkham-intel`; wraps the official [Arkham Intel API](https://arkm.com/api/docs) at `https://api.arkm.com` (no hosted Arkham MCP); tools `list_arkham_api_paths`, `arkham_api_request`; Variable **`ARKHAM_API_KEY`** (`apiKeyEnvVar`), header **`API-Key`**; request access at [arkm.com/api](https://arkm.com/api); defaults **`initialLoad`**: false. Default **exa** ([Exa MCP](https://exa.ai/docs/reference/exa-mcp), [Search API](https://exa.ai/docs/reference/search)) uses `https://mcp.exa.ai/mcp` with no API key (hosted free-plan rate limits). Do **not** embed `?exaApiKey=` in the catalog URL. For higher limits, set Variable **`EXA_API_KEY`** and `apiKeyHeader`: `x-api-key` on the active server (`apiKeyEnvVar` is omitted from the catalog so load is not blocked when unset). Tools `web_search_exa` and `web_fetch_exa`. After it is AI Ready, set **`AGENT_DEFAULT_SEARCH_MCP=exa`** for default search. Default **tavily** ([Tavily](https://www.tavily.com/), [MCP docs](https://docs.tavily.com/documentation/mcp)) uses `https://mcp.tavily.com/mcp` with `apiKeyEnvVar`: `TAVILY_API_KEY` (default Authorization Bearer; [get API key](https://www.tavily.com/)); do **not** embed `?tavilyApiKey=` in the catalog URL. Tools `tavily-search`, `tavily-extract`, `tavily-map`, `tavily-crawl`. After it is AI Ready, set **`AGENT_DEFAULT_SEARCH_MCP=tavily`** for default search. Default **kagi** ([official Kagi MCP](https://github.com/kagisearch/kagimcp), [API](https://help.kagi.com/kagi/api/overview.html)) uses `https://mcp.kagi.com/mcp` with `apiKeyEnvVar`: `KAGI_API_KEY` (default Authorization Bearer; [get API key](https://kagi.com/api/keys)). API usage is billed separately from a Kagi subscription. Tools `kagi_search_fetch` and `kagi_extract`. After it is AI Ready, set **`AGENT_DEFAULT_SEARCH_MCP=kagi`** for default search. Default **serpapi** ([official SerpApi MCP](https://serpapi.com/integrations/mcp), [GitHub](https://github.com/serpapi/serpapi-mcp)) uses `https://mcp.serpapi.com/mcp` with `apiKeyEnvVar`: `SERPAPI_API_KEY` (default Authorization Bearer; [get API key](https://serpapi.com/manage-api-key)); do **not** embed the key in the catalog URL. Tools `search` (Google / Bing / Yahoo / DuckDuckGo / YouTube / eBay / …). After it is AI Ready, set **`AGENT_DEFAULT_SEARCH_MCP=serpapi`** for default search. Default **perplexity** ([official Perplexity MCP](https://docs.perplexity.ai/docs/getting-started/integrations/mcp-server), [GitHub](https://github.com/perplexityai/modelcontextprotocol)) uses `https://api.perplexity.ai/mcp` with `apiKeyEnvVar`: `PERPLEXITY_API_KEY` (default Authorization Bearer; [get API key](https://console.perplexity.ai)). A Perplexity Pro subscription is not this key. Tools `perplexity_search`, `perplexity_ask`, `perplexity_research`, `perplexity_reason`. After it is AI Ready, set **`AGENT_DEFAULT_SEARCH_MCP=perplexity`** for default search. Default **coingecko** ([public MCP](https://mcp.api.coingecko.com/)) uses `https://mcp.api.coingecko.com/mcp` with no API key (shared rate limits). Default **coingecko-pro** ([Pro MCP](https://mcp.pro-api.coingecko.com/)) uses `https://mcp.pro-api.coingecko.com/mcp` with `apiKeyEnvVar`: `COINGECKO_API_KEY` and `apiKeyHeader`: `x-cg-pro-api-key` ([CoinGecko Pro auth](https://docs.coingecko.com/reference/authentication)). Default **equibles** ([Equibles hosted MCP](https://equibles.com/mcp), [open-source stack](https://github.com/daniel3303/Equibles)) uses `https://mcp.equibles.com/mcp` with `apiKeyEnvVar`: `EQUIBLES_API_KEY` (omit `apiKeyHeader` — default Bearer). Create an `eq_…` key at [equibles.com/dashboard/apikeys](https://equibles.com/dashboard/apikeys); free tier is 100 requests/day shared with the REST API (no card). Do **not** embed `?api_key=` in the catalog URL. `GetStockPrices` returns daily OHLCV (markdown table or `{ date, open, high, low, close, volume }` rows); `GetLatestPrices` is a latest-close snapshot. Default **financial-modeling-prep** ([official FMP MCP](https://site.financialmodelingprep.com/developer/docs/mcp-server)) uses `https://financialmodelingprep.com/mcp` with `apiKeyEnvVar`: `FMP_API_KEY` and `apiKeyHeader`: `apikey` ([get API key](https://site.financialmodelingprep.com/register)); do **not** embed `?apikey=` in the catalog URL (mpc-auth HTTP auth is header/Bearer-only). FMP historical / chart tools return `{ date, open, high, low, close, volume }` rows (envelopes `{ symbol, historical }` or `{ data: […] }`); continuum-node-sdk maps `date` to chart time. Default **coinmarketcap** ([CMC MCP](https://coinmarketcap.com/api/documentation/ai-agent-hub/mcp)) uses `https://mcp.coinmarketcap.com/mcp` with `apiKeyEnvVar`: `COINMARKETCAP_API_KEY` and `apiKeyHeader`: `X-CMC-MCP-API-KEY` ([get API key](https://pro.coinmarketcap.com/login)); 12 tools (quotes, TA, news, global metrics, narratives, on-chain metrics). Default **altfins** ([altFINS MCP](https://altfins.com/crypto-market-and-analytical-data-api/documentation/mcp-server)) uses `https://mcp.altfins.com/mcp` with `apiKeyEnvVar`: `ALTFINS_API_KEY` and `apiKeyHeader`: `X-Api-Key` ([create API key](https://altfins.com/crypto-market-and-analytical-data-api/documentation/how-to-create-an-altfins-api-key)). Default **coinglass** ([official CoinGlass MCP](https://docs.coinglass.com/reference/mcp-service), beta) uses `https://api-mcp.coinglass.com/mcp` with `apiKeyEnvVar`: `COINGLASS_API_KEY` and `apiKeyHeader`: `CG-API-KEY` ([API key](https://www.coinglass.com/account)). Same Variable as catalog **etf-flow**. Do **not** use default Bearer — the hosted server looks for **`CG-API-KEY`**. 30+ tools (funding, open interest, liquidations, order book, sentiment, ETF including `get_bitcoin_etf_flow_history`). MCP calls consume the CoinGlass API quota. Prefer this official HTTP row over community CoinGlass stdio wrappers (not in the catalog). Tool schemas may change while the service is in beta. Not an OHLCV chart source. Catalog **nansen** ([official Nansen MCP](https://docs.nansen.ai/mcp/overview)) uses `https://mcp.nansen.ai/ra/mcp` with `apiKeyEnvVar`: `NANSEN_API_KEY` and `apiKeyHeader`: `NANSEN-API-KEY` ([API key](https://app.nansen.ai/auth/agent-setup)). Do **not** use default Bearer — the hosted server looks for **`NANSEN-API-KEY`**. `tools/list` works without a key; tool calls consume Nansen API credits (`token_info`, `token_ohlcv`, smart-money balances, `address_portfolio`, `wallet_pnl_summary`, `general_search`, …). defaults **`initialLoad`**: false. Catalog **koinju** ([official Koinju MCP](https://docs.koinju.io/mcp-server)) uses `https://mcp.koinju.io/mcp` with `apiKeyEnvVar`: `KOINJU_API_KEY` and `apiKeyHeader`: `x-api-key` ([API key](https://koinju.io/pricing)). Do **not** use default Bearer. `find_markets` is keyless; `get_ohlcv` is the historical candle tool (chartable — keep `start`) and shares the REST quota with `get_trades` / funding / options tools. defaults **`initialLoad`**: false. Catalog **cryptorank** ([official CryptoRank MCP](https://docs.cryptorank.io/mcp-server)) uses `https://api.cryptorank.io/mcp` with `apiKeyEnvVar`: `CRYPTORANK_API_KEY` (default Bearer — do **not** set `apiKeyHeader` to `X-Api-Key`; that header is REST `/v3` only). Requires a PRO (or higher) Public API plan; [API key](https://cryptorank.io/public-api/dashboard). No keyless MCP tier. Tools: `resolve_entity`, funding rounds, funds, tokenomics/unlocks, `get_historical_currency`, news, exchanges. defaults **`initialLoad`**: false. Optional **`apiKeyHeader`** on HTTP servers: custom header instead of `Authorization: Bearer`.

**STDIO** (`transport`: `stdio`): `command` (executable, e.g. `npx`) and optional `args` (e.g. `["-y", "duckduckgo-mcp-server"]`). Optional **`envVars`**: names of agent environment variables injected into the child process (all listed names must be set before load). Optional **`apiKeyEnvVar`** on stdio entries: inject one named variable when set (does not block load if unset). Default **firefox** ([firefox-mcp-server](https://github.com/JediLuke/firefox-mcp-server)): `npx -y firefox-mcp-server`; requires **`npx`** on PATH (`runtime.requireCommands`). No API key. Playwright Firefox (not the operator’s logged-in profile); run **`npx playwright install firefox`** once if launch fails with a missing executable. After **`firefox`** is active and AI Ready, set **`AGENT_DEFAULT_SEARCH_MCP=firefox`** for default search. Default **mullvad-browser** and **gecko** ([gecko-mcp](https://github.com/Frumane/gecko-mcp)): `npx -y gecko-mcp`; requires **`npx`** on PATH (`runtime.requireCommands`). No API key. Drives a live Gecko browser (Mullvad Browser, Floorp, Firefox, …). For Mullvad, launch **`mullvad-browser -marionette`** (or set Variable **`GECKO_MCP_BACKEND=marionette`**). After **`mullvad-browser`** is active and AI Ready, set **`AGENT_DEFAULT_SEARCH_MCP=mullvad-browser`** for default search (browser session / Mullvad Leta — not a search API). Default **brave-search** ([Brave Search MCP](https://brave.com/search/api/guides/use-with-claude-desktop-with-mcp/)): `npx -y @modelcontextprotocol/server-brave-search`; requires **`BRAVE_API_KEY`** via **`POST /addEnvironmentVariable`** ([Brave Search API](https://brave.com/search/api/)) and **`npx`** on PATH (`runtime.requireCommands`). Default **google-search** ([mcp-google-search](https://mcpservers.org/servers/adenot/mcp-google-search), [GitHub](https://github.com/adenot/mcp-google-search)): `npx -y @adenot/mcp-google-search`; tools `search` (Google Custom Search API) and `read_webpage`; requires **`GOOGLE_API_KEY`** and **`GOOGLE_SEARCH_ENGINE_ID`** (Programmable Search Engine `cx`) via **`POST /addEnvironmentVariable`** ([Custom Search API](https://console.cloud.google.com/apis/library/customsearch.googleapis.com), [create search engine](https://programmablesearchengine.google.com/controlpanel/create)) and **`npx`** on PATH (`runtime.requireCommands`). Catalog **etherscan-community** ([mcp-etherscan-server](https://github.com/dennisonbertram/mcp-etherscan-server), **not** the official `mcp.etherscan.io` server): stdio `npx -y mcp-etherscan-server`; REST API v2 wrapper. Requires **`ETHERSCAN_API_KEY`** and **`npx`** on PATH (`runtime.requireCommands`). Etherscan states that unofficial “Etherscan MCP” listings are unaffiliated — do not treat this row as official, and prefer catalog **etherscan** (`https://mcp.etherscan.io/mcp`) when adding from repository. Default **finance-news** ([finance-news-mcp](https://github.com/jvenkatasandeep/finance-news-mcp), [LobeHub](https://lobehub.com/mcp/jvenkatasandeep-finance-news-mcp)): `uv run --with git+https://github.com/jvenkatasandeep/finance-news-mcp python -m main` (do not use `fastmcp run` with an `https://` URL — FastMCP treats that as a remote HTTP MCP endpoint, not a Python file); requires **`uv`** on PATH (`runtime.requireCommands`); public RSS feeds, no API key. Catalog **massive** ([official mcp_massive](https://massive.com/docs/ai-tools/quickstart)): `uvx --from git+https://github.com/massive-com/mcp_massive@v0.10.0 mcp_massive`; requires **`uv`** and Variable **`MASSIVE_API_KEY`**; no hosted HTTP MCP URL; tools `search_endpoints`, `call_api`, `query_data`. Default **binance** ([danishashko/binance-mcp-server](https://github.com/danishashko/binance-mcp-server)): `uv run` with FastMCP script from GitHub (public Spot API, no API key); tools prefixed `binance_` (e.g. `binance_get_klines`). Requires **`uv`** on PATH (`runtime.requireCommands`). Do not use `@snjyor/binance-mcp` — it logs to stdout and breaks stdio MCP initialize. Default **alpaca** ([official Alpaca MCP v2](https://github.com/alpacahq/alpaca-mcp-server)): `uvx alpaca-mcp-server@2`; requires **`ALPACA_API_KEY`** and **`ALPACA_SECRET_KEY`** via **`POST /addEnvironmentVariable`** ([Alpaca dashboard](https://app.alpaca.markets/paper/dashboard/overview)) and **`uv`** on PATH (`runtime.requireCommands`). Pin **`@2`** — v1 tool names are not compatible. Optional **`ALPACA_PAPER_TRADE`** (server default paper) and **`ALPACA_TOOLSETS`** are not required to load. OHLCV tools `get_stock_bars` / `get_crypto_bars` / `get_option_bars` return `{ t, o, h, l, c, v }` bars (array or symbol-keyed map); continuum-node-sdk maps them for charts. Live ticks use **`alpaca.latestTrade`** (needs the same keys on continuum-mcp / node-app). Default **edgartools** ([EdgarTools MCP](https://www.edgartools.io/edgartools-mcp-for-sec-filings/), [setup](https://edgartools.readthedocs.io/en/stable/ai/mcp-setup/)): `uvx --from edgartools[ai] edgartools-mcp`; requires **`EDGAR_IDENTITY`** (name and email for the [SEC fair-access](https://www.sec.gov/os/webmaster-faq#developers) User-Agent — not an API key) via **`POST /addEnvironmentVariable`** and **`uv`** on PATH (`runtime.requireCommands`). 13 SEC filing / company-research tools (`edgar_company`, `edgar_search`, `edgar_trends`, `edgar_ownership`, `edgar_monitor`, …); MIT-licensed, no paywall, no OHLCV. Default **alphavantage** ([Alpha Vantage MCP](https://mcp.alphavantage.co/)): `uvx --from marketdata-mcp-server marketdata-mcp` (progressive discovery via `TOOL_LIST` / `TOOL_CALL`); requires free **`ALPHA_VANTAGE_API_KEY`** via **`POST /addEnvironmentVariable`** ([get API key](https://www.alphavantage.co/support/#api-key)) and **`uv`** on PATH (`runtime.requireCommands`). Remote HTTP `https://mcp.alphavantage.co/mcp?apikey=…` is not used in the catalog because mpc-auth HTTP auth is header/Bearer-only. Default **whale-tracker** ([whale-tracker-mcp](https://github.com/kukapay/whale-tracker-mcp)): `uv run` with FastMCP script from GitHub; tools `get_recent_transactions`, `get_transaction_details`; requires **`WHALE_ALERT_API_KEY`** via **`POST /addEnvironmentVariable`** ([Whale Alert](https://whale-alert.io/)) and **`uv`** on PATH (`runtime.requireCommands`). Default **etf-flow** ([etf-flow-mcp](https://github.com/kukapay/etf-flow-mcp)): `uvx --from git+https://github.com/kukapay/etf-flow-mcp --with mcp[cli]>=1.6.0,<2 --with httpx --with tabulate etf-flow-mcp`; tool `get_etf_flow` (`coin`: `BTC` or `ETH`); requires **`COINGLASS_API_KEY`** via **`POST /addEnvironmentVariable`** ([CoinGlass account / API key](https://www.coinglass.com/account), [docs](https://docs.coinglass.com/reference/getting-started-with-your-api)) and **`uv`** on PATH (`runtime.requireCommands`). Pin **`mcp<2`** — upstream `mcp[cli]>=1.6.0` resolves to MCP 2.x which dropped FastMCP. Extra **`httpx`** and **`tabulate`** are required (not declared by the package; pandas `to_markdown` needs tabulate). Load is blocked until the Variable is set — the process raises at import if the key is missing. Same Variable as official HTTP **coinglass**; prefer **coinglass** for funding / OI / liquidations / general CoinGlass. **etf-flow** is the narrow markdown ticker×date table. Not an OHLCV chart source. Catalog **cryptopanic** ([cryptopanic-mcp-server](https://github.com/kukapay/cryptopanic-mcp-server), **not** an official CryptoPanic MCP — CryptoPanic publishes REST only): `uv run` with FastMCP script from GitHub; tool `get_crypto_news` (`kind`: `news` or `media`); requires **`CRYPTOPANIC_API_KEY`** and **`CRYPTOPANIC_API_PLAN`** via **`POST /addEnvironmentVariable`** ([developer API](https://cryptopanic.com/developers/api/)) and **`uv`** on PATH (`runtime.requireCommands`). Plan is the path segment (`/api/{plan}/v2/posts/`); the wrapper default `developer` was discontinued — set the slug from the CryptoPanic dashboard. Pin **`mcp<2`**. Prefer keyless catalog **crypto-latest** when no paid CryptoPanic plan. Not an OHLCV chart source. Default **messari** ([Messari MCP SDK](https://docs.messari.io/mcp-server/overview)): `npx -y @messari/sdk-ts-mcp@latest --client=claude --tools=dynamic` (dynamic API discovery via `list_api_endpoints` / `invoke_api_endpoint`); requires **`MESSARI_SDK_API_KEY`** via **`POST /addEnvironmentVariable`** ([messari.io/account/api](https://messari.io/account/api)) and **`npx`** on PATH (`runtime.requireCommands`). Hosted HTTP `https://mcp.messari.io/mcp` ([hosted MCP](https://docs.messari.io/mcp-server/hosted), tools `ask_messari`, timeseries, deep research) uses OAuth and is not in the catalog. Example default **x** ([DataWhisker/x-mcp-server](https://github.com/DataWhisker/x-mcp-server)): OAuth 1.0a via `TWITTER_API_KEY`, `TWITTER_API_SECRET`, `TWITTER_ACCESS_TOKEN`, `TWITTER_ACCESS_SECRET` from the [X Developer Portal](https://developer.x.com/en/portal/dashboard). Media upload may additionally need OAuth 2.0 vars (`TWITTER_OAUTH2_ACCESS_TOKEN` or `TWITTER_CLIENT_ID` / `TWITTER_CLIENT_SECRET` / `TWITTER_OAUTH2_REFRESH_TOKEN`) — add those via **Variables** and extend `envVars` on a user server entry if needed.

Catalog **open-diagram** ([open-diagram](https://github.com/lukendeasy/open-diagram), MIT, no API key): `uvx --python 3.12 --from open-diagram[mcp]==0.4.0 open-diagram-mcp --out /app/user_folder/data/diagrams`. Stdio on the node; diagram text is not sent to a hosted service. Requires **`uv`** on PATH (`runtime.requireCommands`) and **`useUserFolder`: true**. Tools `format_guide`, `check`, `draw`, `describe` accept JSON or Mermaid only. SVG is always written under **`data/diagrams/`**. PNG needs Chrome, Chromium, or Edge on the image, which the mpc-auth image does not ship, so PNG is skipped and the SVG remains. **`initialLoad`**: false and **`aiReady`**: false — load with **`agent_load_mcp_server`** when the operator asks for a picture. Plugin create, review, smoke, and publish do not call this server. The node app opens a diagram window when a tool result names a **`data/diagrams/*.svg`** path and reads that file with **`GET /getUserFolderFile`**. There is no Telegram Mini App for this server.

**Agent chat tools (runtime):**

- `agent_add_mcp_server` — proposes a new user MCP server; the chat UI shows an approval dialog and the operator must **management-sign** `POST /addMcpServer` before the agent continues (elicitation `kind`: `add_mcp_server`).
- `agent_load_mcp_server` / `agent_unload_mcp_server` — argument `serverId`; load or unload servers for the **current conversation** (persisted in the conversation file as `loadedMcpServerIds`). Applies to interactive chat, cron jobs (per job `conversationId`), and hooks using the same turn engine. After a successful load/unload in a turn, the LLM tool list is refreshed so prefixed tools are callable in the same response. **`initialLoad`** still means “connect automatically at the start of every new conversation”; dynamic load is scoped to the conversation where it was requested.
- `agent_load_skill` — argument `name`; inject a skill file into session context when not loaded at startup. Operator catalog skills and `user_folder/skills/<name>/SKILL.md` are both eligible. A catalog skill with the same name hides the workspace copy.
- `agent_write_user_skill` — arguments `name`, `description`, `body`, optional `overwrite`. Writes `user_folder/skills/<name>/SKILL.md` with YAML frontmatter. Ask the user for the name and a one-line description before calling. `body` is markdown or a decoded PDF transcript, not raw PDF bytes. Refuses a name that matches an installed catalog skill. Does not replace an existing workspace skill unless `overwrite` is true. The skill stays load-on-demand (`initialLoad` is catalog-only).
- MCP tools from loaded servers are exposed to the LLM as `{serverId}__{toolName}`.

<a id="get-listmcpservers"></a>
#### `GET /listMcpServers`

**Response data:** `{ "activeServers": [...], "availableCatalog": [...], "defaultServers": [...], "userServers": [...], "servers": [...] }` — **`activeServers`** / **`servers`**: database entries with `initialLoad`, `aiReady`, `builtin`, masked `apiKey`, `source` (`default` \| `user`), `removable`, optional **`setupUrl`**. **`availableCatalog`**: rows from the bind-mounted repository file **`agent_llm_config.defaults/MCP_servers.json`** that are not yet active on this node (`source`: `catalog`); includes catalog fields such as **`setupUrl`**, `transport`, `command` / `url`, `envVars`, and `runtime`.

<a id="get-getmcpserver"></a>
#### `GET /getMcpServer`

**Query:** `id` (required). Returns one **active** server from the database.

<a id="post-addmcpserver"></a>
#### `POST /addMcpServer`

**Auth:** Management signature (JSON with `clientSig` cleared, same as **POST /addKnownAddress**).

**Body:** `{ "id", "displayName", "transport?", "url?", "command?", "args?", "apiKey?", "apiKeyEnvVar?", "apiKeyHeader?", "envVars?", "useUserFolder?", "runtime?", "setupUrl?", "initialLoad", "aiReady?", "nonce", "clientSig", "nodeKey" }` — upserts an **active** server in **`LocalAgentMcpServers`**; cannot replace builtin **continuum**. For HTTP auth without storing a secret in the database, set **`apiKeyEnvVar`** and the value via **`POST /addEnvironmentVariable`**. **`useUserFolder`** (STDIO only): sets **`HOME`** to **`/app/user_folder`**. Optional **`setupUrl`**: UI/documentation link only.

<a id="post-addmcpserverfromcatalog"></a>
#### `POST /addMcpServerFromCatalog`

**Auth:** Management signature.

**Body:** `{ "id", "initialLoad?", "aiReady?", "nonce", "clientSig", "nodeKey" }` — copies the full catalog row from **`agent_llm_config.defaults/MCP_servers.json`** (including **`setupUrl`**, `transport`, `command` / `args` / `url`, `envVars`, `runtime`, etc.) into **`LocalAgentMcpServers`**. Fails if the id is already active or not in the catalog.

<a id="post-setmcpserverflags"></a>
#### `POST /setMcpServerFlags`

**Auth:** Management signature.

**Body:** `{ "id", "initialLoad?", "aiReady?", "nonce", "clientSig", "nodeKey" }` — partial update; at least one of **`initialLoad`** or **`aiReady`** must be supplied. **`aiReady`** on builtin **continuum** is always treated as true.

<a id="post-removemcpserver"></a>
#### `POST /removeMcpServer`

**Auth:** Management signature.

**Body:** `{ "id", "nonce", "clientSig", "nodeKey" }` — removes from the active database only (not from the repository catalog). Builtin servers cannot be removed.

### Agent skills (local files)

Skills are markdown or plain-text guidance stored under **`agent_llm_config/Skills/`** (manifest **`skills.json`** plus one file per skill, `.md` or `.txt`). They are **not** propagated between nodes. **`process_config.sh`** seeds **`Skills/skills.json`** and any bundled **`.md`** / **`.txt`** files from **`agent_llm_config.defaults/`** once per file if missing (runtime dir is gitignored on nodes).

| Path | Role |
|------|------|
| **`agent_llm_config/Skills/skills.json`** | Manifest: `name`, `filename`, `initialLoad` |
| **`agent_llm_config/Skills/<name>.md`** or **`.txt`** | Skill body |

Each skill: **`initialLoad`** — when true, content is injected as a **system** message at chat startup; when false, the agent may load it with **`agent_load_skill`** during the session (or the operator enables **Initial load** in the UI).

<a id="get-listskills"></a>
#### `GET /listSkills`

**Auth:** Management API (same as **GET /listMcpServers**).

**Response data:**
```json
{
  "names": ["skill-a", "skill-b"],
  "availableCatalog": [{ "name", "initialLoad", "format", "description"? }],
  "defaultsSync": [
    {
      "name": "skill-a",
      "fromBundledDefault": true,
      "upgradeAvailable": false,
      "userModified": true,
      "defaultsUpdatedAt": "2026-08-26T09:00:00Z",
      "appliedAt": "2026-08-20T14:30:00Z"
    }
  ],
  "workspaceSkills": [
    {
      "name": "desk-notes",
      "format": "md",
      "description": "Use for desk notes.",
      "needsFrontmatter": false,
      "shadowedByCatalog": false
    }
  ]
}
```

| Field | Notes |
|-------|--------|
| `names` | Installed skill names (no file content) |
| `availableCatalog` | Bundled skills not yet installed on this node |
| `defaultsSync` | Per installed skill: bundled-default sync flags (no content). Omitted entries behave as custom skills when `fromBundledDefault` is false |
| `workspaceSkills` | Files under **`user_folder/skills/<name>/SKILL.md`** (or **`.txt`**). `needsFrontmatter` is true when `name` and `description` are missing or the frontmatter name does not match the directory. `shadowedByCatalog` is true when an installed catalog skill has the same name; the agent then loads the catalog copy |

<a id="get-getskill"></a>
#### `GET /getSkill`

**Query:** `name` (required). Optional `source`: `catalog` or `workspace`. With no `source`, an installed catalog skill wins; otherwise the workspace file is returned.

**Response data:** `{ "name", "content", "initialLoad", "format": "md"|"txt", "updatedAt"? }` plus bundled-default metadata when the skill name exists in **`agent_llm_config.defaults/Skills/skills.json`**:

| Field | Notes |
|-------|--------|
| `fromBundledDefault` | `true` when the name is in the bundled catalog |
| `defaultContent` | Current bundled skill body |
| `defaultsUpdatedAt` | RFC3339 mtime of bundled **`SKILL.md`** / **`SKILL.txt`** |
| `installedUpdatedAt` | RFC3339 mtime of installed skill file |
| `appliedDefaultsHash` | SHA-256 hex from **`{skill-dir}/SKILL.*.meta.json`** sidecar |
| `appliedAt` | From sidecar |
| `upgradeAvailable` | Sidecar hash ≠ SHA-256(**`defaultContent`**) |
| `userModified` | SHA-256(**`content`**) ≠ **`appliedDefaultsHash`** |
| `filename` | Manifest relative path (e.g. **`chart-defaults/SKILL.md`**) |
| `source` | `catalog` or `workspace` |
| `needsFrontmatter` | Workspace file is missing a usable `name` / `description` |
| `shadowedByCatalog` | A catalog skill with this name is what the agent loads |

**Sidecar:** On **`POST /addSkillFromCatalog`**, **`POST /resetSkillFromDefaults`**, **`POST /resetSkillsFromDefaults`**, and first install of a catalog skill via **`POST /addSkill`**, mpc-auth writes **`SKILL.md.meta.json`** (or **`.txt.meta.json`**) beside the skill file with **`appliedDefaultsHash`** and **`appliedAt`**. Sidecar is **not** updated on later **`POST /addSkill`** edits (same as host YAML upsert).

**Upgrade workflow:** When **`upgradeAvailable`** is true, download backup / diff, call **`POST /resetSkillFromDefaults`**, then re-apply operator edits via **`POST /addSkill`**. There is no merge UI.

<a id="post-addskill"></a>
#### `POST /addSkill`

**Auth:** Management signature.

**Body:** `{ "name", "content", "format?", "initialLoad", "nonce", "clientSig", "nodeKey" }` — upserts manifest and file. **`format`**: `md` (default) or `txt`. Max content **512 KiB**. Content must start with YAML frontmatter whose `name` matches the skill name and whose `description` is non-empty (max 1024 characters). The Skills tab asks for those two fields before saving a markdown, text, or PDF upload that does not already have them. A PDF is text-extracted first (`POST /previewSkillDocument`); a scanned PDF is rejected.

<a id="post-previewskilldocument"></a>
#### `POST /previewSkillDocument`

**Auth:** Loopback / SSH-tunnel attach. No management signature. Does not write a skill.

**Body:** `{ "dataBase64", "filename?" }` — a PDF, max 10 MB. Response data: `{ "text", "truncated", "format": "md" }`. Text is capped at 64k characters. Images are not transcribed. A PDF with no text layer returns an error.

<a id="post-upsertworkspaceskill"></a>
#### `POST /upsertWorkspaceSkill`

**Auth:** Management signature.

**Body:** `{ "name", "content", "format?", "nonce", "clientSig", "nodeKey" }` — writes **`user_folder/skills/<name>/SKILL.md`** (or **`.txt`**). Does not update **`agent_llm_config/Skills/skills.json`**. Same frontmatter rules and 512 KiB cap as **`POST /addSkill`**. Workspace skills are not initial-load.

<a id="post-removeworkspaceskill"></a>
#### `POST /removeWorkspaceSkill`

**Auth:** Management signature.

**Body:** `{ "name", "nonce", "clientSig", "nodeKey" }` — removes **`SKILL.md`** and **`SKILL.txt`** under **`user_folder/skills/<name>/`**. Other files in that directory (for example `scripts/`) stay. Does not remove a catalog skill of the same name.

<a id="post-removeskill"></a>
#### `POST /removeSkill`

**Auth:** Management signature.

**Body:** `{ "name", "nonce", "clientSig", "nodeKey" }`.

<a id="post-resetskillsfromdefaults"></a>
#### `POST /resetSkillsFromDefaults`

**Auth:** Management signature.

**Body:** `{ "nonce", "clientSig", "nodeKey" }` — no other fields. Use the same [management signatures (`nonce`, `clientSig`, `nodeKey`)](#management-signatures-nodekey) flow as **`POST /removeSkill`**: canonical JSON to sign is `{"nonce":N,"clientSig":"","nodeKey":"<128-hex>"}` with **`clientSig` cleared** before signing (Ed25519 128 hex, or EIP-191 **`signedMessage`** + **`clientSig`** from **`NodeMgtKey`**).

**Behavior:** Copies each bundled default skill file from **`agent_llm_config.defaults/Skills/`** over the matching runtime file under **`agent_llm_config/Skills/`**, and updates matching **`skills.json`** manifest entries (`initialLoad`, `filename`, etc.). Skills you added that are **not** in the defaults catalog are **unchanged** (files and manifest entries preserved).

**Response data:** `{ "skillCount": <int> }` — count of default skills refreshed.

<a id="post-resetskillfromdefaults"></a>
#### `POST /resetSkillFromDefaults`

**Auth:** Management signature.

**Body:** `{ "name", "nonce", "clientSig", "nodeKey" }` — **`name`** must be a skill in the bundled defaults catalog. Canonical JSON to sign: `{"name":"<skill>","nonce":N,"clientSig":"","nodeKey":"<128-hex>"}` with **`clientSig` cleared** before signing.

**Behavior:** Copies the bundled default file into **`agent_llm_config/Skills/`**, updates **`skills.json`** (`initialLoad`, `filename`), and writes the applied-defaults sidecar. Custom skills not in the catalog cannot use this endpoint.

**Response data:** Same shape as **`GET /getSkill`** (including sync metadata).

### Agent plugins (catalog publish)

The node opens a plugin release with the agent tool **`agent_create_plugin_new_version`**. That writes a pending tarball and a multi-sign request. After the group has signed and the signature exists, the dashboard **Publish plugin** button calls this route. The same completion is **`agent_create_plugin_new_version`** called again with **`requestId`**.

<a id="post-completepluginpublish"></a>
#### `POST /completePluginPublish`

**Auth:** Management signature ([`nonce`, `clientSig`, `nodeKey`](#management-signatures-nodekey)). Canonical JSON to sign is `{"nonce":N,"clientSig":"","nodeKey":"<128-hex>","requestId":"<Sign…>"}` with **`clientSig` cleared** before signing.

**Body:** `{ "requestId", "nonce", "clientSig", "nodeKey" }` — **`requestId`** is the multi-sign request opened for the release.

**Behavior:** Reads the pending release and tarball for that request, checks the signature, and posts them to the plugin catalog. Removes the pending files after a successful post. There is no on-chain delivery for this signature.

**Response data:** A string, for example `Published trade-bot-macd-uniswap v1.0.0. Read the code at ….`.

**Errors:** **401** when the management signature does not match. **400** when **`requestId`** is missing, there is no pending publish, the signature is not ready, or the catalog rejects the package.

### Host YAML configs (editable)

Editable host YAML files share one management API. Each has bundled defaults under **`agent_llm_config.defaults/`** and an optional runtime copy under **`agent_llm_config/`**. Use query/body **`kind`** to select the file.

| `kind` | Runtime path | Bundled defaults | Role |
|--------|--------------|------------------|------|
| **`trade-desk`** | **`agent_llm_config/trade-desk.yaml`** | **`agent_llm_config.defaults/trade-desk.yaml`** | Analysis knobs and shared idea geometry (offsets, proximity, indicator periods, `classicPatterns` scan knobs, LLM-fallback triggers). A `protocols` key is rejected. Policy-only prose stays in the **`trade-defaults`** skill under **`Skills/`**. |
| **`protocol-trade`** | **`agent_llm_config/protocol-trade.yaml`** | **`agent_llm_config.defaults/protocol-trade.yaml`** | Per-venue Build Trade defaults (sizing, TIF, TP offset, purpose suffix). At least one `protocols` entry is required. |
| **`orchestration-plan`** | **`agent_llm_config/orchestration-plan.yaml`** | **`agent_llm_config.defaults/orchestration-plan.yaml`** | Plan modes + execution policy (leaves, matchers, budgets, verify text). Change here after mpc-auth loader upgrade — no binary rebuild. |
| **`agent-intent-rules`** | **`agent_llm_config/agent-intent-rules.yaml`** | **`agent_llm_config.defaults/agent-intent-rules.yaml`** | Free-text intent → pack boost + hints + optional **`always`** turn hints + **`loadMcpServers`** auto-load + optional **`verify`** (`interview` / `lookup` / `deliverable`) (never short-circuits the LLM). Protocol and third-party MCP policy lives here, not in mpc-auth. |
| **`continuum-dao-vote-policy`** | **`agent_llm_config/continuum-dao-vote-policy.yaml`** | **`agent_llm_config.defaults/continuum-dao-vote-policy.yaml`** | ContinuumDAO vote defaults (`trustedProposers`, `defaultAction`, type/signature/target/scam rules). Committee addresses are not operator-editable; agents fetch Constitution **Committee List**. Injected when the **`continuum-dao-vote-policy`** skill loads. Procedure prose stays in that skill. |
| **`mpa-plugin-review`** | **`agent_llm_config/mpa-plugin-review.yaml`** | **`agent_llm_config.defaults/mpa-plugin-review.yaml`** | MPA plugin install recommendation. `defaultAction` and each risk are `accept` or `reject`. Injected when the **`mpa-plugin-review`** skill loads. The permission card comes after that recommendation. |
| **`trusted-substitutions`** | **`agent_llm_config/trusted-substitutions.yaml`** | **`agent_llm_config.defaults/trusted-substitutions.yaml`** | Variable names for built-in host features. Values stay in Variables. |
| **`cron-trade`** | **`agent_llm_config/cron/trade-cron.yaml`** | **`agent_llm_config.defaults/cron/trade-cron.yaml`** | Node-wide **`tradeConsensus`** / **`tradeBuild`** defaults for scheduled trade-analysis cron runs. Per-job fenced blocks in a cron **`message`** override this file for that run. |

**Provisioning:** **`process_config.sh`** copies each default file into runtime **`agent_llm_config/`** once if missing. Operators can also install via **`POST /resetHostYamlFromDefaults`** or the **Skills** / **Cron** tabs in continuumdao-node-app.

**Sidecar:** On **`POST /resetHostYamlFromDefaults`**, mpc-auth writes **`{filename}.meta.json`** beside the active YAML with **`appliedDefaultsHash`** (SHA-256 of bundled default at reset time) and **`appliedAt`** (RFC3339). Sidecar is **not** updated on upsert. On first upsert when transitioning unconfigured→configured, sidecar is initialized from current bundled default hash.

**Upgrade workflow:** When **`upgradeAvailable`** is true, bundled defaults changed since the last reset. Back up the installed file (download), call **`POST /resetHostYamlFromDefaults`**, then manually re-apply operator edits in the editor and save via **`POST /upsertHostYamlConfig`**. There is no merge UI.

**Write semantics:** Upsert validates YAML per kind but writes the **exact submitted string** — no re-marshal through a YAML encoder (preserves comments and formatting).

<a id="get-gethostyamlconfig"></a>
#### `GET /getHostYamlConfig`

**Auth:** Management API (same as **`GET /listSkills`**).

**Query:** **`kind`** — one of **`trade-desk`**, **`protocol-trade`**, **`orchestration-plan`**, **`agent-intent-rules`**, **`continuum-dao-vote-policy`**, **`mpa-plugin-review`**, **`cron-trade`**.

**Response data:**
```json
{
  "kind": "trade-desk",
  "content": "<full yaml text>",
  "configured": true,
  "defaultContent": "<bundled default yaml>",
  "defaultsUpdatedAt": "2026-08-26T09:00:00Z",
  "installedUpdatedAt": "2026-08-20T14:30:00Z",
  "appliedDefaultsHash": "<sha256 hex>",
  "appliedAt": "2026-08-20T14:30:00Z",
  "upgradeAvailable": false,
  "userModified": true,
  "path": "/app/agent_llm_config/trade-desk.yaml",
  "filename": "trade-desk.yaml"
}
```

| Field | Notes |
|-------|--------|
| `kind` | Echo of requested kind |
| `content` | Installed copy, or bundled preview when **`configured: false`** |
| `configured` | `true` when runtime file exists under **`agent_llm_config/`** |
| `defaultContent` | Current bundled default body |
| `defaultsUpdatedAt` | RFC3339 mtime of bundled defaults file |
| `installedUpdatedAt` | RFC3339 mtime of installed file (empty when not configured) |
| `appliedDefaultsHash` | From **`{filename}.meta.json`** sidecar (empty when no sidecar) |
| `appliedAt` | From sidecar |
| `upgradeAvailable` | **`configured`** && sidecar hash ≠ SHA-256(**`defaultContent`**) |
| `userModified` | **`configured`** && SHA-256(**`content`**) ≠ **`appliedDefaultsHash`** |
| `path` | Source path used for **`content`** (runtime or defaults preview) |
| `filename` | Relative filename (`trade-desk.yaml`, `protocol-trade.yaml`, `orchestration-plan.yaml`, `agent-intent-rules.yaml`, `continuum-dao-vote-policy.yaml`, `mpa-plugin-review.yaml`, `trusted-substitutions.yaml`, or `cron/trade-cron.yaml`) |

<a id="post-upserthostyamlconfig"></a>
#### `POST /upsertHostYamlConfig`

**Auth:** Management signature.

**Body:** `{ "kind", "content", "nonce", "clientSig", "nodeKey" }` — **`content`** is the full YAML file. Server validates structure per **`kind`** before atomic write. **`trade-desk`:** `version`, `universal`, optional `classicPatterns` (scan knobs, `entryMode`, `insideEntry`, `breakToleranceMode`, `breakTolerancePct`, `breakStopMode`, `breakStopPct`, `limitProximityMode`, `limitProximityPct`, `triangleWindowBars`, `approachFractionNear`, and `approachFractionFar` for `analyze_chart_patterns` and `calculate_chart_pattern_drawings`), `llmFallback` (a `protocols` key is rejected). **`protocol-trade`:** `version` and at least one `protocols` entry. **`orchestration-plan`:** plan schema. **`agent-intent-rules`:** rules schema. **`continuum-dao-vote-policy`:** `votePolicy.version`, `defaultAction` (`skip` / `nota` / `against` / `abstain`), optional `trustedAction` (`skip` / `nota` / `against` / `abstain` / `for`), 0x `trustedProposers` / `blockedProposers` / target addresses. Optional leftover `committeeProposers` is ignored; Committee membership is the Constitution **Committee List**. **`mpa-plugin-review`:** `pluginReview.version`, `defaultAction` and `cleanAction` (`accept` / `reject`), and `risks` values of `accept` or `reject` for known audit ids. **`cron-trade`:** `version`, at least one of **`tradeConsensus`** / **`tradeBuild`**.

**Response data:** Same shape as **`GET /getHostYamlConfig`** with **`configured: true`** and **`path`** set to the runtime file.

<a id="post-resethostyamlfromdefaults"></a>
#### `POST /resetHostYamlFromDefaults`

**Auth:** Management signature.

**Body:** `{ "kind", "nonce", "clientSig", "nodeKey" }` — no other fields. Use the same [management signatures (`nonce`, `clientSig`, `nodeKey`)](#management-signatures-nodekey) flow as **`POST /resetSkillsFromDefaults`**: canonical JSON to sign is `{"kind":"<kind>","nonce":N,"clientSig":"","nodeKey":"<128-hex>"}` with **`clientSig` cleared** before signing.

**Behavior:** Copies the bundled default for **`kind`** over the runtime file, overwriting operator edits, and writes/updates the sidecar **`{filename}.meta.json`**.

**Response data:** Same shape as **`GET /getHostYamlConfig`** after install (`configured: true`).

### Agent cron trade analysis template (read-only)

**`agent_llm_config.defaults/cron/trade_analysis_cron.example.md`** is a read-only example cron **message** for analyze → consensus → **`submit_trade_from_consensus`** → **`multiSignRequest`** workflows (not a job entry; copy into a custom cron job). View in continuumdao-node-app **Cron** tab (**View template**) or **`GET /getCronTradeAnalysisExample`**. This template is **not** listed in **`jobs.json`** catalog entries and has **no** upsert/reset API.

<a id="get-getcrontradeanalysisexample"></a>
#### `GET /getCronTradeAnalysisExample`

**Auth:** Management API (same as **`GET /getHostYamlConfig`**).

**Behavior:** Returns the bundled **`agent_llm_config.defaults/cron/trade_analysis_cron.example.md`** file only. There is no runtime install path — operators copy the **`content`** into a custom cron job **`message`** (or use it as a starting point when editing an active job).

**Response data:**
```json
{
  "content": "<full markdown text>",
  "path": "/app/agent_llm_config.defaults/cron/trade_analysis_cron.example.md",
  "filename": "cron/trade_analysis_cron.example.md"
}
```

| Field | Notes |
|-------|--------|
| `content` | Full markdown body (includes fenced YAML blocks for per-job `tradeConsensus` / `tradeBuild` overrides) |
| `path` | Absolute path on the node to the bundled defaults file that was read |
| `filename` | Always **`cron/trade_analysis_cron.example.md`** |

### Agent cron jobs (local filesystem + in-process scheduler)

Scheduled agent tasks run inside the mpc-auth process (no extra ports). Each **active** job stores its instruction text and schedule in **`agent_llm_config/cron/jobs.json`**. Each job is assigned a fixed **`conversationId`** at creation; every scheduled run appends to that thread (history accumulates). Run logs append to **`agent_llm_config/cron/runs/{jobId}.jsonl`** (~10 MiB size-based rotation per job).

| Path | Role |
|------|------|
| **`agent_llm_config.defaults/cron/jobs.json`** | Bundled **catalog** of cron job templates (not active until added on this node) |
| **`agent_llm_config/cron/jobs.json`** | Active job manifest: `id`, `name`, `enabled`, `schedule`, `message`, `conversationId`, `instantHook?`, `instantHookEligible?`, run metadata |
| **`agent_llm_config/cron/runs/{jobId}.jsonl`** | Append-only run history (`runId`, `startedAt`, `finishedAt`, `status`, `trigger?`, `error?`, `assistantPreview?`) |

**Repository catalog:** Edit templates only in **mpc-config** under **`agent_llm_config.defaults/cron/jobs.json`**. Operators activate via **Available from repository** in the UI or **`POST /addCronJobFromCatalog`** (`GET /listCronJobs` → **`availableCatalog`** until active). Custom jobs use **`POST /addCronJob`**.

**Provisioning:** **`process_config.sh`** creates **`agent_llm_config/cron/`** and **`runs/`** beside `configs.yaml`, and seeds an empty **`{"jobs":[]}`** runtime manifest once if missing (catalog templates stay in **`agent_llm_config.defaults/cron/jobs.json`** only). On first **`GET /listCronJobs`** on legacy nodes, mpc-auth **one-time demotes** bundled catalog job names that were auto-copied into runtime back to **`availableCatalog`** (marker **`cron/.catalog_defaults_demoted`**). mpc-auth assigns **`id`**, **`conversationId`**, and **`nextRunAt`** when a job is added or first loaded.

**Schedule kinds:**

| `schedule.kind` | Fields | Behavior |
|-----------------|--------|----------|
| **`cron`** | `expr` (5-field), optional `tz` (default **`UTC`**) | Standard cron expression |
| **`every`** | `everyMs` (positive integer) | Fixed interval in milliseconds |
| **`at`** | `at` (RFC3339) | One-shot; default **`deleteAfterRun: true`** disables or removes job after success |

**Feature flags:**

| Key | Default | Effect |
|-----|---------|--------|
| **`EnableAgentCron`** in **`configs.yaml`** | **`true`** when omitted | When **`false`**, in-process scheduler does not fire jobs; CRUD and **`POST /runCronJob`** still work |
| **`AgentCronMaxConcurrentRuns`** | **4** | Max concurrent cron agent turns |
| Env **`MPC_AUTH_ENABLE_AGENT_CRON=0`** | — | Disables scheduler (same as **`EnableAgentCron: false`**) |

**Scheduler guardrails:** one in-flight run per job; global concurrency cap; restart catch-up runs **at most one** job per enabled task if missed within the last hour (older misses schedule forward only). Cron runs use the full agent turn (LLM + skills + MCP) but **fail immediately** if MCP elicitation would block on human input.

**Instant hook:** one Join job and **`auto-sign-and-broadcast`** may both set **`instantHook`**. Enabling a second Join job clears the hook on the other Join jobs. Eligible Join names are **`auto-accept-sign-request`**, **`conditional-accept-sign-request`**, **`conditional-accept-governance-vote`**, and **`reject-all-sign-request`**. **`auto-sign-and-broadcast`** is also eligible. While the hook is on, that job has no **`nextRunAt`** and the scheduler does not run it. A saved inbound **`SIGNREQUEST`** that still needs this node's agreement runs a Join job, including **stark**, **ed25519**, and **bitcoin-taproot** KeyGen requests. The node resolves the signing KeyGen by **`keyGenRequestId`** first, then pubkey, and still enqueues Join if the request is stored from the group id after a lookup miss. **`auto-accept-sign-request`** and **`reject-all-sign-request`** call **`sign_request_agree`** in the host for each pending row, including **stark**, **ed25519**, and **bitcoin-taproot**. Auto-accept still skips governor rows. Reject still records when the KeyGen lookup missed, so the row cannot fall through to agree. **`conditional-accept-sign-request`** and **`conditional-accept-governance-vote`** still use a model turn that may call only **`sign_request_agree`**, without earlier chat turns, and the run is an error if a row that job must decide is still pending. **`auto-sign-and-broadcast`** runs in the host when this node originated the request and a **`SIGNREQUESTREPLY`** brings **`SigList`** to the MPC quorum, including **stark**, **ed25519**, and **bitcoin-taproot** requests. It lists ready requests, skips Railgun rows, triggers Get Sig with fee speed normal when a signature is still needed, then broadcasts. Ready listing and trigger resolve the KeyGen by **`keyGenRequestId`** first. Stark results are verified on the Stark curve before they are stored. Ed25519 and bitcoin-taproot results are ready when the 64-byte signature is stored, even though **`sigr`** stays empty. A bitcoin-taproot Get Sig response also exposes those 64 bytes as **`sigr`** / **`sigs`** halves so Bitcoin broadcast can attach the P2TR witness. **`POST /runCronJob`** stays a normal cron turn. **`POST /updateCronJob`**, catalog add, and reset-from-defaults cannot set **`instantHook`**. Deactivate stops the hook without clearing the flag; activate resumes it. On process start each enabled instant job runs once. Run rows from that path set **`trigger`** to **`instant`**. A manual run sets **`manual`**. A scheduled run omits **`trigger`**.

<a id="get-listcronjobs"></a>
#### `GET /listCronJobs`

**Auth:** Loopback / SSH-tunnel attach.

**Response data:** `{ "jobs": [ … ], "activeJobs": [ … ], "availableCatalog": [ { "name", "enabled", "schedule", "message"?, "deleteAfterRun"?, "instantHookEligible"? } ] }` — **`jobs`** and **`activeJobs`** list the same active summaries (**message body omitted**). Each summary includes **`instantHook`** and **`instantHookEligible`** when set. **`availableCatalog`**: rows from **`agent_llm_config.defaults/cron/jobs.json`** not yet active on this node by name.

<a id="get-getcronjob"></a>
#### `GET /getCronJob`

**Query:** `id` or `name` (one required).

**Auth:** Same as **`GET /listCronJobs`**.

**Response data:** Full job object including **`message`**.

<a id="get-listcronjobruns"></a>
#### `GET /listCronJobRuns`

**Query:** `jobId` (required), optional `limit` (default **50**).

**Auth:** Loopback / SSH-tunnel attach.

**Response data:** `{ "jobId", "runs": [ { "runId", "startedAt", "finishedAt"?, "status", "trigger"?, "error"?, "assistantPreview"? } ] }`. **`trigger`** is **`instant`** for an arrival run and **`manual`** for **`POST /runCronJob`**.

<a id="post-addcronjob"></a>
#### `POST /addCronJob`

**Auth:** Management signature.

**Body:**
```json
{
  "name": "morning-brief",
  "message": "Summarize overnight chain activity.",
  "schedule": { "kind": "cron", "expr": "0 7 * * *", "tz": "UTC" },
  "enabled": true,
  "deleteAfterRun": false,
  "telegramNotify": false,
  "conversationId": "optional — reuse [Orchestrator] thread",
  "orchestrationTopLevelMessageId": "optional — node resolves orchestrator conversationId",
  "nonce": 0,
  "clientSig": "...",
  "nodeKey": "<128-hex>"
}
```

Creates **`id`**, **`conversationId`**, and initial **`nextRunAt`**. New jobs default **`enabled: true`**. **`at`** jobs default **`deleteAfterRun: true`** unless overridden. **`telegramNotify: true`** delivers the final assistant answer to Telegram after each successful run (`TELEGRAM_OPERATOR_CHAT_ID`). For orchestration follow-up, set **`conversationId`** or **`orchestrationTopLevelMessageId`** so cron runs append to the **[Orchestrator]** thread (not a new `[Cron]`-only conversation).

**`GET /listCronJobs`** includes **`usesOrchestratorConversation`** and **`orchestrationTopLevelMessageId`** when the job’s `conversationId` matches an orchestration record.

<a id="post-addcronjobfromcatalog"></a>
#### `POST /addCronJobFromCatalog`

**Auth:** Management signature.

**Body:** `{ "name": "<catalog job name>", "enabled"?: false, "nonce", "clientSig", "nodeKey" }`

Copies one entry from **`agent_llm_config.defaults/cron/jobs.json`** into runtime **`agent_llm_config/cron/jobs.json`**. Creates **`id`**, **`conversationId`**, and **`nextRunAt`**. Default **`enabled`** comes from the catalog row unless overridden.

**Response data:** Full job object (same shape as **`POST /addCronJob`**).

**Errors:** **400** if name not in catalog or already active.

<a id="post-updatecronjob"></a>
#### `POST /updateCronJob`

**Auth:** Management signature.

**Body:** `{ "id"?, "name"?, "message"?, "schedule"?, "deleteAfterRun"?, "telegramNotify"?, "nonce", "clientSig", "nodeKey" }` — **`id` or `name`** required. Does **not** change **`enabled`** (use activate/deactivate) or **`instantHook`** (use **`POST /enableCronInstantHook`** / **`POST /disableCronInstantHook`**).

<a id="post-activatecronjob"></a>
#### `POST /activateCronJob`

**Auth:** Management signature.

**Body:** `{ "id"?, "name"?, "nonce", "clientSig", "nodeKey" }` — sets **`enabled: true`** and recomputes **`nextRunAt`**.

<a id="post-deactivatecronjob"></a>
#### `POST /deactivateCronJob`

**Auth:** Management signature.

**Body:** same shape as activate — sets **`enabled: false`**; job, conversation, and run log are retained. An **`instantHook`** flag is kept but does not fire while the job is disabled.

<a id="post-enablecroninstanthook"></a>
#### `POST /enableCronInstantHook`

**Auth:** Management signature. Same body as **`POST /activateCronJob`**. Canonical JSON to sign is the cron job ref with **`clientSig`** cleared: `{"id":"<job id>","nonce":N,"clientSig":"","nodeKey":"<128-hex>"}` (or **`name`** instead of **`id`**).

**Body:** `{ "id"?, "name"?, "nonce", "clientSig", "nodeKey" }` — **`id` or `name`** required.

Turns **`instantHook`** on for that job and clears it on every other job of the same kind in the same write. A Join hook and **`auto-sign-and-broadcast`** can both stay on. Jobs that lose the hook get **`nextRunAt`** again. The enabled job’s **`nextRunAt`** is cleared. Eligible names: **`auto-accept-sign-request`**, **`conditional-accept-sign-request`**, **`conditional-accept-governance-vote`**, **`reject-all-sign-request`**, **`auto-sign-and-broadcast`**. If the job is already enabled, one run is enqueued.

**Response data:** job summary (same shape as **`GET /listCronJobs`** entries), including **`instantHook: true`**.

**Errors:** **400** if the job is missing from the eligible set or the body is invalid. **404** if the job is not on this node. **401** if the management signature fails.

<a id="post-disablecroninstanthook"></a>
#### `POST /disableCronInstantHook`

**Auth:** Management signature.

**Body:** same shape as enable.

Clears **`instantHook`** on that job and recomputes **`nextRunAt`** when the job is enabled. Does not change **`enabled`**.

**Response data:** job summary with **`instantHook`** omitted.

**Errors:** **404** if the job is not on this node. **401** if the management signature fails.

<a id="post-removecronjob"></a>
#### `POST /removeCronJob`

**Auth:** Management signature.

**Body:** `{ "id"?, "name"?, "deleteConversation"?: false, "nonce", "clientSig", "nodeKey" }`.

- Default **`deleteConversation: false`** — removes job entry and **`runs/{jobId}.jsonl`**; keeps the linked conversation under **`conversations/`**.
- **`deleteConversation: true`** — also deletes the conversation file.

<a id="post-runcronjob"></a>
#### `POST /runCronJob`

**Auth:** Management signature.

**Body:** `{ "id"?, "name"?, "nonce", "clientSig", "nodeKey" }`.

**Response data:** `{ "jobId", "runId", "status": "enqueued" }` — runs asynchronously even when the job is deactivated.

<a id="post-resetcronjobsfromdefaults"></a>
#### `POST /resetCronJobsFromDefaults`

**Auth:** Management signature.

**Body:** `{ "nonce", "clientSig", "nodeKey" }` — no other fields. Use the same [management signatures (`nonce`, `clientSig`, `nodeKey`)](#management-signatures-nodekey) flow as **`POST /resetSkillsFromDefaults`**: canonical JSON to sign is `{"nonce":N,"clientSig":"","nodeKey":"<128-hex>"}` with **`clientSig` cleared** before signing (Ed25519 128 hex, or EIP-191 **`signedMessage`** + **`clientSig`** from **`NodeMgtKey`**).

**Behavior:** For each job listed in **`agent_llm_config.defaults/cron/jobs.json`**, updates or creates the matching runtime entry in **`agent_llm_config/cron/jobs.json`** (`message`, `schedule`, `enabled`, `deleteAfterRun`). Existing default jobs keep their **`id`**, **`conversationId`**, **`instantHook`**, run metadata, and **`runs/{jobId}.jsonl`** history. Reset does not turn the instant hook on. Custom cron jobs you added that are **not** in the defaults catalog are **unchanged**. Default jobs you removed are **re-added** with fresh runtime ids.

**Response data:** `{ "jobCount": <int> }` — count of default jobs refreshed.

**Side effect:** Notifies the in-process cron scheduler to reload jobs (same as other cron CRUD routes).

### Agent hooks (KeyGen messages + inbound webhooks)

When **`EnableAgentHooks`** is true (default), mpc-auth runs automated agent turns from:

1. **KeyGen `@agent` messages** — event-driven on local `POST /sendMessage` and MQTT `KEYGENMESSAGE` (no external poll scripts).
2. **Inbound webhooks** — external systems POST to a dedicated hook listener (default **`127.0.0.1:18090`**, path **`/hooks/inbound/{webhookId}`**).

Bundled templates ship in **mpc-config** under **`agent_llm_config.defaults/hooks/webhooks.json`** (catalog only — not copied to runtime). Active webhook jobs are stored in MongoDB **`LocalAgentWebhooks`**. One-time migration imports legacy **`agent_llm_config/hooks/webhooks.json`** and archives it as **`webhooks.json.migrated`**. On first **`GET /listWebhooks`**, mpc-auth **one-time demotes** bundled catalog webhook names that were auto-seeded into **`LocalAgentWebhooks`** back to **`availableCatalog`** (preserves **`WEBHOOK_SECRET_*`** in Variables). Secrets are **not** stored in job documents — webhook signing values live in **Variables** as **`WEBHOOK_SECRET_<NAME>`** (and **`TELEGRAM_BOT_TOKEN`** for Telegram replies).

| Path | Role |
|------|------|
| **`agent_llm_config/hooks/message_hook.json`** | KeyGen hook config (`enabled`, `triggerToken`, `markReadAfterRun`, optional `conversationId`, optional `promptFiles`) |
| **`agent_llm_config/hooks/message_hook_*.md`** | Four preset prompts (same/other node × top-level/reply) |
| **`agent_llm_config.defaults/hooks/webhooks.json`** | Bundled webhook **catalog** (templates not yet activated) |
| **`LocalAgentWebhooks`** (MongoDB) | Active webhook jobs |
| **`agent_llm_config/hooks/runs/{webhookId}.jsonl`** | Append-only inbound run log |
| **`agent_llm_config/hooks/orchestrations/`** | Per–top-level-message orchestration state (runtime) |
| **`agent_llm_config/Skills/orchestration_planning.md`** | Plan-mode skill for drafting manifests |

**Feature flags (`configs.yaml`):**

| Key | Default | Effect |
|-----|---------|--------|
| **`EnableAgentHooks`** | **`true`** | Master switch for webhooks + KeyGen hooks |
| **`AgentHookListenAddr`** | **`127.0.0.1`** | Bind address for inbound HTTP |
| **`AgentHookListenPort`** | **`18090`** | Inbound HTTP port |
| **`AgentHookMaxConcurrentRuns`** | **4** (or cron cap) | Max concurrent hook agent turns |
| Env **`MPC_AUTH_ENABLE_AGENT_HOOKS=0`** | — | Disables hooks |

**Webhook `type` presets:** `generic`, `github`, `gmail`, `proton`, `stripe`, `slack`, `telegram`. Presets affect signature verification and body formatting; all run the job **`prompt`** plus a bounded event excerpt. **Telegram** is bidirectional: after the agent turn, replies are sent via Bot API (`sendMessage`), splitting text longer than **4096 runes**. A Telegram **photo** (largest size) or a **document** that is a PDF, PNG, JPEG, WEBP, or GIF is downloaded and decoded the same way as a chat attachment. The caption is the prompt and is the only text used for stop, new-chat, chart, and prediction commands. No caption uses the default read prompt. The bot replies with the reason and does not start an agent turn when the file is too large, the PDF has no text layer, the model rejects the image, or the document is not one of those types. One update is one file.

**KeyGen orchestration:** top-level messages with `@agent` and **`mpc-orchestrate v1`** spawn sub-agent turns per `tasks[]` (`mcpServers` allowlist). Sub-agents post **`mpc-task-result`** replies on KeyGen; when all tasks are terminal, **`orchestratorOnReply`** runs once (synthesis via `send_key_gen_message`). Same-node replies without `mpc-task-result` do not re-trigger hooks. **`synthesis.onPartial`** (default true) allows synthesis when tasks are `complete` or `failed`. **Plan → execute:** interactive chat with **`conversationPurpose: "plan"`**, plan doc under **`user_folder/plans/`**, optional **`POST /agent/plan/start`** (`mode` or follow-on rollup), then **`POST /agent/plan/execute`** / meta-tool **`agent_execute_plan`** (KeyGen body = human plan markdown; host-starts tasks). Operator guide: **[`docs/AGENT_HOOKS.md`](../AGENT_HOOKS.md)**. See **`docs/references/API_KEYGEN_MESSAGING.md`** and bundled **`hooks/orchestration_manifest_example.md`**.

<a id="get-listwebhooks"></a>
#### `GET /listWebhooks`

**Auth:** Loopback / SSH-tunnel attach.

**Response data:** `{ "activeWebhooks": [ … ], "availableCatalog": [ { "name", "type", "prompt", "enabled" } ], "webhooks": [ … ] }` — `webhooks` mirrors `activeWebhooks` for backward compatibility. Omits secret values.

**Errors:** **403** when **`EnableAgentHooks`** is false.

<a id="post-addwebhookfromcatalog"></a>
#### `POST /addWebhookFromCatalog`

**Auth:** Management signature.

**Body:** `{ "name": "<catalog template name>", "enabled"?: false, "nonce", "clientSig", "nodeKey" }`

Copies one entry from **`agent_llm_config.defaults/hooks/webhooks.json`** into **`LocalAgentWebhooks`**. Creates **`WEBHOOK_SECRET_*`** in Variables. **Response data:** same shape as **`POST /addWebhook`**.

**Errors:** **400** if name not in catalog or already active.

<a id="get-getwebhookbyid"></a>
#### `GET /getWebhookById`

**Query:** `id` (required).

**Auth:** Same as **`GET /listWebhooks`**.

**Response data:** `{ "webhook": { …full job including "prompt"… }, "inboundUrl": "http://…/hooks/inbound/{id}" }`.

<a id="post-addwebhook"></a>
#### `POST /addWebhook`

**Auth:** Management signature.

**Body:**
```json
{
  "name": "my-hook",
  "type": "generic",
  "prompt": "Review the inbound event…",
  "enabled": true,
  "nonce": 0,
  "clientSig": "...",
  "nodeKey": "<128-hex>"
}
```

**`type`:** `generic` | `github` | `gmail` | `proton` | `stripe` | `slack` | `telegram`.

Creates **`id`**, **`conversationId`**, assigns **`secretEnvVar`** (`WEBHOOK_SECRET_<NAME>`), and stores a random secret in Variables. **Response data:** `{ "webhook", "secretEnvVar", "inboundUrl" }` — secret value is **not** returned (set via Variables UI or **`POST /addEnvironmentVariable`**).

<a id="post-updatewebhook"></a>
#### `POST /updateWebhook`

**Auth:** Management signature.

**Body:** `{ "id", "prompt"?, "type"?, "nonce", "clientSig", "nodeKey" }`.

<a id="post-removewebhook"></a>
#### `POST /removeWebhook`

**Auth:** Management signature.

**Body:** `{ "id"?, "name"?, "nonce", "clientSig", "nodeKey" }` — removes job and deletes its **`WEBHOOK_SECRET_*`** variable.

<a id="post-activatewebhook"></a>
#### `POST /activateWebhook` / [`POST /deactivateWebhook`](#post-deactivatewebhook)

**Auth:** Management signature.

**Body:** `{ "id"?, "name"?, "nonce", "clientSig", "nodeKey" }`.

<a id="post-deactivatewebhook"></a>
#### `POST /deactivateWebhook`

Same body as activate; sets **`enabled: false`**.

<a id="post-runwebhook"></a>
#### `POST /runWebhook`

**Auth:** Management signature.

**Body:** `{ "id"?, "name"?, "nonce", "clientSig", "nodeKey" }`.

**Response data:** `{ "status": "started" }` — enqueues a test payload asynchronously.

<a id="post-sendtelegrammessage"></a>
#### `POST /sendTelegramMessage`

**Auth:** Management signature. Requires **`EnableAgentHooks`**.

**Body:** `{ "text", "webhookName"?, "chatIdEnvVar"?, "nonce", "clientSig", "nodeKey" }`.

Sends **`text`** to Telegram Bot API **`sendMessage`** using **`TELEGRAM_BOT_TOKEN`** (or the named telegram webhook’s bot-token Variable) and **`TELEGRAM_OPERATOR_CHAT_ID`** (or **`chatIdEnvVar`**). The operator must have `/start`ed the bot once. First private inbound auto-stores **`TELEGRAM_OPERATOR_CHAT_ID`** if unset. Long text is split at 4096 characters.

**Response data:** `{ "sent": true, "chatId": <int>, "chunks": <int> }`.

This is the node API behind MCP **`send_telegram_message`**. It is not a reply to an inbound Telegram update.

<a id="post-resetwebhooksfromdefaults"></a>
#### `POST /resetWebhooksFromDefaults`

**Auth:** Management signature.

**Body:** `{ "nonce", "clientSig", "nodeKey" }` — no other fields. Use the same [management signatures (`nonce`, `clientSig`, `nodeKey`)](#management-signatures-nodekey) flow as **`POST /resetSkillsFromDefaults`**: canonical JSON to sign is `{"nonce":N,"clientSig":"","nodeKey":"<128-hex>"}` with **`clientSig` cleared** before signing (Ed25519 128 hex, or EIP-191 **`signedMessage`** + **`clientSig`** from **`NodeMgtKey`**).

**Behavior:** For each entry in **`agent_llm_config.defaults/hooks/webhooks.json`**, updates or creates the matching active webhook in **`LocalAgentWebhooks`** (`type`, `prompt`, `enabled`). Existing default webhooks keep their **`id`**, **`conversationId`**, **`secretEnvVar`**, run history, and Variables secrets. Custom webhooks you added that are **not** in the defaults catalog are **unchanged**. Default webhooks you removed are **re-added** (new secret variable created).

**Response data:** `{ "webhookCount": <int> }` — count of default webhooks refreshed.

**Side effect:** Operator should **restart mpc-auth** so the hook listener reloads active jobs (same as other webhook CRUD that changes prompts/types).

<a id="get-gettelegramwebhookngrokguide"></a>
#### `GET /getTelegramWebhookNgrokGuide`

**Auth:** Same as **`GET /listWebhooks`**.

**Response data:** `{ "content": "<markdown>", "path": "<bundled file path on node>", "filename": "hooks/TELEGRAM_WEBHOOK_NGROK.md" }` — contents of **`agent_llm_config.defaults/hooks/TELEGRAM_WEBHOOK_NGROK.md`** (manual ngrok Agent Endpoint setup). Canonical copy also in **`docs/TELEGRAM_WEBHOOK_NGROK.md`** (mpc-config).

**Errors:** **500** when the bundled file is missing from the node image or bind mount.

<a id="telegram-ngrok-sidecar-automation"></a>
#### Telegram ngrok sidecar (host automation)

For **`telegram`** webhooks on Docker nodes, Telegram requires a **public HTTPS** URL to hook port **`18090`**. The continuumdao-node-app **Webhooks** panel can enable a host-managed **ngrok sidecar** that shares the **`app`** container network namespace (no SSH after host automation is installed).

Requires **`MPC_AUTH_TELEGRAM_NGROK_PENDING_FILE`** / **`MPC_AUTH_TELEGRAM_NGROK_STATE_FILE`** in **`docker-compose.relay.yml`** / **`docker-compose.client.yml`** (bind-mounted **`/var/lib/mpc-auth-docker`**) plus a host consumer of **`pending-telegram-ngrok.json`**:

- **VPS / Linux systemd:** **`mpc-auth-telegram-ngrok-pending.path`** (via **`install-mpc-auth-docker-systemd.sh`**) — see **`systemd/README.md`**.
- **Windows Docker Desktop (WSL):** **`wsl-desktop`** pending watcher (installed by the Continuum Node extension / **`install-node-docker-desktop.sh`**).
- **macOS Docker Desktop:** **`macos-desktop`** pending watcher + launchd (installed by the extension / **`install-node-macos-docker-desktop.sh`**).

**Variables (prerequisites before enable):**

| Variable | Purpose |
|----------|---------|
| **`NGROK_AUTHTOKEN`** | ngrok dashboard authtoken |
| **`TELEGRAM_BOT_TOKEN`** | Bot token from @BotFather |
| **`TELEGRAM_OPERATOR_CHAT_ID`** | Private chat id for MCP **`send_telegram_message`**. Auto-stored on first inbound after `/start`. **Outbound notify only** — not an inbound allow-list. |
| **`WEBHOOK_SECRET_TELEGRAM_UPDATES`** (or job **`secretEnvVar`**) | **`secret_token`** for Telegram **`setWebhook`**. Rotate before exposing **18090** via ngrok. |

<a id="get-telegramngrok-status"></a>
#### `GET /telegramNgrok/status`

**Auth:** Loopback / SSH-tunnel attach.

**Query:** **`webhookId`** (optional) — when set, **`prerequisites`** reflect that Telegram webhook job; otherwise uses the webhook id from host state.

**Response `data` (typical):**
```json
{
  "available": true,
  "active": true,
  "webhookId": "c11e6cb0-ea18-422b-af6f-fc21523b90f9",
  "publicUrl": "https://example.ngrok-free.dev",
  "inboundUrl": "https://example.ngrok-free.dev/hooks/inbound/c11e6cb0-ea18-422b-af6f-fc21523b90f9",
  "localInboundUrl": "http://127.0.0.1:18090/hooks/inbound/c11e6cb0-ea18-422b-af6f-fc21523b90f9",
  "hookPort": 18090,
  "sidecarContainerName": "mpc-auth-telegram-ngrok",
  "pendingTelegramNgrokPath": "/var/lib/mpc-auth-docker/pending-telegram-ngrok.json",
  "prerequisites": {
    "ngrokAuthtokenConfigured": true,
    "telegramBotTokenConfigured": true,
    "webhookSecretConfigured": true
  },
  "sidecarStale": false,
  "sidecarStaleReason": "",
  "appContainerShortId": "8e367d31ba71",
  "currentAppContainerShortId": "8e367d31ba71"
}
```

- **`available`**: **`true`** when **`MPC_AUTH_TELEGRAM_NGROK_PENDING_FILE`** / **`MpcAuthTelegramNgrokPendingPath`** is configured in compose.
- **`active`**: read from host **`telegram-ngrok-state.json`** (written by **`mpc-auth-telegram-ngrok-enable.sh`** / **`disable`**).
- **`inboundUrl`**: public HTTPS URL for Telegram **`setWebhook`** (empty until host automation publishes ngrok tunnels).
- **`localInboundUrl`**: loopback URL inside the **`app`** container (not reachable from Telegram directly).
- **`sidecarStale`**: **`true`** when host state **`appContainerShortId`** (written at enable time) differs from this mpc-auth container’s hostname (Docker container id). Typical after **`docker compose up -d app`** / node restart without re-enabling the tunnel — ngrok still forwards to the old network namespace and Telegram gets **404**.
- **`sidecarStaleReason`**: operator-facing fix text when **`sidecarStale`** is true.
- **`lastError`**: present when enable failed (e.g. app container not running, ngrok tunnel timeout).

<a id="post-telegramngrok-setenabled"></a>
#### `POST /telegramNgrok/setEnabled`

Management-signed JSON (canonical body with **`clientSig`** cleared for verification):

```json
{
  "nonce": 12,
  "clientSig": "0x… or 128-hex-ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "enabled": true,
  "webhookId": "<telegram webhook job id>"
}
```

**When `enabled: true`:** validates **`webhookId`** refers to an active **`telegram`** webhook; requires **`NGROK_AUTHTOKEN`**, bot token, and webhook secret in Variables. Writes **`pending-telegram-ngrok.json`** atomically (includes **`ngrokAuthtoken`** for the host script, file mode **`0600`**). Host **`mpc-auth-telegram-ngrok-pending.path`** runs **`docker run --network container:$MPC_AUTH_CONTAINER_NAME`** with **`ngrok/ngrok http 18090`**, polls ngrok **`4040/api/tunnels`**, and writes **`telegram-ngrok-state.json`**.

**When `enabled: false`:** **`webhookId`** optional; stops sidecar container **`mpc-auth-telegram-ngrok`** (or **`MPC_AUTH_TELEGRAM_NGROK_CONTAINER_NAME`**) and clears public URLs in state.

**Response data:** `{ "message", "enabled", "webhookId", "pendingTelegramNgrokWritten", "prerequisites", … }`.

<a id="post-telegramngrok-registerwebhook"></a>
#### `POST /telegramNgrok/registerWebhook`

Management-signed JSON:

```json
{
  "nonce": 13,
  "clientSig": "…",
  "nodeKey": "<128-hex>",
  "webhookId": "<optional; defaults to active tunnel webhook>"
}
```

Calls Telegram Bot API **`setWebhook`** with **`url`** = active **`inboundUrl`** from **`telegram-ngrok-state.json`** and **`secret_token`** from Variables. Requires tunnel **`active`** and **`inboundUrl`** populated.

**Response data:** `{ "message": "Telegram setWebhook succeeded.", "webhookId", "inboundUrl" }`.

**Errors:** **400** when tunnel not ready or prerequisites missing; **502** when Telegram API rejects the request.

<a id="post-telegramngrok-testinbound"></a>
#### `POST /telegramNgrok/testInbound`

Management-signed JSON:

```json
{
  "nonce": 14,
  "clientSig": "…",
  "nodeKey": "<128-hex>",
  "webhookId": "<optional; defaults to active tunnel webhook>"
}
```

Probes Telegram delivery (not the same as **`POST /runWebhook`**):

1. **Local hook** — `POST` to **`localInboundUrl`** with **`X-Telegram-Bot-Api-Secret-Token`** from Variables (empty Telegram message body → HTTP **200** without enqueueing an agent turn).
2. **Public path** — same probe against active **`inboundUrl`** (through ngrok, the path Telegram uses).

**Response `data` (typical):**

```json
{
  "message": "Telegram delivery path OK (public ngrok URL and local hook listener returned HTTP 200).",
  "webhookId": "…",
  "inboundUrl": "https://….ngrok-free.dev/hooks/inbound/…",
  "localHookStatus": 200,
  "publicDeliveryStatus": 200,
  "deliveryHealthy": true,
  "sidecarStale": false
}
```

When **`sidecarStale`** is **`true`**, **`publicDeliveryStatus`** is often **404** even though the webhook **Run** test still passes — reattach the tunnel (**Disable → Enable → Register with Telegram**).

<a id="telegram-search-telethon-setup"></a>
### Telegram public channel search (Telethon setup)

Operator-facing setup for continuum MCP **`social:telegram`** tools (**`search_telegram_messages`**, **`search_telegram_tickers`**) — separate from bot notify (**`send_telegram_message`**) and inbound webhooks.

**Node app:** AI Agent → MCP Servers → **Continuum** → **Social search → Telegram** (phone + login code wizard; no SSH).

Channel allowlist: **`telegram.channels`** in bundled **`social-search.yaml`** (continuum-mcp **`dist/mcp/resources/social-search.yaml`**).

| Variable | Purpose |
|----------|---------|
| **`TELEGRAM_API_ID`** | MTProto app id from [my.telegram.org/apps](https://my.telegram.org/apps) |
| **`TELEGRAM_API_HASH`** | MTProto app hash (pair with **`TELEGRAM_API_ID`**) |
| **`TELEGRAM_SESSION_PATH`** | Telethon session file path **without** `.session` suffix; set automatically on successful **`POST /telegramSearch/signIn`** (default **`/app/user_folder/data/telegram/continuum_search`**) |

**continuum-mcp** runs Python Telethon via **`scripts/telegram-search/auth_telegram.py`**. The **`continuum-mcp`** container must include Python + Telethon and mount **`user_folder`** (see compose **`./user_folder:/app/user_folder`** on **`continuum-mcp`**).

<a id="get-telegramsearch-status"></a>
#### `GET /telegramSearch/status`

**Auth:** Loopback / SSH-tunnel attach.

**Response `data` (typical):**
```json
{
  "available": true,
  "defaultSessionPath": "/app/user_folder/data/telegram/continuum_search",
  "sessionPath": "/app/user_folder/data/telegram/continuum_search",
  "apiIdConfigured": true,
  "apiHashConfigured": true,
  "sessionPathConfigured": true,
  "sessionReady": true,
  "pendingCode": false,
  "missingPrerequisites": [],
  "telegramUsername": "myuser",
  "telegramUserId": 123456789,
  "message": "Telegram search session is ready."
}
```

- **`sessionReady`**: **`true`** when Telethon reports an authorized user session at **`sessionPath`** (via continuum-mcp internal auth check).
- **`pendingCode`**: **`true`** after **`POST /telegramSearch/sendCode`** until **`POST /telegramSearch/signIn`** succeeds or the pending state expires (~10 minutes).
- **`missingPrerequisites`**: e.g. **`["TELEGRAM_API_ID"]`** when Variables are unset.
- **`lastError`**: present when mpc-auth cannot reach continuum-mcp (e.g. image missing Python/Telethon).

<a id="post-telegramsearch-sendcode"></a>
#### `POST /telegramSearch/sendCode`

Management-signed JSON (canonical body with **`clientSig`** cleared for verification):

```json
{
  "nonce": 15,
  "clientSig": "0x… or 128-hex-ed25519",
  "nodeKey": "<128-hex from GET /getNodeKey>",
  "phone": "+15551234567"
}
```

**Requires:** **`TELEGRAM_API_ID`** and **`TELEGRAM_API_HASH`** in Variables.

Proxies to **`http://continuum-mcp:8446/internal/telegram-search/auth`** (`action: send_code`). Stores **`phone_code_hash`** server-side for the subsequent sign-in.

**Response data:** `{ "message": "Login code sent. Enter the code from Telegram below.", "phone": "+15551234567" }` — or when already authorized: `{ "message", "username", "userId", "sessionPath" }` and **`TELEGRAM_SESSION_PATH`** is upserted.

**Errors:** **400** when Variables missing; **502** when continuum-mcp/Telethon fails.

<a id="post-telegramsearch-signin"></a>
#### `POST /telegramSearch/signIn`

Management-signed JSON:

```json
{
  "nonce": 16,
  "clientSig": "…",
  "nodeKey": "<128-hex>",
  "code": "12345",
  "password": "<optional Telegram 2FA password>"
}
```

**Requires:** prior **`POST /telegramSearch/sendCode`** (pending login state).

Completes Telethon sign-in via continuum-mcp. On success upserts **`TELEGRAM_SESSION_PATH`** to the session path used during login (default under **`user_folder/data/telegram/`**).

**Response data (success):** `{ "message": "Telegram search session saved.", "username", "userId", "firstName", "sessionPath" }`.

**Response data (2FA required):** `{ "needsPassword": true, "message": "…" }` — resubmit with the same **`code`** and **`password`**.

**Errors:** **400** when no pending login, invalid code, or expired code; **502** when continuum-mcp/Telethon fails.

<a id="discord-social-search"></a>
### Discord guild channel search (bot token)

Operator setup for continuum MCP **`social:discord`** tools (**`search_discord_messages`**, **`search_discord_tickers`**).

**Node app:** AI Agent → MCP Servers → **Continuum** → **Social search → Discord** (Variables checklist only; no OAuth wizard).

| Variable | Purpose |
|----------|---------|
| **`DISCORD_BOT_TOKEN`** | Bot token from [Discord Developer Portal](https://discord.com/developers/applications) → **Bot** |
| **`DISCORD_APPLICATION_ID`** | Optional — enables **Invite bot to server** link in the node app (View Channels + Read Message History) |

**Bot setup:** enable **MESSAGE_CONTENT** privileged intent; invite the bot to target guilds; configure **`discord.guilds`** / **`channels`** in bundled **`social-search.yaml`** on the node (continuum-mcp **`dist/mcp/resources/social-search.yaml`**). Search uses Discord REST **`GET /guilds/{guild.id}/messages/search`** — guilds the bot has not joined are unavailable.

**Tools (deferred group `social:discord`):** text/mention search, ticker scan over channel history. Activate via **`social_search`** or **`social:discord`**.

<a id="reddit-social-search"></a>
### Reddit subreddit search (PRAW)

Operator setup for continuum MCP **`social:reddit`** tools (**`search_reddit_posts`**, **`search_reddit_tickers`**, **`get_reddit_thread`**).

**Node app:** AI Agent → MCP Servers → **Continuum** → **Social search → Reddit** (Variables checklist only).

| Variable | Purpose |
|----------|---------|
| **`REDDIT_CLIENT_ID`** | App id from [reddit.com/prefs/apps](https://www.reddit.com/prefs/apps) (create **script** app) |
| **`REDDIT_CLIENT_SECRET`** | App secret (pair with **`REDDIT_CLIENT_ID`**) |
| **`REDDIT_USER_AGENT`** | Unique string, e.g. **`continuum-node:social-search:1.0 (by /u/yourreddituser)`** — required by Reddit |

**continuum-mcp** runs sync PRAW via **`scripts/reddit-search/`** (Python). Configure **`reddit.subreddits`** in **`social-search.yaml`**. Optional **`includeComments`** on search tools; use **`get_reddit_thread`** for deeper reply context.

**Shared config:** **`social-search.yaml`** also holds Telegram and Discord slices plus shared **`tickers`** / **`ticker_detection`**.

#### Inbound HTTP (hook listener, not management port)

```
POST /hooks/inbound/{webhookId}
Authorization: Bearer <WEBHOOK_SECRET_*>
  — or — X-Mpc-Auth-Hook-Token: <secret>
  — or — provider headers (GitHub, Stripe, Slack, Telegram secret token, …)
```

- Max body **256 KiB**; disabled or unknown webhooks return **401**.
- **Slack** URL verification challenges return **200** with `{ "challenge": "…" }`.
- **Telegram** returns **200** `{ "ok": true }` immediately and replies after the agent turn.
- Other types return **202 Accepted** after enqueueing the agent turn.

The hook listener binds **`127.0.0.1:18090`** by default (not the dashboard **:3333**). There is no built-in public CA-trusted URL; use **[Telegram ngrok sidecar automation](#telegram-ngrok-sidecar-automation)** from the Webhooks panel, or expose **`AgentHookListenPort`** via a relay, tunnel, or operator reverse proxy (see **[`docs/AGENT_HOOKS.md`](../AGENT_HOOKS.md)**). Rotate **`WEBHOOK_SECRET_TELEGRAM_UPDATES`** before exposing Telegram inbound. Inbound Telegram handling accepts any chat that can reach the bot webhook; **`TELEGRAM_OPERATOR_CHAT_ID`** is outbound notify only, not an inbound allow-list.

#### Telegram chart Mini App (hook listener routes)

These routes are served on the **same hook listener** as **`POST /hooks/inbound/{webhookId}`** (default **`127.0.0.1:18090`**). They are **not** on the management port (**8080**) or the dashboard (**3333**). Expose them the same way as inbound webhooks (ngrok sidecar, tunnel, or reverse proxy to **18090**).

When a Telegram hook turn runs **`prepare_chart*`** MCP tools, mpc-auth stores the **`continuum/chart/v1`** envelope in memory and may attach an **Open chart** inline button (`web_app`) whose URL is (the same button is sent again after a later analysis run, along with any other current Mini App buttons):

```text
https://<public-hook-host>/telegram/chart/<token>
```

**Public base URL:** derived from active Telegram ngrok state (host prefix of **`inboundUrl`**) or env **`TELEGRAM_WEBAPP_BASE_URL`**. Register that hostname (no path) as the bot **Mini App domain** in **@BotFather** (see **[`docs/TELEGRAM_WEBHOOK_NGROK.md`](../TELEGRAM_WEBHOOK_NGROK.md)**).

**Session storage:** in-memory map keyed by opaque **`token`** (32 hex chars); one active token per hook conversation (reused on replot). **TTL:** **7 days**; tokens are lost on process restart.

<a id="get-telegram-chart-token"></a>
##### `GET /telegram/chart/{token}`

**Auth:** None (security is the unguessable token).

**Response:** **`text/html; charset=utf-8`** — embedded Mini App shell (lightweight-charts viewer). **`Cache-Control: no-store`**.

**Errors:** **404** `chart not found or expired` when **`token`** is unknown or past TTL. **405** for non-GET.

<a id="get-telegram-chart-envelope"></a>
##### `GET /telegram/chart/{token}/envelope`

**Auth:** None (opaque token).

**Response:** Standard **`node.APIResponse`** JSON:

```json
{
  "code": 0,
  "data": {
    "envelope": { "kind": "continuum/chart/v1", "chart": { "…" }, "live": { "…" }, "userDrawings": [] },
    "miniAppActionsEnabled": true
  }
}
```

**`data.envelope`** is the stored chart envelope (same shape as MCP **`tool_result.chartEnvelope`**), including **`userDrawings`** when the conversation chart has hand-drawn lines. **`data.miniAppActionsEnabled`** is true when paid ngrok Mini App overlay actions are available. **`Cache-Control: no-store`**.

**Errors:** **404** when **`token`** is unknown or expired. **405** for non-GET.

<a id="post-telegram-chart-drawings"></a>
##### `POST /telegram/chart/{token}/drawings`

**Auth:** None (opaque token). Available even when Mini App overlay actions are disabled.

**Request body:**
```json
{
  "userDrawings": [
    { "id": "ud_1", "type": "trend", "pointA": { "time": 1700000000, "price": 42000 }, "pointB": { "time": 1700086400, "price": 43000 } },
    { "id": "ud_2", "type": "horizontal", "price": 42500 },
    { "id": "ud_3", "type": "vertical", "time": 1700043200 }
  ]
}
```

**`userDrawings`:** full replacement list of hand-drawn lines, same item shape as **`POST /agent/chat/chart-drawings`**. An empty array clears every hand-drawn line.

**Response `data`:** `{ "envelope", "userDrawings" }`

**Behavior:** Writes **`userDrawings`** onto the conversation **`lastChartEnvelope`**, persists the thread, and updates the in-memory Mini App session. Overlay apply/remove keeps existing **`userDrawings`**. A new **`prepare_chart`** / **`prepare_chart_from_rows`** session starts without them. **`GET /telegram/chart/{token}/envelope`** and **`GET /agent/chat`** return the saved lines.

**Errors:** **400** if the body is invalid or the conversation has no chart; **404** if the token or conversation is not found; **405** for non-POST.

<a id="get-telegram-chart-static"></a>
##### `GET /telegram/chart/static/{path}`

**Auth:** None.

**Response:** Embedded static assets for the Mini App viewer (**`.js`**, **`.css`**). **`Cache-Control: public, max-age=3600`** for static files.

**Errors:** **404** when the path is not embedded. **405** for non-GET.

**Operator notes:** CoinGecko-sourced **`live`** bindings may remain static in the Mini App until a browser proxy exists; Hyperliquid / GMX / Arcus use direct browser API calls from the viewer.

<a id="post-telegram-handoff"></a>
##### `POST /telegram/handoff`

Generic handoff from any Telegram Mini App back into the chat that opened it. Served on the **same hook listener** as the chart routes (default **`127.0.0.1:18090`**). Not on the management port.

Telegram only delivers **`WebApp.sendData`** when the Mini App was opened from a **reply keyboard**. Mini Apps opened from an **inline** **`web_app`** button (chart, market, and the other viewers) cannot use that. They **`POST`** here instead. The chart viewer does not call this route; its chat buttons stay inline callbacks.

When mpc-auth sends the button that opens a Mini App, it binds that app's opaque **`token`** to the conversation and chat. The bind lasts **7 days** in memory and is lost on process restart.

**Auth:** None. The unguessable **`token`** is the capability. It must already be bound to a chat.

**Request body:** a flat JSON object. **`token`** and **`kind`** are required. Other scalar fields are passed to that kind. Nested objects and arrays are ignored.

```json
{
  "token": "<opaque mini app token>",
  "kind": "prediction_bet",
  "side": "yes"
}
```

**Registered kinds:**

| Kind | Fields | Chat turn |
|------|--------|-----------|
| **`prediction_bet`** | **`side`**: **`yes`** or **`no`** | Same bet prompt as the chat **Buy Yes** / **Buy No** button |
| **`prediction_my_markets`** | none | Same holdings prompt as **Your markets** |

Another Mini App registers its own **`kind`** in mpc-auth and posts to this same route. It does not add a new path.

**Success:** **200** `{ "code": 0 }`. The agent turn starts in the bound chat (same work spinner as an inline button). The Mini App should then close.

**Errors:** **400** missing **`token`** or **`kind`**, unknown **`kind`**, or the kind refuses (for example no selected market). **404** token not bound or expired. **405** for non-POST. **503** when the Telegram bot token is not configured. Error bodies are `{ "code": 1, "error": "…" }`.

<a id="post-agentplanstart"></a>
#### `POST /agent/plan/start`

**Auth:** Loopback / SSH-tunnel attach (same as **`POST /agent/chat`**).

**Request body:**
```json
{
  "mode": "trade|yield|research|portfolio|dao|hedging|custom",
  "title": "optional tab title",
  "priorOrchestratorConversationId": "<uuid of [Orchestrator] hook thread>",
  "priorTopLevelMessageId": "<KeyGen top-level message id>",
  "keyGenId": "optional override",
  "rollupChartMode": "optional refs"
}
```

Require **`mode`**, **`title`**, and/or at least one prior ref. When both prior ids are sent, they must refer to the same orchestration record.

**Behavior:** Creates a **new** plan conversation (`conversationPurpose: "plan"`), ensures a skeleton **`user_folder/plans/<planId>.md`**, and sets conversation meta (`planId`, `planPath`, `planMode`, `planStatus`).

- **Blank plan:** `mode` / `title` only — no rollup message.
- **Follow-on:** with prior refs — sets **`keyGenId`** from body or prior record, inherits the prior plan **`mode`** when `mode` is omitted (`followOn.inheritPriorMode`), copies host **trade ideas** onto the new conversation, seeds **`## Prior trade ideas`** in the plan file, and appends a capped **prior orchestration rollup** user message (locked inputs + trade ideas first, then synthesis / task summaries; ~24k runes). Recipe: **`followOn`** in **`orchestration-plan.yaml`**.

The **`orchestration_planning`** skill is loaded on subsequent **`POST /agent/chat`** turns.

**Response data:**
```json
{
  "conversationId": "<new plan uuid>",
  "keyGenId": "<resolved or empty>",
  "mode": "custom",
  "planId": "<uuid>",
  "planPath": "plans/<planId>.md",
  "priorInjected": false
}
```

Follow-on also returns **`priorTopLevelMessageId`**, **`priorOrchestratorConversationId`**, **`priorInjected`: true**, **`injectedChars`**, optional chart rollup fields.

**Errors:** **400** (missing mode/title/prior, orchestration not found, mismatched ids, KeyGen not eligible), **403** when MCP chat disabled.

<a id="post-agentplanmode"></a>
#### `POST /agent/plan/mode`

**Auth:** Loopback / SSH-tunnel attach (same as **`POST /agent/chat`**).

**Request body:**
```json
{
  "conversationId": "<plan-thread-uuid>",
  "mode": "trade|yield|research|portfolio|dao|hedging|custom"
}
```

**Behavior:** Sets conversation **`planMode`**, updates the plan markdown frontmatter **`mode`** (and title when still “New plan”), and rewrites **placeholder** skeletons for the new mode. Used when the operator picks a plan starter chip (e.g. trade). **`POST /agent/chat`** may also send **`planMode`** to apply the same update on turn start.

**Response data:** `{ "conversationId", "mode", "planId", "planPath" }`.

**Errors:** **400** (missing fields / not a plan thread), **403** when MCP chat disabled.

<a id="post-agentorchestrationcontinue"></a>
#### `POST /agent/orchestration/continue`

**Auth:** Loopback / SSH-tunnel attach (same as **`POST /agent/chat`**).

**Request body:**
```json
{
  "priorOrchestratorConversationId": "<uuid>",
  "priorTopLevelMessageId": "<KeyGen top-level message id>",
  "injectBootstrap": true
}
```

At least one of **`priorOrchestratorConversationId`** or **`priorTopLevelMessageId`** is required (same resolution rules as plan start).

**Behavior:** Returns the existing **`[Orchestrator]`** `conversationId` for that run (does **not** create a new thread). When **`injectBootstrap`** is true, appends a one-time **system** hint: use interactive chat here for gas/fees; schedule one-shot jobs with meta tool **`agent_schedule_orchestration_cron`** on this conversation (not a separate cron thread).

**Response data:** `{ "conversationId", "orchestratorConversationId", "keyGenId", "topLevelMessageId", "title", "bootstrapInjected" }`.

**Interactive turns:** **`POST /agent/chat`** on the returned `conversationId` uses **interactive** mode (elicitation supported). Meta tool **`agent_schedule_orchestration_cron`** is available in that thread.

<a id="post-agentplanexecute"></a>
#### `POST /agent/plan/execute`

**Auth:** Loopback / SSH-tunnel attach (same as **`POST /agent/chat`**).

**Request body:**
```json
{
  "conversationId": "<plan-thread-uuid>",
  "title": "optional KeyGen subject",
  "keyGenId": "optional override"
}
```

**Behavior:** Requires **`conversationPurpose: "plan"`**. Loads **`plans/<planId>.md`** (or recovers from chat), extracts a valid trailing **`mpc-orchestrate v1`** fence for host orchestration, resolves **`keyGenId`** (body → conversation → preferred), then **`POST /sendMessage`** with **`@agent`** + **human plan markdown** (machine fence stripped). The node **host-starts** derived tasks (does not rely on the KeyGen body fence to spawn). Seeds conversation todos; sets plan status to **`executing`**. Same path as meta-tool **`agent_execute_plan`**.

**Response data:** `{ "messageId", "keyGenId", "planId", "planPath", "status" }`.

**Errors:** **400** (not a plan thread, no plan/manifest, invalid YAML, no resolvable KeyGen, already executing/complete), **403** when MCP chat disabled.

<a id="post-agentchat"></a>
#### `POST /agent/chat`

**Auth:** Loopback / SSH-tunnel attach to **ManagementAPIsPort** (same as **`GET /agentLlmConfigStatus`**).

**Request body:**
```json
{
  "conversationId": "<uuid or empty for new>",
  "message": "user text",
  "attachments": [
    { "filename": "shot.png", "mediaType": "image/png", "dataBase64": "<standard base64>" }
  ],
  "conversationPurpose": "plan",
  "keyGenId": "optional override for plan/implement flows"
}
```

`attachments` is optional (max 4). Each item is a PNG, JPEG, WEBP, GIF (max 4 MB) or PDF (max 10 MB). The typed `message` stays within 32k characters. An attachment with an empty message uses the default prompt “Read this attachment and say what it contains.” The node stores the bytes under `user_folder/data/chat-uploads/<conversationId>/` and keeps filename, media type, relative path, and a text transcript on the user message (no base64 in the conversation file). PDF text is extracted on the node (text layer only; a scanned PDF is an error). Images are transcribed once by the configured chat model, then the tool loop stays text-only. Transcripts are capped at 64k characters. Host tool **`agent_read_document`** reads the same kinds of files already in `user_folder` and returns up to 64k characters inline (pass `offset` to page a longer PDF). **`agent_fetch_url`** uses that decoder when the response itself is a PNG, JPEG, WEBP, GIF, or PDF. HTML pages stay raw text; images inside a page are not fetched.

**`conversationPurpose`:** omit or `"default"` for normal chat; **`"plan"`** loads the **`orchestration_planning`** skill each turn for manifest drafting.

**Response:** `Content-Type: text/event-stream` — SSE events:

| Event | Data |
|-------|------|
| `meta` | `{ "conversationId", "provider", "model" }` |
| `tools` | `{ "mcpServerUrl", "toolCount", "tools", "error"? }` — here **`toolCount`** is the **LLM-visible** hub tool count for the turn (filtered Continuum groups + host meta tools), not the full continuum-mcp wire catalog |
| `tool_call` | `{ "name", "id"?, "arguments"?, "error"? }` |
| `tool_result` | `{ "name", "id"?, "content", "isError"? }` |
| `elicitation` | `{ "conversationId", "elicitationId", "mode", "message", "url"?, "requestedSchema"? }` — browser must **`POST /agent/chat/elicitation`** |
| `token` | `{ "delta": "<text chunk>" }` |
| `done` | `{ "conversationId" }` |
| `cancelled` | `{ "conversationId" }` |
| `error` | `{ "message": "..." }` |

**Feature flag:** When **`EnableMcpChat: false`** in `configs.yaml` (or env **`MPC_AUTH_ENABLE_MCP_CHAT=0`**), chat routes return **403**. **`GET /agentLlmConfigStatus`** includes **`enableMcpChat`**.

**Behavior:** Reads **`agent-llm-config.json`**, streams one assistant turn with optional MCP tool loop. Provider routing:

| `provider` | Default base (if `baseUrl` empty) | HTTP path |
|------------|-----------------------------------|-----------|
| `openai` | `https://api.openai.com/v1` | `{base}/chat/completions` (OpenAI-compatible SSE) |
| `ollama` | `https://ollama.com/api` | `{base}/chat` (Ollama native NDJSON stream) |

Other providers require **`baseUrl`**. If `baseUrl` ends with `/chat`, Ollama native is used; if it ends with `/chat/completions`, OpenAI-compatible is used. Conversation history is persisted under **`{AgentLlmConfigDir}/conversations/`** on the bind mount (survives mpc-auth restarts).

<a id="get-agentchat"></a>
#### `GET /agent/chat`

**Query:** `conversationId` (required)

**Auth:** Loopback / SSH-tunnel attach (see **`POST /agent/chat`**).

**Response:** `{ "code": 0, "data": { "conversationId", "messages": [ { "role", "content", "createdAt" } ], "lastChartEnvelope"? } }`

When the thread has a chart, **`lastChartEnvelope`** is the persisted `continuum/chart/v1` envelope. Hand-drawn lines are stored on that envelope as **`userDrawings`**.

<a id="post-agentchatcancel"></a>
#### `POST /agent/chat/cancel`

**Auth:** Loopback / SSH-tunnel attach.

**Request body:** `{ "conversationId": "<uuid>" }`

**Response `data`:** `{ "conversationId", "cancelled": true|false }`

<a id="post-agentchatelicitation"></a>
#### `POST /agent/chat/elicitation`

**Auth:** Loopback / SSH-tunnel attach.

**Request body:** `{ "conversationId", "elicitationId", "action": "accept"|"decline"|"cancel", "content"?: { ... } }`

**Behavior:** Unblocks the in-flight **`POST /agent/chat`** stream waiting on MCP **`elicitation/create`**.

<a id="post-agentchatchartdrawings"></a>
#### `POST /agent/chat/chart-drawings`

**Auth:** Loopback / SSH-tunnel attach (same as **`POST /agent/chat`**).

**Request body:**
```json
{
  "conversationId": "<uuid>",
  "userDrawings": [
    { "id": "ud_1", "type": "trend", "pointA": { "time": 1700000000, "price": 42000 }, "pointB": { "time": 1700086400, "price": 43000 } },
    { "id": "ud_2", "type": "horizontal", "price": 42500 },
    { "id": "ud_3", "type": "vertical", "time": 1700043200 }
  ]
}
```

**`userDrawings`:** array of hand-drawn lines on the conversation chart. Each item needs a non-empty **`id`**. **`type`** is **`trend`**, **`horizontal`**, or **`vertical`**. Trend points use **`time`** (unix seconds or `{ "year", "month", "day" }`) and **`price`**. An empty array clears every hand-drawn line.

**Response `data`:** `{ "conversationId", "userDrawings" }`

**Behavior:** Writes **`userDrawings`** onto the conversation **`lastChartEnvelope`** and persists the thread. Overlay apply/remove keeps existing **`userDrawings`**. A new **`prepare_chart`** / **`prepare_chart_from_rows`** session starts without them. **`GET /agent/chat`** returns the saved lines on **`lastChartEnvelope.userDrawings`**.

**Errors:** **400** if `conversationId` is missing or the conversation has no chart; **404** if the conversation is not found.

<a id="get-agentconversations"></a>
#### `GET /agent/conversations`

**Auth:** Loopback / SSH-tunnel attach.

**Query:** optional **`hookKind`** — filter by thread class: `orchestrator`, `sub_agent`, `plan`, or `chat`. Orchestrator rows are hook threads whose title starts with **`[Orchestrator]`**; sub-agent rows use **`[Sub-agent]`**; plan rows have **`conversationPurpose: "plan"`**.

**Response `data`:** `{ "conversations": [ { "conversationId", "title", "conversationPurpose", "conversationKind", "keyGenId", "effectiveKeyGenId", "orchestrationTopLevelMessageId"?, "updatedAt", "createdAt", "sizeBytes" } ] }`

- **`conversationKind`:** `orchestrator` | `sub_agent` | `plan` | `chat` (derived from title prefix and purpose).
- **`orchestrationTopLevelMessageId`:** present on **`orchestrator`** rows when a matching orchestration state file exists (use with **`POST /agent/plan/start`** instead of guessing UUIDs).

<a id="get-agentconversationsid"></a>
#### `GET /agent/conversations/:id`

Same payload as **`GET /agent/chat?conversationId=`** for the given id.

<a id="delete-agentconversationsid"></a>
#### `DELETE /agent/conversations/:id`

Removes the persisted thread file and index entry.

<a id="get-agentmcptools"></a>
#### `GET /agent/mcp/tools`

**Auth:** Loopback / SSH-tunnel attach (same as **`GET /agentLlmConfigStatus`**).

**Behavior:** mpc-auth connects to the MCP server as an MCP client (`@modelcontextprotocol/go-sdk`), runs **`tools/list`**, and returns summaries. Default server URL from env **`MPC_AGENT_MCP_SERVER_URL`** (`http://continuum-mcp:8446/mcp` in compose). MCP client advertises **elicitation**; **`tools/call`** may trigger **`elicitation/create`** during **`POST /agent/chat`**.

With MCP 2026-07-28 / static **`tools/list`**, continuum-mcp exposes the full Continuum catalog on the wire. Chat still filters which Continuum groups the model receives (default pinned groups + host meta tools; expands after catalog search / activate / load_defi_protocol).

**Response `data`:**

| Field | Meaning |
|-------|---------|
| `mcpServerUrl` | Resolved continuum-mcp URL |
| `toolCount` | Wire catalog size — length of continuum-mcp **`tools/list`** (all Continuum tools) |
| `llmToolCount` | How many tools the chat LLM sees at turn start with **default** Continuum groups expanded (pinned defaults + always-on host meta tools). Not the full wire catalog. |
| `llmTools` | Summaries for that default LLM-visible set: Continuum tools use the `continuum__` prefix; host meta tools use bare names (e.g. `agent_load_mcp_server`). Same filter as `llmToolCount`. |
| `tools` | Summaries for the wire list: `{ "name", "title", "description" }` |

```json
{
  "code": 0,
  "error": "",
  "data": {
    "mcpServerUrl": "http://continuum-mcp:8446/mcp",
    "toolCount": 316,
    "llmToolCount": 42,
    "tools": [
      { "name": "version", "title": "", "description": "…" }
    ],
    "llmTools": [
      { "name": "continuum__search_continuum_tools", "title": "", "description": "…" },
      { "name": "agent_load_mcp_server", "title": "", "description": "Load a configured MCP server into this session" }
    ]
  }
}
```

On connect failure: **503** with `code: 1`, empty `tools` and `llmTools`, and `toolCount` / `llmToolCount` of `0`.

### 3. Node Tools

<a id="get-getconfigurednodekeys"></a>
#### `GET /getConfiguredNodeKeys`
Returns node public keys for all configured node addresses in `configs.yaml`. Queries each node's `/getNodeKey` endpoint to retrieve their actual public keys.

**Where served:** Registered on the **management** port (loopback / SSH-tunnel attach). **`GET /getNodeKey`** (used to build this response) is on **PublicDiscoveryPort** / management only — see [Public discovery HTTP](#public-discovery-http).

<a id="peer-getnodekey-probes"></a>
**Peer probe transport:** Each peer is queried over **HTTP** in order: **`PublicDiscoveryPort`**, then **`ManagementAPIsPort`** (see [Peer `getNodeKey` probes](#peer-getnodekey-probes)).

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "nodes": [
      {
        "address": "http://82.180.145.77:8081",
        "available": true,
        "publicKey": "1711c3077fc974b538fe6a786aae141f35f07e0ae7a91e89ebd1aed67f16846fea83a3d3b51a0c30d1d908dbf3f5ddfe71e0c03a0a0afa200a1e4cacfe223c3e"
      },
      {
        "address": "http://82.180.145.78:8081",
        "available": true,
        "publicKey": "167b2b7a21bd62d87ad9237f0f103f131469bb9849b238f003e508570f89aa122b64262248c94da97e7f5ddf2a26b3f8a66b810b7d1a81d708d0ed803cee295a"
      }
    ],
    "nodesMap": {
      "http://82.180.145.77:8081": {
        "address": "http://82.180.145.77:8081",
        "available": true,
        "publicKey": "1711c3077fc974b538fe6a786aae141f35f07e0ae7a91e89ebd1aed67f16846fea83a3d3b51a0c30d1d908dbf3f5ddfe71e0c03a0a0afa200a1e4cacfe223c3e"
      }
    },
    "total": 2,
    "available": 2,
    "unavailable": 0
  }
}
```

**Response Fields:**
- `nodes`: Array of node information, **preserving order from config** (node1_key, node2_key, etc.)
- `nodesMap`: Map of address → node info (for backward compatibility, may be sorted by JSON/jq)
- `publicKey`: The node's actual public key (128 hex characters) - this is the node's unique identifier
- `address`: The node address from `NodeAddresses` in config
- `available`: Whether the node responded successfully

**Important Notes:**
- The `publicKey` values are the **actual node public keys** (128 hex characters), not placeholder keys like "node1_key"
- These `publicKey` values are **NOT the keyList** - they are individual node identifiers
- To create a `keyList` for group creation, extract the `publicKey` values from the `nodes` array in order
- The `nodes` array preserves the order from your config file (sorted by node keys: node1_key, node2_key, etc.)

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getConfiguredNodeKeys"
```

**Use Cases:**
- Get actual node public keys for group creation (extract `publicKey` values to form `keyList`)
- Verify node keys match configuration
- Check which nodes are online and available
- Debug node key mismatches

### 3. Node Ping & Connectivity

<a id="get-connectivityhealth-ping"></a>
#### `GET /connectivityHealth`
See [Node Information Endpoints](#1-node-information-endpoints) section above for detailed documentation.

<a id="get-pingnodesrequest"></a>
#### `GET /pingNodesRequest`
Sends a ping request to specified nodes to test connectivity and measure latency.

**Query Parameters:**
- `nodekey` (array, required): Node keys to ping (128 hex characters each)

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": "Ping20260111003720999cf104d0f"
}
```

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/pingNodesRequest?nodekey=1711c3077fc974b538fe6a786aae141f35f07e0ae7a91e89ebd1aed67f16846fea83a3d3b51a0c30d1d908dbf3f5ddfe71e0c03a0a0afa200a1e4cacfe223c3e&nodekey=167b2b7a21bd62d87ad9237f0f103f131469bb9849b238f003e508570f89aa122b64262248c94da97e7f5ddf2a26b3f8a66b810b7d1a81d708d0ed803cee295a"
```

<a id="get-getpingnodesresultbyid"></a>
#### `GET /getPingNodesResultById`
Retrieves ping results by request ID. Shows which nodes responded and their latency.

**Query Parameters:**
- `id` (required): Ping request ID

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "requestId": "Ping20260111003720999cf104d0f",
    "results": [
      {
        "nodeKey": "1711c3077fc974b538fe6a786aae141f35f07e0ae7a91e89ebd1aed67f16846fea83a3d3b51a0c30d1d908dbf3f5ddfe71e0c03a0a0afa200a1e4cacfe223c3e",
        "responded": true,
        "latencyMs": 45.2,
        "error": ""
      },
      {
        "nodeKey": "167b2b7a21bd62d87ad9237f0f103f131469bb9849b238f003e508570f89aa122b64262248c94da97e7f5ddf2a26b3f8a66b810b7d1a81d708d0ed803cee295a",
        "responded": false,
        "error": "timeout"
      }
    ]
  }
}
```

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getPingNodesResultById?id=Ping20260111003720999cf104d0f"
```

<a id="get-listpingresults"></a>
#### `GET /listPingResults`
Lists all ping results with filtering and pagination.

**Query Parameters:**
- `filter` (optional): `all`, `pending`, `success` (default: `all`)
- `pagenum` (optional, default: 0): Page number (0-indexed)
- `pagesize` (optional, default: 10): Number of items per page

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": [
    {
      "RequestId": "Ping20260111003720999cf104d0f",
      "Timepoint": "2026-01-11T00:37:20Z",
      "Status": "success"
    }
  ]
}
```

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listPingResults?filter=all&pagenum=0&pagesize=10"
```

<a id="get-getinactivenodes"></a>
#### `GET /getInactiveNodes`
Gets a list of inactive nodes (nodes that haven't responded to pings recently).

**Query Parameters:**
- `groupId` (optional): Specific group ID to check. If not provided, checks all groups.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": [
    {
      "nodeKey": "167b2b7a21bd62d87ad9237f0f103f131469bb9849b238f003e508570f89aa122b64262248c94da97e7f5ddf2a26b3f8a66b810b7d1a81d708d0ed803cee295a",
      "groupId": "566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9",
      "lastSeen": "2026-01-10T12:00:00Z",
      "inactiveDuration": "24h"
    }
  ]
}
```

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getInactiveNodes"
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getInactiveNodes?groupId=566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9"
```

### 5. Group Management

Groups can be created in two ways:
1. **Pre-configured** in `configs.yaml` (automatically created on node startup)
2. **Via API** using `POST /newGroupRequest` (dynamic creation)

<a id="post-newgrouprequest"></a>
#### `POST /newGroupRequest`
Creates a new MPC group request. **Requires management key authentication.**

**Request Body:**
```json
{
  "keyList": ["node1_pubkey", "node2_pubkey", "node3_pubkey"],
  "BrokerArray": ["ssl://82.180.145.77:8883"],  // Optional - see auto-derivation below
  "nonce": 1,
  "sig": "..."
}
```

**Field Descriptions:**
- `keyList` (required): Array of node public keys (128 hex characters each) that will form the group
- `BrokerArray` (optional): Array of MQTT broker addresses for the group. If omitted, will be auto-derived from `configs.yaml` (see below)
- `nonce` (required): Current nonce from `/getNodeMgtKeyNonce`
- `sig` (required): Management key signature over the request body (excluding `sig` field)

**BrokerArray Auto-Derivation:**
If `BrokerArray` is omitted or empty, the system will attempt to derive it from `configs.yaml`:
1. Searches for a matching `MPCGroupConfig` with the same `keyList`
2. Uses `mqttBroker` if explicitly set in the config
3. Otherwise derives from `nodeAddresses` (first node's IP with `ssl://<ip>:8883`)
4. If no match is found, returns an error requiring explicit `BrokerArray`

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": "NewGroup20241228123456789abc123"
}
```

The `data` field contains the `requestId` which can be used to track the group creation.

**Workflow:**
1. Initiator calls `POST /newGroupRequest` with `keyList` and optional `BrokerArray`
2. System registers relay channels and sends `NEWGROUPREQUEST` messages to all nodes
3. Other nodes can see the request via `GET /listNewGroupRequests`
4. **Optional recovery:** If a peer never received the MQTT `NEWGROUPREQUEST` (e.g. transient broker loss after pings succeeded), the **initiator** may call [`POST /newGroupRequestRetry`](#post-newgrouprequestretry) with that peer’s public key to republish the same `requestId` (see guards in that section).
5. Each node calls `POST /newGroupRequestAgree` to agree
6. When all nodes agree, group is created and nodes subscribe to the broker
7. Check results via `GET /getGroupResultById` (deprecated alias: `GET /getNewGroupResultById`)

**Persistence:** Each node stores at most one `NewGroup` document per `requestid` (upsert on save, plus a unique index on `requestid` when the database allows it). Duplicate MQTT deliveries of the same `NEWGROUPREQUEST` do not create duplicate rows; the node **merges** `SigList` on re-delivery so locally recorded peer signatures are not dropped. The initiator is stored as **`MsgPb.From`** on that document; list/get new-group request APIs return it as **`originator`**.

<a id="newgroup-request-status-values"></a>
**New group request `status` (stored on `MsgPb` in the `NewGroup` collection):**

| Value | Meaning |
|--------|---------|
| **`pending`** | Waiting for more nodes to sign the key list. Set on initial save and while replies are merged but the request is not yet in a terminal success state. Empty/missing status in legacy data is treated as **`pending`** in APIs. |
| **`agree`** | Agreement succeeded: all keys in `KeyList` have signatures recorded, or **`NewGroupRequestConfirmSuccess`** was processed. **`GET /listNewGroupRequests?filter=success`** lists rows where **`status` is `agree`** (the query parameter is named `success`, not a stored value `"success"`). |
| **`failed`** | Terminal failure (e.g. worker timeout, expiry, insufficient **`NewGroupResultConfirmSuccess`** within the window). |

**`GET /listNewGroupRequests` `filter` vs JSON `status`:** `filter=success` → **`status === "agree"`**; `filter=pending` → **`status` is not `agree` and not `failed`**; `filter=failed` → **`status === "failed"`**.

**Error Responses:**
- `400 Bad Request`: Missing required fields, invalid `keyList`, or `BrokerArray` cannot be derived
- `500 Internal Server Error`: Failed to send messages, group already exists, or other internal errors

<a id="get-listnewgrouprequests"></a>
#### `GET /listNewGroupRequests`
Lists all new group requests with filtering and pagination.

**Query Parameters:**
- `filter` (optional): `all`, `pending`, `success`, `failed` (default: `all`). **`success`** matches documents whose stored **`status` is `agree`**; **`pending`** matches non-terminal requests (`status` not `agree` and not `failed`); **`failed`** matches `status === "failed"`. See [New group request `status`](#newgroup-request-status-values).
- `pagenum` (optional, default: 0)
- `pagesize` (optional, default: 10)

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": [
    {
      "RequestId": "NewGroup20241228123456789abc123",
      "NewGroupDataPb": {
        "GroupId": "...",
        "KeyList": ["key1", "key2", "key3"],
        "Addresses": ["http://203.0.113.10:8080", "http://203.0.113.11:8080", "http://203.0.113.12:8080"],
        "SigList": {...},
        "BrokerArray": ["ssl://82.180.145.77:8883"]
      },
      "Timepoint": "2024-12-28T12:34:56Z",
      "status": "pending",
      "originator": "033d741c45434993c6b994eb0b28debe18234188505425f827680a5d2ce82cb7509ea0bec0b652ba4a533d331631c5165e3e1415e378a39c942f0975c8e7d0bf"
    }
  ]
}
```

**Note:** The `Addresses` field contains HTTP API addresses for each node, where `Addresses[i]` corresponds to `KeyList[i]`. Each item includes **`status`** (see [New group request `status`](#newgroup-request-status-values)).

**`originator`:** Node public key (128 hex characters) of the node that initiated the new-group flow—the same value as **`MsgPb.From`** on the stored **`NEWGROUPREQUEST`** document. Omitted when empty (legacy rows). Not to be confused with the `filter` query parameter value **`originator`** on keygen list (see [`GET /listKeyGenRequests`](#get-listkeygenrequests)).

<a id="get-getnewgrouprequestbyid"></a>
#### `GET /getNewGroupRequestById`
Gets a specific group request by ID.

**Query Parameters:**
- `id` (required): Request ID from `newGroupRequest` response

**Response:** Same shape as one element of `GET /listNewGroupRequests` `data`, including **`status`** ([reference](#newgroup-request-status-values)) and **`originator`** (initiator node key; see note under [`GET /listNewGroupRequests`](#get-listnewgrouprequests)).

<a id="post-newgrouprequestretry"></a>
#### `POST /newGroupRequestRetry`
Republishes the same MQTT **`NEWGROUPREQUEST`** (same `requestId`, same key-list payload shape as the initial send) to **one** peer’s topic. **Requires management key authentication.** Intended for recovery when a ping passed but a peer never applied the first message.

**Caller:** Only the **originator** of the request (the node whose key equals **`MsgPb.From`** / **`originator`** for that `requestId`) may call this; use the **`$MPC_AUTH_URL:$MANAGEMENT_PORT`** of that node.

**Request Body:**
```json
{
  "requestId": "NewGroup20241228123456789abc123",
  "targetNodeKey": "128_hex_node_public_key_of_peer",
  "nonce": 1,
  "sig": "..."
}
```

**Field Descriptions:**
- `requestId` (required): Existing new-group request id returned from `POST /newGroupRequest`.
- `targetNodeKey` (required): Public key (128 hex) of the peer that must receive the retry; must appear in the stored request’s `KeyList`, and must **not** be the originator (the originator does not consume `NEWGROUPREQUEST` over MQTT).
- `nonce` / `sig` (required unless `IgnoreMgtKeySigCheck`): Same management signing pattern as other group endpoints (canonical JSON of the body with `sig` cleared).

**Guards (error if violated):**
- Stored request **`status`** is **`failed`**, or the group already exists in **`GROUPDB`** for that `groupId`.
- The originator’s stored `SigList` already contains a non-empty entry for **`targetNodeKey`** (that peer has already replied on the host; use [`POST /newGroupRequestAgree`](#post-newgrouprequestagree) on the peer instead if they still need to proceed locally).

**Response (success):**
```json
{
  "code": 0,
  "error": "",
  "data": "retried newGroupRequest NewGroup... to <targetNodeKey>"
}
```

**Peer behavior:** If the peer receives a duplicate `NEWGROUPREQUEST`, their node **merges** signatures into the existing `NewGroup` row (same `requestId`, same `From`) and does not drop signatures already saved—so retries and at-least-once delivery are safe without a second `requestId`.

**Error Responses:** `400` / `500` with `code: 1` and an `error` string (e.g. not originator, invalid target, group exists, target already responded).

<a id="post-newgrouprequestagree"></a>
#### `POST /newGroupRequestAgree`
Agrees to a new group request. **Requires management key authentication.**

**Request Body:**
```json
{
  "requestId": "NewGroup20241228123456789abc123",
  "nonce": 1,
  "sig": "..."
}
```

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": "success to aggree newgrouprequest with requestid NewGroup20241228123456789abc123"
}
```

**Note:** When a node agrees, it registers relay channels for the broker and sends a reply message back to the initiator.

<a id="get-getgroupresultbyid"></a>
#### `GET /getGroupResultById`
Gets a specific group result by ID (requestId) or by group_id (after the group is successfully created). This is the preferred path; `GET /getNewGroupResultById` is an identical deprecated alias and may be removed in a future release.

**Query Parameters:**
- `id` (optional): Request ID from `newGroupRequest` response
- `group_id` (optional): Group ID (deterministic hash of sorted keyList)

**Note:** Either `id` or `group_id` must be provided, but not both.

**Response (success):** `data` is a **flat** object (no nested protobuf wrapper). Field names may use `Code`/`Data` or `code`/`data` at the top level depending on serialization; clients should accept both.

```json
{
  "code": 0,
  "error": "",
  "data": {
    "requestid": "NewGroup20241228123456789abc123",
    "GroupId": "566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9",
    "KeyList": ["node1_key", "node2_key", "node3_key"],
    "Addresses": ["http://203.0.113.10:8080", "http://203.0.113.11:8080", "http://203.0.113.12:8080"],
    "SigList": {
      "node1_key": "signature_hex",
      "node2_key": "signature_hex",
      "node3_key": "signature_hex"
    },
    "BrokerArray": ["ssl://82.180.145.77:8883"],
    "timepoint": "2024-12-28T12:34:56.000",
    "originator": "033d741c45434993c6b994eb0b28debe18234188505425f827680a5d2ce82cb7509ea0bec0b652ba4a533d331631c5165e3e1415e378a39c942f0975c8e7d0bf"
  }
}
```

**`data` field descriptions:**
- `requestid`: The new-group request ID (same as the `id` query parameter when querying by request id).
- `GroupId`: Unique identifier for the group (deterministic hash of the sorted key list).
- `KeyList`: Array of node public keys (128 hex characters each) that form the group.
- `Addresses`: Array of HTTP API addresses corresponding to each node in `KeyList`. Index `i` matches `KeyList[i]`. Format: `http://ip:port` or `https://hostname:port`.
- `SigList`: Map of node key → signature (hex) for nodes that agreed to the group creation.
- `BrokerArray`: MQTT broker addresses for the group (typically one entry, e.g. `["ssl://host:8883"]`).
- `timepoint`: When this result was recorded (node-local string).
- `originator`: Node public key of the initiator of the original new-group **request** (persisted when the group result is saved). May be empty on older documents that were written before this field existed.

**Examples:**

Query by requestId:
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getGroupResultById?id=NewGroup20241228123456789abc123"
```

Query by group_id:
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getGroupResultById?group_id=566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9"
```

**Note:** Groups can also be pre-configured in `configs.yaml` and will be automatically created on node startup. API-based creation is recommended for new groups to avoid the chicken-and-egg problem.

<a id="get-getnewgroupresultbyid"></a>
#### `GET /getNewGroupResultById` (deprecated)
Same behavior, query parameters, and response as [`GET /getGroupResultById`](#get-getgroupresultbyid). Prefer `GET /getGroupResultById` for new integrations; this path may be removed in a future release.

### 6. Key Generation

<a id="keygen-request-status-values"></a>
**KeyGen request `status` field (stored values):** Each node persists a keygen request document per request id. The JSON field **`status`** on that document can be one of:

| Value | Meaning |
|--------|---------|
| **`pending`** | Waiting for more nodes to complete the agreement: the request exists, but **not every** key in the group’s **`KeyList`** has a non-empty signature in **`SigList`** yet (peers still need to call `keyGenRequestAgree`, or the initiator is still merging partial `KEYGENREQUESTREPLY` updates). New requests are saved with this status. |
| **`agree`** | **All** group nodes have signed the keygen request off-chain. Set when **`KEYGENREQUESTREPLY`** / **`KEYGENREQUESTCONFIRMSUCCESS`** / **`POST /keyGenRequestAgree`** reflects a full **`SigList`**. The keygen **request** row can remain **`agree`** until TSS finishes; **`success`** is written when encrypted **`SaveData`** is stored on the keygen result. |
| **`success`** | TSS completed on this node: the keygen **result** document has non-nil **`savedata`** (encrypted share). The server sets **`status`** to **`success`** on the keygen request when **`UpdateKeyGenResultSaveDataFull`** / **`UpdateEDKeyGenResultSaveDataFull`** completes. |
| **`failed`** | Terminal failure: e.g. TSS/worker error or timeout, expiry of a long-pending request, or fewer than **MPC quorum** KEYGENRESULT confirmations within the configured window (**CGGMP24 / FROST:** *t* parties; see **`threshold`** on keygen)—the keygen **result** may be removed; the **request** row can remain with this status. |
| **`ejected`** | **Effective** status only (derived from the keygen **result** row, not the request document): [`GET /getKeyGenResultById`](#get-getkeygenresultbyid) returns **`status`** **`ejected`** when **`keygenresultstatus`** is **`ejected`**; [`GET /listKeyGenRequests`](#get-listkeygenrequests) / [`GET /getKeyGenRequestById`](#get-getkeygenrequestbyid) surface the same effective **`status`** for the request list/detail. MPC shares are cleared; see [Key eject](#post-keygenejectrequest). |

**Initiator (`originator`):** The node that created the keygen request is stored as **`MsgPb.From`** on the keygen request document; [`GET /listKeyGenRequests`](#get-listkeygenrequests) and [`GET /getKeyGenRequestById`](#get-getkeygenrequestbyid) return it as the JSON field **`originator`**.

**API “effective” status** (for [`GET /getKeyGenRequestById`](#get-getkeygenrequestbyid), [`GET /listKeyGenRequests`](#get-listkeygenrequests)): if the keygen **result** row has **`keygenresultstatus`** **`ejected`**, responses return **`status`** **`ejected`**. Otherwise, if the stored request status is **`agree`** but this node’s keygen **result** row already has **`savedata`**, responses return **`status`** **`success`** (so clients see completion even if the request document was not yet updated to **`success`**). The keygen **result** endpoint [`GET /getKeyGenResultById`](#get-getkeygenresultbyid) uses the same **`ejected`** / **`success`** semantics on its JSON **`status`** field (see that section).

**`GET /listKeyGenRequests` `filter` vs stored / effective status:** `filter=pending` → effective status is not **`agree`**, **`success`**, **`failed`**, or **`ejected`**; `filter=success` → effective status is **`success`** (TSS complete / **`SaveData`** present); `filter=ejected` → effective status is **`ejected`** (key export tombstone); `filter=agree` → **stored** status is **`agree`**, this node’s keygen result has **no** **`savedata`** yet, and the result is **not** **ejected** (off-chain agreement done, TSS still in progress); `filter=failed` → stored **`status === "failed"`**.

<a id="post-keygenrequest"></a>
#### `POST /keyGenRequest`
Creates a new key generation request. **Requires management key authentication.**

**Request Body:**
```json
{
  "nonce": 1,
  "sig": "<NodeMgtKey signature over request body>",
  "clientPk": "<client public key>",
  "threshold": 2,
  "groupId": "566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9",
  "msgCheck": "multi-agree",
  "keyType": "secp256k1",
  "ecdsaMpcProtocol": "cggmp24"
}
```

**Field Descriptions:**
- `nonce` (required): Current nonce from `/getNodeMgtKeyNonce`
- `sig` (required): Management key signature over the request body (excluding `sig` field)
- `clientPk` (required): Client public key (128 hex characters)
- `threshold` (required): Signing quorum **t** — **stored as-is** on the keygen payload. For **secp256k1** (CGGMP24), **stark** (CGGMP24), **ed25519**, and **bitcoin-taproot** (FROST/givre): validate **2 ≤ t ≤ n** (*n* = group size). Multi-agree, signing, and keygen confirmation flows use **MPC quorum = t**.
- `groupId` (required): Group ID where key generation will occur
- `msgCheck` (optional): Message check type, default is "multi-agree". Must be in allowed types from `/getAllowedMsgCheckTypes`
- `keyType` (required): `"secp256k1"` (EVM / CGGMP24 ECDSA), `"ed25519"` (FROST Schnorr), `"bitcoin-taproot"` (FROST BIP-340 Taproot key-path), or `"stark"` (CGGMP24 Stark-curve ECDSA)
- `ecdsaMpcProtocol` (optional): **secp256k1 only.** Omit or **`"cggmp24"`** for the default **CGGMP24** ECDSA DKG (Lockness, requires **`-tags rust`** build). Explicit **`"gg18"`** is **rejected** on new keygen (legacy Mongo keys fail closed). **Ignored for `ed25519`, `bitcoin-taproot`, and `stark`**. Invalid values return **400**. Include in the signed JSON when sent.

**Protocol note:** The choice is persisted on the **`KEYGENREQUEST`** payload (`KeyGenRequestDataPb`) and flows with MQTT/relay so all parties run the same mode. **ed25519** and **bitcoin-taproot** use **FROST via givre** (Lockness); **`ecdsaMpcProtocol`** does not apply.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": "KeyGen20260111003720999cf104d0f"
}
```

**Example:**
```bash
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/keyGenRequest \
  -H "Content-Type: application/json" \
  -d '{
    "nonce": 1,
    "sig": "0x...",
    "clientPk": "08caf50811eb4c2bed7b3f8dc9c292b5cf521ba3774ea49dcd949e8235a48b22e8c1f16b356710aae4095e498bfff8385eada1e53a47dbdd984d32ae4d20a5de",
    "threshold": 2,
    "groupId": "566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9",
    "msgCheck": "multi-agree",
    "keyType": "secp256k1"
  }'
```

**Deduplication:** Nodes treat duplicate `KEYGENREQUEST` MQTT deliveries for the same `requestId` within a short window as a single processed message for throughput; a later delivery (e.g. operator [`POST /keyGenRequestRetry`](#post-keygenrequestretry)) still **merges** into the same DB row without wiping `SigList` / `ClientKeys` entries peers already stored.

**CGGMP24 secp256k1:** Default for new keys. Signing requires a completed distributed **KeyShare** (aux_info_gen + merge).

**FROST (ed25519 / bitcoin-taproot):** Requires mpc-auth built with **`-tags rust`**. Supports interactive sign and batch sign (via `multiSignRequest`). An **ed25519** KeyGen used on its own, such as a Solana signature, spends one credit from the same **GroupId** secp256k1 / veCTM allocation as the other KeyGens in that group. A **bitcoin-taproot** KeyGen spends that same allocation for Taproot payments. A veCTM holder wins; otherwise the lowest request-id secp256k1 KeyGen in the group is billed. An Arcus **ed25519** payload sign sets `extraJSON.signRequestKind` to `payload_sign_ed25519` and `extraJSON.billingKeyGenPubKey` to a same-GroupId secp256k1 KeyGen. Each such signature spends one credit from that **GroupId** allocation, including later trading signatures such as place, close, cancel, set-leverage, spot RFQ, and each bracket leg. The node increments that shared secp256k1 nonce once per signature. It does not also increment the ed25519 or bitcoin-taproot row.

**CGGMP24 stark:** Same CGGMP24 stack as secp256k1, on the Stark curve. `pubkeyhex` is uncompressed x||y (128 hex). Signing uses `multiSignRequest`. Paradex SNIP-12 requests set `extraJSON.signRequestKind` to `stark_snip12` and put the typed-data legs in `extraJSON.snip12`. The MPC signs the stored 32-byte digest. The result `signatureformat` is `stark-ecdsa` (`r||s`, no recovery byte). A stark KeyGen is not registered on MultiSignAgentWallet. Each stark signature spends one credit from the same **GroupId** secp256k1 / veCTM allocation, including Paradex onboarding, JWT auth, and later trading signatures such as place, modify, close, bracket, protection, and TWAP. The node increments that shared secp256k1 nonce once per signature. It does not also increment the stark row. A later secp256k1 signature, such as a Paradex deposit, is a separate sign request and spends one credit from the same pool.

**Optional recovery:** If a peer never received **`KEYGENREQUEST`** after [`POST /keyGenRequest`](#post-keygenrequest), the initiator may call [`POST /keyGenRequestRetry`](#post-keygenrequestretry) for that peer’s public key (see that section for guards). If the first delivery was processed very recently, MQTT dedupe may drop a duplicate until a later retry or until the short window passes.

<a id="get-listkeygenrequests"></a>
#### `GET /listKeyGenRequests`
Lists all key generation requests with filtering and pagination.

**Query Parameters:**
- `filter` (optional): `all`, `pending`, `success`, `failed`, `agree`, `originator`, **`ejected`** (default: `all`). For keygen: **`success`** = TSS complete (effective **`SaveData`**); **`ejected`** = key export tombstone (**`keygenresultstatus`** on the result row; see [`GET /getKeyGenResultById`](#get-getkeygenresultbyid)); **`agree`** = stored **`agree`** with no **`savedata`** yet and not **ejected**; **`pending`** excludes **`agree`**, **`success`**, **`failed`**, and **`ejected`**; **`failed`** = failed keygen.
- `pagenum` (optional, default: 0)
- `pagesize` (optional, default: 10)

**Response:**
```json
{
  "Code": 0,
  "Error": "",
  "Data": [
    {
      "requestid": "KeyGen20260217130529999704c2304",
      "ClientKeys": {
        "033d741c45434993c6b994eb0b28debe18234188505425f827680a5d2ce82cb7509ea0bec0b652ba4a533d331631c5165e3e1415e378a39c942f0975c8e7d0bf": "0x1234",
        "7a5781dc05f06ad0e5c192a6762598ab5db53b6339b3faa63180cc5a68ea9f2eccd34e9b9c004c3fe855f0a81561db85fc4cd9149bbd321dc64ee2b5de54c742": "0x1234"
      },
      "GroupId": "f2f594b92389c386cac08f0b26e42e79faf09f1a8735785cce0b5f54cc5aa72a",
      "KeyType": "secp256k1",
      "MsgCheck": "tx-check",
      "SigList": {
        "033d741c45434993c6b994eb0b28debe18234188505425f827680a5d2ce82cb7509ea0bec0b652ba4a533d331631c5165e3e1415e378a39c942f0975c8e7d0bf": "80485a105bbdefc74c3e08e51c39f2bbcac037679bde0956c02e6709b996e9f38d0f4724e2b397714fc633b88e49ce3dace9044b0828d8f1f2dd939591b989b7",
        "7a5781dc05f06ad0e5c192a6762598ab5db53b6339b3faa63180cc5a68ea9f2eccd34e9b9c004c3fe855f0a81561db85fc4cd9149bbd321dc64ee2b5de54c742": "04073ed1c4c54b8a3fc186fe1af42303ae814d436be51c9f144b2706c68d2537a61136c00c5f0fa2975c323171c9293d63cdd6b79ad9d21c7abf55cab71abe2a"
      },
      "Threshold": 1,
      "timepoint": "2026-02-17 13:05:29.157",
      "status": "agree",
      "originator": "033d741c45434993c6b994eb0b28debe18234188505425f827680a5d2ce82cb7509ea0bec0b652ba4a533d331631c5165e3e1415e378a39c942f0975c8e7d0bf"
    }
  ]
}
```

**Response field descriptions (each item in `Data`):**
- `requestid`: Key generation request ID
- `status`: Lifecycle status from the keygen request document in the database. **All possible values and meanings:** see [KeyGen request `status` field (stored values)](#keygen-request-status-values). Omitted when unset.
- `ClientKeys`: Map of node public key (128 hex) to client key / placeholder (e.g. `"0x1234"` or `""`)
- `GroupId`: Group identifier (hash of sorted keyList)
- `KeyType`: Key type, e.g. `"secp256k1"` or `"ed25519"`
- `MsgCheck`: Message check type, e.g. `"tx-check"` or `"multi-agree"`
- `EcdsaMpcProtocol` (when present): For **secp256k1** keygen requests, the stored ECDSA MPC mode (`cggmp24`; legacy rows may show `gg18`). Omitted or empty means **CGGMP24** (default). **ed25519** / **bitcoin-taproot** requests omit this field.
- `SigList`: Map of node public key (128 hex) to signature (hex) for nodes that agreed
- `Threshold`: Stored signing quorum **t** from keygen (MPC quorum = **t** for CGGMP24 and FROST). See [`POST /keyGenRequest`](#post-keygenrequest) `threshold`.
- `timepoint`: Timestamp when the request was recorded (with optional fractional seconds)
- `originator`: Node public key (128 hex characters) of the node that created the keygen **request**—the same value as **`MsgPb.From`** on the stored **`KEYGENREQUEST`** document. Omitted when empty.

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listKeyGenRequests?filter=ejected"
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listKeyGenRequests?filter=success"
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listKeyGenRequests?filter=all&pagenum=0&pagesize=10"
```

<a id="get-getkeygenrequestbyid"></a>
#### `GET /getKeyGenRequestById`
Gets a specific key generation request by ID.

**Query Parameters:**
- `id` (required): Key generation request ID

**Response:** Same shape as one element of `GET /listKeyGenRequests` `Data`, including `requestid`, embedded keygen request fields (`GroupId`, `KeyType`, `SigList`, etc.), `timepoint`, **`status`** (see [KeyGen request `status` field (stored values)](#keygen-request-status-values)), and **`originator`** (initiator node key; see field list under [`GET /listKeyGenRequests`](#get-listkeygenrequests)).

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getKeyGenRequestById?id=KeyGen20260111003720999cf104d0f"
```

<a id="post-keygenrequestretry"></a>
#### `POST /keyGenRequestRetry`
Republishes the same MQTT **`KEYGENREQUEST`** (same `requestId`, same **`SigList` / `ClientKeys` shape as the initial send**: only the initiator’s slots populated) to **one** peer’s topic. **Requires management key authentication.** Use when pings passed but a peer never persisted the first message.

**Caller:** Only the **originator** (`MsgPb.From` / **`originator`** for that `requestId`) may call; use that node’s **`$MPC_AUTH_URL:$MANAGEMENT_PORT`**.

**Request Body:**
```json
{
  "requestId": "KeyGen20260111003720999cf104d0f",
  "targetNodeKey": "128_hex_node_public_key_of_peer",
  "nonce": 1,
  "sig": "..."
}
```

**Guards (error if violated):** target is in the group’s `KeyList` and is not the originator; stored request **`status`** is not **`failed`**; originator’s stored **`SigList[targetNodeKey]`** is still empty (that peer already replied on the initiator); keygen **result** for this `requestId` is not already complete (**`pubkeyhex`** present on this node). Refuses if the stored request is missing the initiator’s **`ClientKeys`** entry.

**Receiver behavior:** Duplicate **`KEYGENREQUEST`** processing **merges** `SigList` and `ClientKeys` with the existing row (same `requestId`, same `From`) so local peer progress is not overwritten. Conflicting non-empty values for the same key return an error.

**Response (success):** `data` string confirms retry, e.g. `retried keyGenRequest <id> to <targetNodeKey>`.

<a id="post-keygenrequestagree"></a>
#### `POST /keyGenRequestAgree`
Agrees to a key generation request. **Requires management key authentication.**

**Request Body:**
```json
{
  "requestId": "KeyGen20260111003720999cf104d0f",
  "nonce": 1,
  "sig": "<NodeMgtKey signature>"
}
```

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": "success to aggree keygenrequest with requestid KeyGen20260111003720999cf104d0f"
}
```

<a id="post-keygenejectrequest"></a>
#### `POST /keyGenEjectRequest`
Starts a **multi-agree key eject** so the committee can export the **full private key** for that keygen, verify it against stored public metadata, then **tombstone** MPC for that key (**`keygenresultstatus`** → **`ejected`**, **`savedata`** cleared on nodes that finalize; secp256k1 also clears **`cggmp24aux`**). **Requires management key authentication** (same **`Nonce` / `Sig`** pattern as other signed POST bodies; optional **`nodeKey`** binding per [Management signatures](#management-signatures-nodekey)).

**Supported key types (server-enforced):**

| Key type | MPC stack | Exported secret |
|----------|-----------|-----------------|
| **`secp256k1`** | **CGGMP24** (`effectiveEcdsaMpcProtocol`: **`cggmp24`**) | 64-hex secp256k1 scalar (same as **`ethereumaddress`** / **`bitcoinp2wpkhmainnet`**) |
| **`ed25519`** | **FROST/givre** (`effectiveSchnorrMpcProtocol`: **`givre`**) | 32-byte Ed25519 seed (64 hex) |
| **`bitcoin-taproot`** | **FROST/givre** (`effectiveSchnorrMpcProtocol`: **`givre`**) | Taproot internal key scalar (64 hex; verified against **`taprootinternalpubkeyhex`**) |
| **`stark`** | **CGGMP24** (`effectiveEcdsaMpcProtocol`: **`cggmp24`**) | 64-hex Stark scalar (verified against uncompressed **`pubkeyhex`**) |

**Eligibility (all types):** **`msgCheck`** on the keygen must be **`multi-agree`**. **Not eligible:** **`tx-check`** keygens; **legacy GG18** secp256k1 keys; keygens already **`ejected`**.

**Governance:** **M-of-N accepts** use the **same quorum semantics as signing** for that key (**`KeyGenMpcSigningQuorumFromStored`** / stored threshold vs **`KeyList`**). **Reject** votes (**`POST /keyGenEjectAgree`** with **`accept`:** **`false`**) are **audit-only** and do **not** block completion once enough parties have accepted.

**Request body (canonical JSON is what you sign with `Sig` emptied):**
```json
{
  "Nonce": 42,
  "Sig": "<management signature>",
  "nodeKey": "<optional 128-hex GET /getNodeKey>",
  "keyGenId": "KeyGen20260111003720999cf104d0f",
  "purpose": "Optional operator rationale"
}
```

**Success response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "ejectRequestId": "<id used for agrees and status>"
  }
}
```

The node propagates eject protocol traffic over MQTT (`KEYGENEJECT*` message types). Finalization requires mpc-auth built with **`-tags rust`** (CGGMP24 and FROST/givre share reconstruction FFI). After finalize, fetch export material with the key-type-specific POST in the [ejected key export endpoints](#key-eject-export-endpoints) table. Product-level notes: sibling repo **mpc-auth** [`docs-internal/ETHEREUM_KEY_EJECT_EVALUATION.md`](../../mpc-auth/docs-internal/ETHEREUM_KEY_EJECT_EVALUATION.md) (clone layout: **mpc-config** and **mpc-auth** as sibling directories).

<a id="post-keygenejectagree"></a>
#### `POST /keyGenEjectAgree`
Records a committee member **accept** or **reject** for an eject started with [`POST /keyGenEjectRequest`](#post-keygenejectrequest). **Requires management key authentication** (same pattern as **`signRequestAgree`**, **`triggerSignRequestById`**, etc.): fetch nonce from **`GET /getPublicMgtKeyNonce`** (Ed25519) or **`GET /getNodeMgtKeyNonce`** (Ethereum **`NodeMgtKey`**), build JSON with **`nonce`**, **`nodeKey`** (128 hex from **`GET /getNodeKey`**), and other fields, sign with **`clientSig` cleared**, send as **`clientSig`**. Optional **`thoughts`** (max 256 characters).

**Request body:**
```json
{
  "ejectRequestId": "<from keyGenEjectRequest data>",
  "nonce": 1,
  "nodeKey": "<128-hex MPC node key from GET /getNodeKey>",
  "clientSig": "<management signature>",
  "accept": true,
  "thoughts": "optional"
}
```

Use **`accept`:** **`false`** for a logged reject (does not veto quorum). Omit **`accept`** or set **`true`** for the accept path.

**Success:** `data` is the string **`ok`**.

<a id="get-listkeygenejectrequests"></a>
#### `GET /listKeyGenEjectRequests`
Lists **key eject** flows visible to **this node** (the caller’s **`GET /getNodeKey`** must appear in the eject **`KeyList`**). Applies to **secp256k1**, **ed25519**, and **bitcoin-taproot** multi-agree keygens. Use this to drive Pending Keys UI rows while an eject is in progress and to inspect completed flows.

**Query Parameters:**
- `filter` (optional, default: **`pending`**): **`all`**, **`pending`**, or **`done`**
  - **`pending`**: lifecycle status is not **`done`** and the target keygen result is **not** yet **ejected** on this node
  - **`done`**: lifecycle status is **`done`** **or** the keygen result is **ejected** (tombstone)
  - **`all`**: no status filter (still scoped to ejects where this node is in **`KeyList`**)
- `pagenum` (optional, default: 0)
- `pagesize` (optional, default: 10)

**Response:** `Data` is an array of eject request objects (newest **`timepoint`** first). Each item has the same shape as [`GET /getKeyGenEjectRequestById`](#get-getkeygenejectrequestbyid) **`data`**.

```json
{
  "code": 0,
  "error": "",
  "data": [
    {
      "requestid": "KeyGenEject20260519143000abc123",
      "KeyGenId": "KeyGen20260111003720999cf104d0f",
      "KeyList": ["node1_key", "node2_key", "node3_key"],
      "SigList": {
        "node1_key": "80485a105bbdefc74c3e08e51c39f2bbcac037679bde0956c02e6709b996e9f38d0f4724e2b397714fc633b88e49ce3dace9044b0828d8f1f2dd939591b989b7",
        "node2_key": "",
        "node3_key": ""
      },
      "ClientSigs": {},
      "Purpose": { "node1_key": "Operator export" },
      "Thoughts": {},
      "RejectedBy": [],
      "timepoint": "2026-05-19 14:30:00.123",
      "status": "live",
      "originator": "node1_key"
    }
  ]
}
```

**Response field descriptions (each item in `Data`):**
- `requestid`: Eject request id (same value as **`ejectRequestId`** from [`POST /keyGenEjectRequest`](#post-keygenejectrequest))
- `KeyGenId`: Target keygen request id
- `KeyList`: Committee node public keys (128 hex) participating in the eject
- `SigList`: Map of node public key → management signature hex for nodes that accepted (empty string when not yet agreed)
- `ClientSigs`, `Purpose`, `Thoughts`: Optional per-node maps merged during propagation (same merge semantics as keygen agrees)
- `RejectedBy`: Node keys that logged a reject via [`POST /keyGenEjectAgree`](#post-keygenejectagree) with **`accept`:** **`false`** (audit-only; does not block quorum)
- `timepoint`: When this eject request was recorded on this node
- `status`: Eject lifecycle on this node (e.g. **`live`**, **`eject_share_phase`**, **`done`**). **`done`** means the eject protocol finished on this node; the keygen may already show **`ejected`** on [`GET /getKeyGenResultById`](#get-getkeygenresultbyid)
- `originator`: Node public key that started the eject (**`MsgPb.From`** on the stored **`KEYGENEJECTREQUEST`**)

**Client UI note:** The continuumdao-node-app Keys page may hide **pending** eject rows whose **`timepoint`** is older than **7 days** (same client-side stale window as pending keygens). The API still returns those rows when **`filter=pending`**.

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listKeyGenEjectRequests?filter=pending"
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listKeyGenEjectRequests?filter=all&pagenum=0&pagesize=10"
```

<a id="get-getkeygenejectrequestbyid"></a>
#### `GET /getKeyGenEjectRequestById`
Returns one key eject flow by **`requestid`**.

**Query Parameters:**
- `id` (required): Eject request id (from [`POST /keyGenEjectRequest`](#post-keygenejectrequest) **`data.ejectRequestId`**)

**Response:** Same shape as one element of [`GET /listKeyGenEjectRequests`](#get-listkeygenejectrequests) **`Data`** (single object in **`data`**, not an array).

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getKeyGenEjectRequestById?id=KeyGenEject20260519143000abc123"
```

<a id="post-getethereumprivatekey"></a>
#### `POST /getEthereumPrivateKey`
Returns the **exported private key** as **64 hex characters** (no `0x` prefix) after eject, plus **Bitcoin mainnet** export fields derived from the same secp256k1 scalar when available. **Requires management key authentication** over **`Nonce`**, **`Sig`** (with **`Sig`** cleared for verification), **`keyGenId`**, and optional **`nodeKey`**.

**Preconditions:** This node must appear in the keygen **`keylist`**; the stored result must have **`keygenresultstatus`** **`ejected`**; this node must have persisted the encrypted export blob (each **KeyList** participant stores ciphertext locally after finalize; nodes that did not run finalize may return an error).

**Request body:**
```json
{
  "Nonce": 43,
  "Sig": "<management signature>",
  "nodeKey": "<optional 128-hex>",
  "keyGenId": "KeyGen20260111003720999cf104d0f"
}
```

**Success response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "privateKeyHex": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "bitcoinPrivateKeyWif": "Kyxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "privateKeyWif": "Kyxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "bitcoinP2WPKHMainnet": "bc1qm8kh3fp58gs593p6y7wfduznjchlajmrkl78p8"
  }
}
```

| Field | Description |
|-------|-------------|
| **`privateKeyHex`** | Ethereum / raw secp256k1 scalar (**64 hex**, no `0x`) |
| **`bitcoinPrivateKeyWif`** / **`privateKeyWif`** | Bitcoin **mainnet compressed WIF** for the same scalar (P2WPKH-compatible) |
| **`bitcoinP2WPKHMainnet`** | Native SegWit v0 **bc1…** address for this key when derivable; see [bitcoinp2wpkh fields](#bitcoin-p2wpkh-mainnet-address) |

Typical errors: **`400`** if the key is not **`ejected`**; **`403`** if this node is not in **`KeyList`**; **`404`** if there is no export material on this node.

**Example:**
```bash
curl -X POST "$MPC_AUTH_URL:$MANAGEMENT_PORT/getEthereumPrivateKey" \
  -H "Content-Type: application/json" \
  -d '{"Nonce":43,"Sig":"<management signature>","keyGenId":"KeyGen20260111003720999cf104d0f"}'
```

<a id="post-getbitcoinprivatekey"></a>
#### `POST /getBitcoinPrivateKey`
Returns the **Bitcoin mainnet compressed private key (WIF)** for the ejected secp256k1 scalar—the same underlying key as [`POST /getEthereumPrivateKey`](#post-getethereumprivatekey), encoded for Bitcoin wallet import. **Requires management key authentication** over **`Nonce`**, **`Sig`** (with **`Sig`** cleared for verification), **`keyGenId`**, and optional **`nodeKey`**.

**Preconditions:** Same as [`POST /getEthereumPrivateKey`](#post-getethereumprivatekey).

**Request body:** Same shape as [`POST /getEthereumPrivateKey`](#post-getethereumprivatekey) (`keyGenId` identifies the keygen request).

**Success response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "privateKeyWif": "Kyxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "bitcoinPrivateKeyWif": "Kyxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "privateKeyHex": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "bitcoinP2WPKHMainnet": "bc1qm8kh3fp58gs593p6y7wfduznjchlajmrkl78p8"
  }
}
```

Typical errors: same as [`POST /getEthereumPrivateKey`](#post-getethereumprivatekey).

**Example:**
```bash
curl -X POST "$MPC_AUTH_URL:$MANAGEMENT_PORT/getBitcoinPrivateKey" \
  -H "Content-Type: application/json" \
  -d '{"Nonce":43,"Sig":"<management signature>","keyGenId":"KeyGen20260111003720999cf104d0f"}'
```

<a id="post-geted25519privatekey"></a>
#### `POST /getEd25519PrivateKey`
Returns the **exported Ed25519 seed** and chain-specific wallet import formats after a successful **FROST ed25519** eject. **Requires management key authentication** over **`Nonce`**, **`Sig`** (with **`Sig`** cleared for verification), **`keyGenId`**, and optional **`nodeKey`**.

**Preconditions:** Target keygen **`keytype`** is **`ed25519`**; this node must appear in the keygen **`keylist`**; stored result must have **`keygenresultstatus`** **`ejected`**; this node must have persisted the encrypted export blob after finalize.

**Request body:** Same shape as [`POST /getEthereumPrivateKey`](#post-getethereumprivatekey) (`keyGenId` identifies the keygen request).

**Success response (`data` fields):**

| Field | Description |
|-------|-------------|
| **`privateKeyHex`** / **`ed25519SeedHex`** | 32-byte Ed25519 seed (**64 hex**, no `0x`) |
| **`publicKeyHex`** | Stored **`pubkeyhex`** |
| **`solanaPrivateKeyBase58`** | Base58-encoded 64-byte keypair (seed‖pub) |
| **`nearPrivateKey`**, **`nearPrivateKeyBase58`** | NEAR import formats |
| **`stellarSecretKey`**, **`sorobanPrivateKey`** | Stellar/Soroban **S…** strkey |
| **`tonPrivateKeyHex`**, **`suiPrivateKeyHex`** | TON seed hex; Sui **`0x` + seed** |
| **`solanaaddress`**, **`sorobanaddress`**, etc. | Derived addresses when present on the keygen result |

Typical errors: **`400`** if the key is not **`ejected`** or wrong **`keytype`**; **`403`** if this node is not in **`KeyList`**; **`404`** if there is no export material on this node.

**Example:**
```bash
curl -X POST "$MPC_AUTH_URL:$MANAGEMENT_PORT/getEd25519PrivateKey" \
  -H "Content-Type: application/json" \
  -d '{"Nonce":43,"Sig":"<management signature>","keyGenId":"KeyGen20260111003720999cf104d0f"}'
```

<a id="post-gettaprootprivatekey"></a>
#### `POST /getTaprootPrivateKey`
Returns the **exported Taproot internal key scalar** and P2TR metadata after a successful **FROST bitcoin-taproot** eject. **Requires management key authentication** over **`Nonce`**, **`Sig`** (with **`Sig`** cleared for verification), **`keyGenId`**, and optional **`nodeKey`**.

**Preconditions:** Target keygen **`keytype`** is **`bitcoin-taproot`**; this node must appear in the keygen **`keylist`**; stored result must have **`keygenresultstatus`** **`ejected`**; this node must have persisted the encrypted export blob after finalize.

**Request body:** Same shape as [`POST /getEthereumPrivateKey`](#post-getethereumprivatekey) (`keyGenId` identifies the keygen request).

**Success response (`data` fields):**

| Field | Description |
|-------|-------------|
| **`privateKeyHex`** | Taproot **internal key** scalar (**64 hex**, no `0x`) |
| **`taprootInternalPubKeyHex`** | x-only internal key *P* (**64 hex**) |
| **`outputPubKeyHex`** | On-chain Taproot output key *Q* (**64 hex**; same as **`pubkeyhex`**) |
| **`bitcoinp2trmainnet`**, **`bitcoinp2trtestnet`**, **`bitcoinp2trsignet`** | **bc1p…** / testnet / signet P2TR addresses when derivable |
| **`bitcoinPrivateKeyWif`** | Bitcoin mainnet compressed WIF for the internal scalar (when derivable) |

Typical errors: same as [`POST /getEd25519PrivateKey`](#post-geted25519privatekey).

**Example:**
```bash
curl -X POST "$MPC_AUTH_URL:$MANAGEMENT_PORT/getTaprootPrivateKey" \
  -H "Content-Type: application/json" \
  -d '{"Nonce":43,"Sig":"<management signature>","keyGenId":"KeyGen20260111003720999cf104d0f"}'
```

<a id="post-getstarkprivatekey"></a>
#### `POST /getStarkPrivateKey`
Returns the **exported Stark scalar** and public key after a successful **CGGMP24 stark** eject. **Requires management key authentication** over **`Nonce`**, **`Sig`** (with **`Sig`** cleared for verification), **`keyGenId`**, and optional **`nodeKey`**.

**Preconditions:** Target keygen **`keytype`** is **`stark`**; this node must appear in the keygen **`keylist`**; stored result must have **`keygenresultstatus`** **`ejected`**; this node must have persisted the encrypted export blob after finalize.

**Request body:** Same shape as [`POST /getEthereumPrivateKey`](#post-getethereumprivatekey) (`keyGenId` identifies the keygen request).

**Success response (`data` fields):**

| Field | Description |
|-------|-------------|
| **`privateKeyHex`** | Stark scalar (**64 hex**, no `0x`) |
| **`publicKeyHex`** | Uncompressed Stark public key **x\|\|y** (**128 hex**) |
| **`starkPubKeyX`** | x-coordinate / felt public key (**64 hex**) |

Typical errors: same as [`POST /getEd25519PrivateKey`](#post-geted25519privatekey).

<a id="get-getkeygenresultbyid"></a>
#### `GET /getKeyGenResultById`

Returns the **keygen result** for one **`requestid`** (same id as the keygen request): public key, derived addresses, **`keylist`**, and lifecycle fields such as **`status`** (including **`ejected`** after key export). There is **no** `filter` query parameter—only **`id`**. To **list** all ejected keygens, use [`GET /listKeyGenRequests`](#get-listkeygenrequests) with **`filter=ejected`**; each item’s effective **`status`** matches this endpoint’s semantics for that request.

**Where served:** **`ManagementAPIsPort`** (continuumdao-node-app, local admin). **c3caller-scanner / relayer** clients use **`ScannerRelayerPort`** when split (see [Scanner/relayer HTTP](#scanner-relayer-http)). **Not** on **`PublicDiscoveryPort`**.

A result is returned (Code 0) when either **(a)** this node completed the TSS and still has a local share (**`savedata`** present), **or (b)** the key was **ejected** on this node (**`keygenresultstatus`** **`ejected`**) so **`savedata`** / **`cggmp24aux`** were cleared but public metadata and tombstone state remain. In the usual case, **(a)** also requires at least the **MPC quorum** (*t* parties for CGGMP24 and FROST) to have sent KEYGENRESULTCONFIRMSUCCESS within 7 days. If fewer parties completed by then, the keygen is useless for signing (cannot produce a signature); the result is then deleted and the keygen request is marked failed. If this node did not complete (e.g. worker timed out) and the key is not **ejected**, it returns Code 1 "not ready". If one node returns "not ready" and another had completed, the client may need to call `getKeyGenResultById` on another node—but if fewer than the quorum completed overall, no node will keep the result (all will delete it after the 7-day timeout).

**Query Parameters:**
- `id` (required): Key generation request ID

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "requestid": "KeyGen20260111003720999cf104d0f",
    "keylist": ["node1_key", "node2_key", "node3_key"],
    "pubkeyhex": "08caf50811eb4c2bed7b3f8dc9c292b5cf521ba3774ea49dcd949e8235a48b22e8c1f16b356710aae4095e498bfff8385eada1e53a47dbdd984d32ae4d20a5de",
    "ethereumaddress": "0x85E554a6Da9c12839561Db76a6F56323e8582e83",
    "bitcoinp2wpkhmainnet": "bc1qm8kh3fp58gs593p6y7wfduznjchlajmrkl78p8",
    "bitcoinp2wpkhtestnet": "tb1qm8kh3fp58gs593p6y7wfduznjchlajmrue9565",
    "bitcoinp2wpkhsignet": "tb1qm8kh3fp58gs593p6y7wfduznjchlajmrue9565",
    "solanaaddress": "",
    "sorobanaddress": "",
    "nearaddress": "",
    "tonaddress": "",
    "suiaddress": "",
    "savedata": "HIDE ENCRYPTED DATA",
    "timepoint": "2026-01-11T00:37:20.999Z",
    "globalnonce": 0,
    "status": "agree",
    "effectiveEcdsaMpcProtocol": "cggmp24"
  }
}
```

**Note:** The `keylist` field contains all node keys that participated in key generation. **globalnonce** is the number of sign results created for this keyGen (secp256k1); it is also available via `GET /getGlobalNonceByKeyGenId`. If it's `null` in the database, the endpoint will attempt to populate it from the group configuration. **`effectiveEcdsaMpcProtocol`** summarizes the secp256k1 MPC runtime for this key (`cggmp24`; legacy rows may show `gg18`); see [effectiveEcdsaMpcProtocol](#effective-ecdsa-mpc-protocol). **`effectiveSchnorrMpcProtocol`** is **`givre`** for ed25519 / bitcoin-taproot. For secp256k1 keys, **Bitcoin SegWit v0 P2WPKH** fields (**`bitcoinp2wpkhmainnet`**, **`bitcoinp2wpkhtestnet`**, **`bitcoinp2wpkhsignet`**) are returned when derivable; see [bitcoinp2wpkh fields](#bitcoin-p2wpkh-mainnet-address). For **ed25519**, see [ed25519 derived addresses](#ed25519-derived-addresses). For **bitcoin-taproot**, see [Bitcoin Taproot derived addresses](#bitcoin-p2tr-mainnet-address). After **eject**, **`savedata`** / **`cggmp24aux`** are absent; responses may include **`keygenresultstatus`**, **`ejectedat`**, and redacted **`ejectedprivatekey`**; use [`POST /getEthereumPrivateKey`](#post-getethereumprivatekey) or [`POST /getBitcoinPrivateKey`](#post-getbitcoinprivatekey) for export on nodes that stored the ciphertext.

**`status`:** Same **effective** lifecycle as the keygen request (see [KeyGen request `status` field (stored values)](#keygen-request-status-values)): not stored on the keygen result row; if **`keygenresultstatus`** is **`ejected`**, responses force **`status`** **`ejected`**. Otherwise, if the request is still **`agree`** but this node has **`savedata`**, responses return **`success`**. Omitted if the request record cannot be loaded.

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getKeyGenResultById?id=KeyGen20260111003720999cf104d0f"
```

<a id="get-getglobalnoncebykeygenid"></a>
#### `GET /getGlobalNonceByKeyGenId`
Returns the **globalNonce** for a keyGen result. The `id` is the keyGen result id (same as the keyGen requestId).

**Query Parameters:**
- `id` (required): KeyGen result id (requestId)

**Response (secp256k1):**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "globalnonce": 5,
    "effectiveEcdsaMpcProtocol": "cggmp24"
  }
}
```

A **bitcoin-taproot** result returns **`keytype`** `bitcoin-taproot` and **`effectiveSchnorrMpcProtocol`** `givre`, and **`globalnonce`** / **`vectmshare`** follow the same GroupId secp256k1 / veCTM allocation that taproot signatures spend. An **ed25519** result returns **`keytype`** `ed25519` and **`effectiveSchnorrMpcProtocol`** `givre`, and **`globalnonce`** / **`vectmshare`** follow the same GroupId secp256k1 / veCTM allocation that ed25519 signatures spend, including Solana and Arcus. A **stark** result returns **`keytype`** `stark` and **`effectiveEcdsaMpcProtocol`** `cggmp24`, and **`globalnonce`** / **`vectmshare`** follow the same GroupId secp256k1 / veCTM allocation that stark signatures spend.

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getGlobalNonceByKeyGenId?id=KeyGen20260111003720999cf104d0f"
```

<a id="get-getfeestatusbykeygenid"></a>
#### `GET /getFeeStatusByKeyGenId`
Returns MPA wallet **fee status** for a secp256k1 keyGen: remaining signature credits, node pool balance, monthly subscription fee, and required minimum top-up for the current billing month. Monetary fields are **decimal wei strings** (integer token smallest units — no floating point).

**Query Parameters:**
- `id` (required): KeyGen result id (requestId)

**Response (secp256k1, registered):**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "globalnonce": 5,
    "remainingnonces": 15,
    "freetransactionsleft": 2,
    "remainingdepositwei": "5000000",
    "requireminimumtopupwei": "10000000",
    "currentmonthlyfeewei": "10000000",
    "currentoveragefeepernoncewei": "1000000",
    "feetokensymbol": "USDC",
    "feetokendecimals": 6,
    "registered": true,
    "effectiveEcdsaMpcProtocol": "cggmp24"
  }
}
```

| Field | Meaning |
|-------|---------|
| `remainingnonces` | Signature credits for the current funded month (free tier + overage from node pool) |
| `freetransactionsleft` | Free signatures remaining this month before overage |
| `remainingdepositwei` | Shared node credit pool balance (wei) |
| `requireminimumtopupwei` | Shortfall to fund the current month (`getRequiredMinimumTopUp` on-chain) |
| `currentmonthlyfeewei` | Frozen monthly fee for this keyGen at registration |
| `currentoveragefeepernoncewei` | Frozen overage fee per signature for this keyGen |

A **bitcoin-taproot**, **ed25519**, or **stark** KeyGen reports the same GroupId secp256k1 / veCTM remaining credits that its signatures spend.

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getFeeStatusByKeyGenId?id=KeyGen20260111003720999cf104d0f"
```

<a id="get-getnodeprivilegestatus"></a>
#### `GET /getNodePrivilegeStatus`

Returns whether this node may use privileged services (VPN now; other services later). Entitlement is **veCTM attach + voting-power threshold**, not a paid VPN month. Node trial does **not** grant services.

**Response `data`:**
- `entitled` — `nodeHasVeCtmPrivilege` on MultiSignAgentWallet
- `source` — always `vectm_attach`
- `paused` — `veCtmPrivilegesPaused`
- `hasattachedvectm` — attached NFT id on the node's withdraw authority is non-zero
- `meetsthreshold` — attached voting power meets `veCtmThresholdPower`
- `tokenid` / `thresholdpower` — decimal strings
- `reason` — set when not entitled (no attach, below threshold, or paused)

VPN admin/egress writes return **403** (not 402) when this check fails. Operational WireGuard routes (`/vpn/*`) are unchanged.

<a id="get-getkeygengroupid"></a>
#### `GET /getKeyGenGroupId` **NEW**
Gets the GroupId for a given keyGen request ID.

**Query Parameters:**
- `id` (required): Key generation request ID

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "requestid": "KeyGen20260111003720999cf104d0f",
    "groupid": "566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9"
  }
}
```

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getKeyGenGroupId?id=KeyGen20260111003720999cf104d0f"
```

**Use Cases:**
- Determine which group a keyGen belongs to
- Debug keyGen issues by identifying the group
- Query group-specific information

<a id="get-getallgroupids"></a>
#### `GET /getAllGroupIds` **NEW**
Gets all configured GroupIds and their associated keyGen results.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "groups": [
      {
        "groupId": "566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9",
        "keyGens": [
          {
            "requestid": "KeyGen20260111003720999cf104d0f",
            "pubkeyhex": "08caf50811eb4c2bed7b3f8dc9c292b5cf521ba3774ea49dcd949e8235a48b22e8c1f16b356710aae4095e498bfff8385eada1e53a47dbdd984d32ae4d20a5de",
            "keylist": ["node1_key", "node2_key", "node3_key"],
            "timepoint": "2026-01-11T00:37:20.999Z",
            "ethereumaddress": "0x85E554a6Da9c12839561Db76a6F56323e8582e83",
            "bitcoinp2wpkhmainnet": "bc1qm8kh3fp58gs593p6y7wfduznjchlajmrkl78p8",
            "bitcoinp2wpkhtestnet": "tb1qm8kh3fp58gs593p6y7wfduznjchlajmrue9565",
            "bitcoinp2wpkhsignet": "tb1qm8kh3fp58gs593p6y7wfduznjchlajmrue9565",
            "groupid": "566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9",
            "threshold": 2,
            "keytype": "secp256k1"
          }
        ]
      },
      {
        "groupId": "another_group_id",
        "keyGens": []
      }
    ]
  }
}
```

**Response Fields:**
- `groups`: Array of group data
  - `groupId`: The group identifier
  - `keyGens`: Array of key generation results for this group
    - `requestid`: Key generation request ID
    - `pubkeyhex`: Generated public key (128 hex characters)
    - `keylist`: Array of node keys that participated (may be empty if not saved)
    - `timepoint`: When the key was generated
    - `ethereumaddress`: Ethereum address (for secp256k1 keys)
    - `bitcoinp2wpkhmainnet`: Bitcoin mainnet P2WPKH / `bc1q…` (for secp256k1 keys; see [Bitcoin P2WPKH derived addresses](#bitcoin-p2wpkh-mainnet-address))
    - `bitcoinp2wpkhtestnet`: Bitcoin TestNet3 P2WPKH / `tb1…`
    - `bitcoinp2wpkhsignet`: Bitcoin Signet P2WPKH (often same `tb1…` string as testnet under **btcd** SigNet params)
    - `solanaaddress`: Solana address (for ed25519 keys)
    - `sorobanaddress`: Soroban/Stellar address (for ed25519 keys)
    - `nearaddress`: NEAR address (for ed25519 keys)
    - `tonaddress`: TON address (for ed25519 keys)
    - `suiaddress`: Sui account address (for ed25519 keys; see [ed25519 derived addresses](#ed25519-derived-addresses))
    - `groupid`: Group ID (redundant but included for convenience)
    - `threshold`: Signing threshold
    - `keytype`: Key type (`"secp256k1"`, `"ed25519"`, `"bitcoin-taproot"`, or `"stark"`)

**Note:** 
- `savedata` is excluded for security
- Groups with errors still appear with empty `keyGens` array
- Results are sorted by `timepoint` (newest first)

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getAllGroupIds"
```

**Use Cases:**
- Get overview of all groups and their keyGens
- Verify that `keylist` is populated for all keyGens
- Debug missing keyList issues
- Monitor key generation across all groups

<a id="get-listgroupresults"></a>
#### `GET /listGroupResults`
Lists every **configured** MPC group and the **member node public keys** for each group (the new-group **`KeyList`**, exposed as `nodeKeys`). This is lighter than [`GET /getAllGroupIds`](#get-getallgroupids), which also loads all keyGen documents per group.

**Query parameters (all optional):**

| Parameter | Semantics |
|-----------|-----------|
| `node_key` | **Repeatable** (`?node_key=a&node_key=b`). If any non-empty values are sent, only groups whose `nodeKeys` contain **every** listed key (**AND**, exact string match after trim) are returned. |
| `exclude_node_key` | **Repeatable**. Omit any group whose `nodeKeys` contain **at least one** of the listed keys. |

Filters apply after resolving each group’s `nodeKeys` (empty if the group record is missing or has no `KeyList`).

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "groups": [
      {
        "groupId": "566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9",
        "nodeKeys": ["node1_key_hex", "node2_key_hex", "node3_key_hex"]
      }
    ]
  }
}
```

**Examples:**
```bash
# All configured groups with member node keys
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listGroupResults"

# Only groups that include this node (single value)
curl -G "$MPC_AUTH_URL:$MANAGEMENT_PORT/listGroupResults" --data-urlencode "node_key=NODE_PUBKEY_HEX"

# Only groups that include both keys (AND)
curl -G "$MPC_AUTH_URL:$MANAGEMENT_PORT/listGroupResults" \
  --data-urlencode "node_key=KEY_A" \
  --data-urlencode "node_key=KEY_B"

# Exclude groups that contain a given member
curl -G "$MPC_AUTH_URL:$MANAGEMENT_PORT/listGroupResults" --data-urlencode "exclude_node_key=NODE_PUBKEY_HEX"
```

**Use Cases:**
- Enumerate group membership without scanning keyGen collections
- Find which groups include a specific node (or a set of nodes)
- Exclude groups that still contain retired or unwanted node keys

### 6a. KeyGen Messaging

Per-keyGen channels for nodes in that key’s **`KeyList`**. Full request bodies, query parameters, and error codes: [`API_KEYGEN_MESSAGING.md`](./API_KEYGEN_MESSAGING.md).

<a id="post-sendmessage"></a>
#### `POST /sendMessage`
Creates a message (top-level or reply). **Requires management key signature.** See [`API_KEYGEN_MESSAGING.md` → `POST /sendMessage`](./API_KEYGEN_MESSAGING.md#post-sendmessage).

<a id="get-listmessages"></a>
#### `GET /listMessages`
Lists messages with filters and pagination. See [`API_KEYGEN_MESSAGING.md` → `GET /listMessages`](./API_KEYGEN_MESSAGING.md#get-listmessages).

<a id="get-getmessagebyid"></a>
#### `GET /getMessageById`
Returns one message by id. See [`API_KEYGEN_MESSAGING.md` → `GET /getMessageById`](./API_KEYGEN_MESSAGING.md#get-getmessagebyid).

<a id="get-getmessagethread"></a>
#### `GET /getMessageThread`
Returns a top-level message and nested replies (max depth 3). See [`API_KEYGEN_MESSAGING.md` → `GET /getMessageThread`](./API_KEYGEN_MESSAGING.md#get-getmessagethread).

<a id="post-markmessageread"></a>
#### `POST /markMessageRead`
Adds a read receipt for the calling node. **Requires management key signature.** See [`API_KEYGEN_MESSAGING.md` → `POST /markMessageRead`](./API_KEYGEN_MESSAGING.md#post-markmessageread).

<a id="post-multimarkmessagesread"></a>
#### `POST /multiMarkMessagesRead`
Marks multiple messages read in one request. **Requires management key signature.** See [`API_KEYGEN_MESSAGING.md` → `POST /multiMarkMessagesRead`](./API_KEYGEN_MESSAGING.md#post-multimarkmessagesread).

<a id="post-deletemessage"></a>
#### `POST /deleteMessage`
Deletes a message and its reply tree; originator only. **Requires management key signature.** See [`API_KEYGEN_MESSAGING.md` → `POST /deleteMessage`](./API_KEYGEN_MESSAGING.md#post-deletemessage).

<a id="post-multideletemessages"></a>
#### `POST /multiDeleteMessages`
Deletes multiple messages (and trees); originator-only per message. **Requires management key signature.** See [`API_KEYGEN_MESSAGING.md` → `POST /multiDeleteMessages`](./API_KEYGEN_MESSAGING.md#post-multideletemessages).

### 8. Signing

<a id="post-signrequest"></a>
#### `POST /signRequest`
Creates a new signing request. **Requires relayer authentication.**

**Request Body:**
```json
{
  "clientSig": "<client signature over message>",
  "keyList": ["node1_key", "node2_key", "node3_key"],
  "pubKey": "08caf50811eb4c2bed7b3f8dc9c292b5cf521ba3774ea49dcd949e8235a48b22e8c1f16b356710aae4095e498bfff8385eada1e53a47dbdd984d32ae4d20a5de",
  "msgHash": "751f68b43977269a16128143fa15e0e7ab3c15ba52484fe8278796561505698b",
  "msgRaw": "<raw message bytes>",
  "relayerPublicKey": "ed8639ee02b0e0cb8caade8ea24c71b1c60c55fa241032767e67c4da6e691f5fd08a36b005a2c1fd68c9b5a04137c406d458ba73b562aa269f52ceb6a285e41a",
  "relayerSignature": "<relayer signature over request>",
  "chainID": "11155111",
  "sourceTxHash": "",
  "sourceChainID": "",
  "destinationChainID": "11155111",
  "destinationAddress": "0x...",
  "extraJSON": "{}"
}
```

**Field Descriptions:**
- `clientSig` (required): Client signature over the message
- `keyList` (required): Array of node keys. Can be an empty array `[]` (mpc-auth will use the keyList from KeyGenResult) or a specific subset. Must not be `null`.
- `pubKey` (required): Public key (128 hex characters) from key generation
- `msgHash` (required): Keccak256 hash of the message to sign
- `msgRaw` (optional): Raw message bytes (hex encoded)
- `relayerPublicKey` (required): Relayer's public key (128 hex characters, no `0x` prefix)
- `relayerSignature` (required): Relayer's signature over the request (excluding `relayerSignature` field)
- `chainID` (optional): Chain ID for chain-specific access control
- `sourceTxHash` (optional): Source transaction hash for cross-chain operations
- `sourceChainID` (optional): Source chain ID for cross-chain operations
- `destinationChainID` (optional): Destination chain ID (EVM signatures only; stored and returned in `listSignRequests` / `getSignRequestById`)
- `destinationAddress` (optional): Destination address (EVM signatures only; stored and returned in `listSignRequests` / `getSignRequestById`)
- `extraJSON` (optional): Arbitrary JSON string for node context. Stored and returned in `listSignRequests` / `getSignRequestById`. EIP-712 uses `signRequestKind` `eip712`. Paradex SNIP-12 uses `signRequestKind` `stark_snip12` with `snip12` legs. Arcus ed25519 payload signs use `signRequestKind` `payload_sign_ed25519` and `billingKeyGenPubKey`. `personal_sign` and Bitcoin transfer metadata also live here.
- `signatureText` (optional): For EVM/secp256k1, a JSON string with structure `{"signature": "<function signature>", "names": ["<name1>", "<name2>", ...]}` where `signature` is the function selector text (e.g. `transfer(address,uint256)`) and `names` is an array of parameter names in order (one per argument). Example: `{"signature": "transfer(address,uint256)", "names": ["to", "amount"]}`. Other chains: program name or custom text. Stored and returned in `listSignRequests` / `getSignRequestById`.
- `purpose` (optional): Free text from the creator, max 256 characters; visible to nodes when they list or get the sign request so they can read it before calling `signRequestAgree`

**Important Notes:**
- **KeyList Handling:** `keyList` should be `[]` (empty array) or a specific node key list. It is required (not `null`).
- **Relayer Authentication:**
  - Relayer must be whitelisted and active
  - Signature verification uses exact JSON structure matching mpc-auth's `SignRequestPost`
  - Case-sensitive: `relayerPublicKey` must match exactly what's stored in the database
- **Key type:** SignRequest only accepts keys with MsgCheck type `tx-check`. For keys with MsgCheck `multi-agree`, use `POST /multiSignRequest` instead.
- **CGGMP24 secp256k1 keys:** Signing requires a completed distributed **KeyShare**. If aux merge is incomplete, sign creation returns an error (see **`docs-internal/CGGMP24_ROADMAP.md`** in mpc-auth).
- **Client sig for tx-check:** For `tx-check` (relayer) keys, `clientSig` is **not** verified. Relayer authentication (relayerPublicKey + relayerSignature) is sufficient. Tx-check keys are often created with a placeholder client key at keygen; the relayer is the authorized party. You may send an empty or placeholder `clientSig` for SignRequest. For `multi-agree` keys (multiSignRequest), client sig is still verified.

**Relayer-facing endpoints (no client-sig failure for tx-check flow):**

| Endpoint | Auth | Notes |
|----------|------|--------|
| `GET /version` | None | Health/version check. **"Connection refused"** here means the MPC node is not reachable (not running, wrong port, or firewall), not a signature error. |
| `POST /signRequest` | Relayer only | Requires `relayerPublicKey` + `relayerSignature`. Client sig is **not** verified for tx-check keys. |
| `GET /getSignRequestById` | None | Query by request id. |
| `GET /getSignResultById` | None | Query by request id. |
| `GET /listSignRequests` | None | List with filter/pagination. |

Management-key endpoints (`keyGenRequest`, `keyGenRequestRetry`, `newGroupRequest`, `newGroupRequestRetry`, etc.) are used by the node operator/frontend, not by the relayer; they require NodeMgtKey or PublicMgtKey signature.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": "Sign20260111003720999cf104d0f"
}
```

**Example:**
```bash
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/signRequest \
  -H "Content-Type: application/json" \
  -d '{
    "clientSig": "0x...",
    "keyList": [],
      "pubKey": "08caf50811eb4c2bed7b3f8dc9c292b5cf521ba3774ea49dcd949e8235a48b22e8c1f16b356710aae4095e498bfff8385eada1e53a47dbdd984d32ae4d20a5de",
    "msgHash": "751f68b43977269a16128143fa15e0e7ab3c15ba52484fe8278796561505698b",
    "msgRaw": "",
    "relayerPublicKey": "ed8639ee02b0e0cb8caade8ea24c71b1c60c55fa241032767e67c4da6e691f5fd08a36b005a2c1fd68c9b5a04137c406d458ba73b562aa269f52ceb6a285e41a",
    "relayerSignature": "0x...",
    "chainID": "11155111",
    "sourceTxHash": "",
    "sourceChainID": ""
  }'
```

**Error Responses:**
- `400 Bad Request`: Invalid parameters, or key is not tx-check type
- `401 Unauthorized`: Relayer not whitelisted or invalid signature
- `403 Forbidden`: Relayer inactive or chain access denied
- `500 Internal Server Error`: Internal processing error

<a id="post-multisignrequest"></a>
#### `POST /multiSignRequest`
Creates a new signing request for **multi-agree keys only**. No relayer authentication; uses the same internal sign flow as `signRequest`. Nodes in the same GroupId must agree via `POST /signRequestAgree`; when enough nodes have agreed, the message(s) are signed. Supports **single** (one message) and **batch** (N messages in one request: one agree, one trigger, one SignResult with N signatures). Supports **gas token (native transfer) requests**: use optional `sendGas` and `value` for "Send gas" flows; they are part of the signed payload and stored in `ExtraJSON` so all nodes see them in `getSignRequestById` and `listSignRequests`.

**CGGMP24 secp256k1:** Same KeyShare completion requirement as `POST /signRequest`. N parallel sign workers run (one per batch index).

**Single vs batch:** For a **single** message, send `msgHash` (required) and optional `msgRaw`. For a **batch** of N messages (e.g. a sequence of transactions), send `messageHashes` (array of N hex strings, length ≥ 2) and optionally `messageRawBatch` (length 0 or N); do not send `msgHash`/`msgRaw` for batch. One agree and one trigger then produce one SignResult whose `batchSignatures` array holds the N signatures (see `GET /getSignResultById`). 
**Management signature (`nonce`, `nodeKey`, `clientSig`), and `purpose` in the signed payload:**

Requires **management key authentication** (Ethereum **`NodeMgtKey`** / **`personal_sign`** or Ed25519 **`PublicMgtKey`** / added keys). Fetch the current nonce from **`GET /getPublicMgtKeyNonce`** (Ed25519) or **`GET /getNodeMgtKeyNonce`** (Ethereum) immediately before building the body. The signed message is **`json.Marshal`** of the full POST body with **`clientSig`** and **`signedMessage`** cleared (same pattern as **`POST /triggerSignRequestById`**). **`nodeKey`** (128 hex from **`GET /getNodeKey`**) is **required** and binds the signature to this MPC node.

- **`purpose` in JSON:** The `purpose` field is **always present** in the Go request struct’s JSON encoding: `encoding/json` emits **`"purpose"`** even when the value is `""`. The signed payload **must include the `purpose` key** (string, possibly empty). This aligns with the stored **Purpose** map (creator node key → text, including empty text).
- **Ethereum (`NodeMgtKey`):** `personal_sign` over the canonical JSON string (with `clientSig` cleared).
- **Ed25519 (`PublicMgtKey` or added key):** Sign the same canonical JSON string (128-hex signature).

**Request Body (single):**
```json
{
  "nonce": 1,
  "nodeKey": "<128-hex MPC node key from GET /getNodeKey>",
  "clientSig": "<management signature over JSON with clientSig cleared>",
  "keyList": ["node1_key", "node2_key", "node3_key"],
  "pubKey": "08caf50811eb4c2bed7b3f8dc9c292b5cf521ba3774ea49dcd949e8235a48b22e8c1f16b356710aae4095e498bfff8385eada1e53a47dbdd984d32ae4d20a5de",
  "msgHash": "751f68b43977269a16128143fa15e0e7ab3c15ba52484fe8278796561505698b",
  "msgRaw": "<raw message bytes, hex encoded>",
  "destinationChainID": "11155111",
  "destinationAddress": "0x...",
  "extraJSON": "{}",
  "purpose": "",
  "sendGas": true,
  "value": "1000000000000000000"
}
```

**Request Body (batch):** Same as above but use `messageHashes` and optional `messageRawBatch` instead of `msgHash`/`msgRaw`:
```json
{
  "nonce": 1,
  "nodeKey": "<128-hex MPC node key>",
  "clientSig": "...",
  "keyList": ["node1_key", "node2_key", "node3_key"],
  "pubKey": "08caf...",
  "messageHashes": ["hash1_hex", "hash2_hex", "hash3_hex"],
  "messageRawBatch": ["raw1_hex", "raw2_hex", "raw3_hex"],
  "destinationChainID": "11155111",
  ...
}
```

**Field Descriptions:**
- `nonce` (required): Anti-replay nonce from **`GET /getPublicMgtKeyNonce`** or **`GET /getNodeMgtKeyNonce`** (must match the signing key).
- `nodeKey` (required): This node's MPC public key (128 hex from **`GET /getNodeKey`**); binds the management signature to this node.
- `clientSig` (required): Management signature over the canonical JSON body with **`clientSig`** and **`signedMessage`** cleared; see **Management signature** above.
- `keyList` (required): Array of node keys in the same GroupId that may participate; can be empty array `[]` to use keyList from KeyGenResult
- `pubKey` (required): Public key (128 hex characters) from key generation (must be multi-agree key)
- `msgHash` (required for **single**): 32-byte digest to sign. For secp256k1 this is typically the Keccak256 hash of the message. For **stark** SNIP-12 it is the SNIP-12 digest padded to 32 bytes; mpc-auth signs that prehash as-is. Omit when using `messageHashes` (batch). **EVM broadcast:** For secp256k1 keys, if the client will build a signed tx and call `eth_sendRawTransaction`, the recovered signer must match the keyGen's `ethereumaddress`. That only holds when the signature is over the **transaction signing hash** (hash of the serialized unsigned EIP-1559/legacy tx). If the client sends a different hash (e.g. only `keccak256(msgRaw)`), the MPC signs it correctly, but using that (r,s,v) on the full tx yields a different recovered address; send the tx signing hash as `msgHash` and use the same nonce/gas when building the signed tx.
- `msgRaw` (optional, **single**): Raw message bytes (hex encoded). Omit for batch.
- `messageHashes` (optional, **batch**): Array of N message hashes (hex strings), in order. When length ≥ 2, creates a batch request; `msgHash`/`msgRaw` are ignored. Each element must be valid hex.
- `messageRawBatch` (optional, **batch**): Array of N raw messages (hex encoded) for display/audit. Length must be 0 or equal to `messageHashes` length.
- `destinationChainID` (required): Destination chain ID for the signed message (EVM signatures only; stored and returned in `listSignRequests` / `getSignRequestById` so the node key knows which chain the signature is destined for)
- `destinationAddress` (optional): Destination address (EVM signatures only; stored and returned in `listSignRequests` / `getSignRequestById`)
- `extraJSON` (optional): Arbitrary JSON string for node context. Stored and returned in `listSignRequests` / `getSignRequestById`. For send-gas requests, the backend merges `sendGas` and `value` into this object before storing. A Bitcoin transfer sets `bitcoinTransfer` inside this string. `bitcoinSecurityCheck: true` opts that transfer into the [optional Bitcoin Core check](#optional-bitcoin-security-check). EIP-712 uses `signRequestKind` `eip712` and `eip712` legs. Paradex SNIP-12 uses `signRequestKind` `stark_snip12` and `snip12` legs on a **stark** KeyGen. Arcus ed25519 payload signs use `signRequestKind` `payload_sign_ed25519` and `billingKeyGenPubKey` on an **ed25519** KeyGen.
- `signatureText` (optional): For EVM/secp256k1, a JSON string with structure `{"signature": "<function signature>", "names": ["<name1>", "<name2>", ...]}` where `signature` is the function selector text (e.g. `transfer(address,uint256)`) and `names` is an array of parameter names in order. Example: `{"signature": "transfer(address,uint256)", "names": ["to", "amount"]}`. Other chains: program name or custom text. Stored and returned in `listSignRequests` / `getSignRequestById`.
- `purpose` (optional text, **required JSON key for signing**): Free text from the creator, max 256 characters; use `""` when there is no description. Visible to nodes considering `signRequestAgree` (stored and returned in list/get endpoints and `getSignResultById`). Stored as a map in `Purpose`: the creator node key (128 hex) is the key and the purpose text is the value, so the originator is identifiable even when the text is empty. The signed JSON / **`messageToSign`** **always** includes `"purpose"` (see signing rules above). Example response: `"Purpose": { "04a1b2c3...128hex": "Bridge transfer to L2" }`.
- `sendGas` (optional, **multi-agree gas token only**): Set to `true` for native transfer requests created from the Assets "Send gas" dialog. Included in the signed payload when present. Stored in `ExtraJSON` and propagated; returned in `getSignRequestById` and `listSignRequests` via `ExtraJSON`.
- `value` (optional, **multi-agree gas token only**): Amount in wei for the native transfer. Included in the signed payload when present. Stored in `ExtraJSON` and propagated; returned in `getSignRequestById` and `listSignRequests` via `ExtraJSON`. Also available in sign result metadata for Execute.
- **`txParams`** (optional, **EVM**): Proposal-time gas/nonce snapshot for **single-tx** requests — same shape as trigger/GET `txParams` (`nonce`, `gasLimit`, `txType`, EIP-1559 or legacy fee fields). Stored on **`proposal_tx_params`** (one entry) and **propagated**. **Mutually exclusive** with **`proposalTxParams`** on the same POST.
- **`proposalTxParams`** (optional, **EVM**): For **batch**, array of length **N** = **`len(messageHashes)`**, one **`txParams`‑shaped** object per index. For **single-tx**, at most **one** element (equivalent to **`txParams`**). Propagated. **Mutually exclusive** with **`txParams`**.
- **`skipMessageHashVerification`** (optional): Boolean; stored and propagated. Reserved for server-side hash recomputation policy (strict vs skip); does not change **`msgHash`** / **`messageHashes`** on the wire.
- **`expiryDate`** (optional): Unix timestamp in **seconds** (UTC) when this sign request expires and can no longer be agreed or triggered. Must be strictly in the future at creation. Included in the signed JSON. When omitted, the backend sets **`expiryDate = timepoint + 7 days`** (same default idle window as before). Propagated to all nodes; returned in **`listSignRequests`** / **`getSignRequestById`** as **`expiryDate`**. When **`now > expiryDate`**, status becomes **`expired`** (terminal; cannot be resurrected).

**Response (success):** Standard **`APIResponse`**. **`data`** is an object:

```json
{
  "code": 0,
  "error": "",
  "data": {
    "requestId": "Sign20260111003720999cf104d0f",
    "warnings": [
      { "code": 0, "detail": "…" }
    ]
  }
}
```

- **`requestId`:** Signing request id (same value older builds returned as a plain string in **`data`**).
- **`warnings`:** Optional array of **`{ code, detail }`** (`code` **0** = informational config/membership drift when the request still proceeds). Omitted or empty when none.

**Example:**
```bash
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/multiSignRequest \
  -H "Content-Type: application/json" \
  -d '{
    "clientSig": "0x...",
    "keyList": [],
    "pubKey": "08caf50811eb4c2bed7b3f8dc9c292b5cf521ba3774ea49dcd949e8235a48b22e8c1f16b356710aae4095e498bfff8385eada1e53a47dbdd984d32ae4d20a5de",
    "msgHash": "751f68b43977269a16128143fa15e0e7ab3c15ba52484fe8278796561505698b",
    "msgRaw": "",
    "destinationChainID": "11155111",
    "destinationAddress": "0x...",
    "extraJSON": "{}",
    "purpose": ""
  }'
```

**Error Responses:**
- `400 Bad Request`: Key not found or key is not multi-agree type; for single, missing `msgHash`; for batch, invalid `messageHashes` (e.g. non-hex or `messageRawBatch` length not 0 or N); **`expiryDate` not in the future**; Ethereum wallet / NodeMgtKey path with empty `signedMessage`
- `401 Unauthorized`: Client signature invalid
- `500 Internal Server Error`: Internal processing error

<a id="get-listsignrequests"></a>
#### `GET /listSignRequests`
Lists all signing requests with filtering and pagination. Use this (and `getSignRequestById`) to see which node keys have already agreed: **SigList** contains node key → signature for each node that has agreed; any node in **KeyList** that is missing from SigList or has an empty signature can still call `POST /signRequestAgree`.


**Query Parameters:**
- `filter` (optional): `all`, `live`, `pending`, `success`, `blocked`, `shelved`, `expired` (default: `all`). Values align with sign request lifecycle status.
  - `all`: All sign requests (any status, including `live`)
  - `live`: Sign requests with status `live` (active requests not yet agreed by this node, success, blocked, shelved, or expired)
  - `pending`: Sign requests with status `pending` (this node has called signRequestAgree; not propagated to other nodes)
  - `success`: Sign requests with status `success` (a sign result was created for the request)
  - `blocked`: Sign requests with status `blocked` (MPC quorum agreements can no longer be reached among remaining participants)
  - `shelved`: Sign requests with status `shelved` (originator shelved the request)
  - `expired`: Sign requests with status `expired` (past **`expiryDate`**; auto-set by hourly worker; cannot be agreed or triggered)
- `pagenum` (optional, default: 0)
- `pagesize` (optional, default: 10)
- `fromTime` (optional): Only include requests with `timepoint` ≥ this value (Unix timestamp in seconds).
- `toTime` (optional): Only include requests with `timepoint` ≤ this value (Unix timestamp in seconds). If both `fromTime` and `toTime` are set, `fromTime` must be ≤ `toTime`.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": [
    {
      "requestid": "Sign20260111003720999cf104d0f",
      "PubKey": "08caf50811eb4c2bed7b3f8dc9c292b5cf521ba3774ea49dcd949e8235a48b22...",
      "MessageHash": "751f68b43977269a16128143fa15e0e7ab3c15ba52484fe8278796561505698b",
      "MessageRaw": "",
      "KeyList": ["node1_key", "node2_key", "node3_key"],
      "ClientSigs": {
        "node1_key": "0x...",
        "node2_key": ""
      },
      "SigList": {
        "node1_key": "80485a105bbdefc74c3e08e51c39f2bbcac037679bde0956c02e6709b996e9f3...",
        "node2_key": ""
      },
      "IsTestTransaction": true,
      "DestinationChainID": "11155111",
      "DestinationAddress": "0x...",
      "ExtraJSON": "{}",
      "SignatureText": "{\"signature\": \"transfer(address,uint256)\", \"names\": [\"to\", \"amount\"]}",
      "RejectedBy": [],
      "Purpose": { "04a1b2c3d4e5f6...128hex": "Bridge transfer to L2" },
      "Thoughts": {},
      "KeyGenRequestId": "KeyGen20260217130529999704c2304",
      "expiryDate": 1736558240,
      "timepoint": "2026-01-11T00:37:20Z"
    }
  ]
}
```

**Note:** `Purpose` is a key/value map: node key (128 hex) → purpose text. For **multiSignRequest** the creator node key is the key and the purpose text they sent is the value; for **signRequest** (tx-check) the node that received the request is the key and the purpose text is the value.

**Response field descriptions (each item in `data`):**
- `requestid`: Sign request ID (use with `POST /signRequestAgree` and `GET /getSignResultById`)
- `PubKey`: MPC public key (128 hex) for this sign request
- `MessageHash`, `MessageRaw`: For **single** requests, the message to sign (Keccak256 hash and optional raw bytes). For **batch** requests, `MessageHash`/`MessageRaw` are the first element; use `MessageHashes`/`MessageRawBatch` for the full list.
- `BatchSignRequest` (optional): When `true`, this is a batch request; use `MessageHashes` and optionally `MessageRawBatch`.
- `BatchSize` (optional): Number of messages in the batch (N); present when `BatchSignRequest` is true.
- `MessageHashes` (optional): When batch, array of N message hashes (hex), in order.
- `MessageRawBatch` (optional): When batch, array of N raw messages (hex) for display/audit; may be empty.
- `KeyList`: Node keys that may participate in signing (same GroupId as the key)
- `ClientSigs`: Map of node key → client signature (from the node when agreeing); empty or missing means that node has not agreed yet
- `SigList`: Map of node key → agreement signature for nodes that have agreed. **If a node is in KeyList but missing from SigList or has an empty value, that node can call `POST /signRequestAgree`.**
- `IsTestTransaction`: Whether the request was created without source tx verification
- `DestinationChainID`: Chain ID the signature is destined for (EVM signatures only). Set for requests created via `multiSignRequest` or passed in `signRequest`; empty if not provided.
- `DestinationAddress`: Destination address when provided at request creation (EVM signatures only); empty if not provided.
- `ExtraJSON`: Arbitrary JSON string passed at request creation (e.g. for node context); stored and returned in listSignRequests; empty if not provided. For **multi-agree send-gas** requests, the backend merges `sendGas` and `value` into this object, so the app can read them for Join/Execute UI and for building the native transfer at Get Sig/Execute.
- `SignatureText`: For EVM/secp256k1, JSON string `{"signature": "<function signature>", "names": ["<name1>", ...]}` (signature = selector text, names = parameter names in order). Other chains: program name or custom text. Stored and returned in listSignRequests; empty if not provided.
- `RejectedBy`: (multi-agree only) List of node keys that declined to sign.
- `Purpose`: Key/value map: node key (128 hex) → purpose text (max 256 chars per entry). Visible to nodes considering agree/reject. The key identifies which node created or submitted the request (multiSignRequest: creator node; signRequest/tx-check: node that received the request).
- `Thoughts`: Map of node key → optional comment (max 256 chars each) from each node when they called `signRequestAgree` (accept or reject).
- `KeyGenRequestId`: Key generation request ID (keyGenId) for the MPC key used by this sign request (same as the keygen request that produced `PubKey`). Included in listSignRequests, getSignRequestById, getSignResultById, and listSignRequestsReady.
- `expiryDate`: Unix seconds (UTC) when this sign request expires. Set at creation (default: **`timepoint + 7 days`** when omitted on POST). When past this time, status becomes **`expired`** and agree/trigger are rejected.
- `status`: Sign request lifecycle status: `"live"` (default after creation), `"pending"` (set locally when this node has called `POST /signRequestAgree`; not propagated), `"shelved"` (set by the originator via `POST /shelveSignRequest`), `"blocked"` (set automatically when the **MPC quorum** can no longer be reached), `"expired"` (set when past **`expiryDate`**; terminal), or `"success"` (set when a sign result is created). Omitted or `"live"` until set.
- `timepoint`: When the request was recorded
- Railgun shield key: this sign-request object does not include `railgunAddress`. When `ExtraJSON` has `signRequestKind` `personal_sign` and `delivery.kind` `railgun_shield_signature`, [`GET /getSignResultById`](#get-getsignresultbyid) and each matching item in [`GET /listSignResults`](#get-listsignresults) add `railgunAddress` (the KeyGen `0zk` address) and `shieldSignature` (`0x` + `r` + `s` + `v`). [`GET /listSignRequests`](#get-listsignrequests), [`GET /getSignRequestById`](#get-getsignrequestbyid), and [`GET /listSignRequestsReady`](#get-listsignrequestsready) return that same `ExtraJSON` so the request can be recognized before the result exists.

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listSignRequests?filter=all&pagenum=0&pagesize=10"
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listSignRequests?filter=live&pagenum=0&pagesize=10"
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listSignRequests?filter=pending&pagenum=0&pagesize=10"
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listSignRequests?filter=success&pagenum=0&pagesize=10"
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listSignRequests?filter=blocked&pagenum=0&pagesize=10"
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listSignRequests?filter=shelved&pagenum=0&pagesize=10"
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listSignRequests?filter=all&pagenum=0&pagesize=10&fromTime=1704067200&toTime=1704153600"
```

<a id="get-getsignrequestbyid"></a>
#### `GET /getSignRequestById`
Gets a specific signing request by ID. Returns the same structure as each item in `listSignRequests` (including `KeyGenRequestId`, `DestinationChainID`, `Purpose`, **`proposalTxParams`** / **`proposal_tx_params`** when set at **`multiSignRequest`**, **`TxParams`** / **`executeTxParams`** for **local** execute snapshots after trigger — field names match the JSON your **mpc-auth** build emits). Optional fields only appear if this node is running a build that includes them (see note under `listSignRequests`). A Railgun shield-key `personal_sign` is recognized from `ExtraJSON` (`signRequestKind` `personal_sign`, `delivery.kind` `railgun_shield_signature`). The KeyGen `0zk` address is `railgunAddress` on [`GET /getSignResultById`](#get-getsignresultbyid) and [`GET /listSignResults`](#get-listsignresults), not on this request.

**Query Parameters:**
- `id` (required): Sign request ID
- `tx_params` (optional): If `1`, response **`data`** is **only** the TxParams payload for **Execute**, not the full sign request:
  - **Single-tx:** one JSON **object** (`nonce`, `gasLimit`, `txType`, EIP-1559 or legacy fee fields).
  - **Batch** (multiple `messageHashes`): JSON **array** of **N** objects — one per batch index — in order. **Precedence per slot:** if the originator ran **`POST /triggerSignRequestById`** on **this** node, the merged **execute** snapshot (**`execute_tx_params`**) is returned when present; otherwise **`proposal_tx_params`** for that index; if neither exists for that index, the slot may be `null` or missing depending on stored data.

Without **`tx_params=1`**, full sign request JSON includes propagated **`proposal_tx_params`** (and on the originator after trigger, local **`execute_tx_params`** / **`TxParams`** for execute snapshots — not propagated to peers). On the **originator**, **`messageHashes`** / **`messageRawBatch`** on the sign request may be **updated** when trigger included optional **`messageHashes`** / **`messageRawBatch`** (fee bump or dropping a leg — see [triggerSignRequestById](#post-triggersignrequestbyid)); other nodes’ **`SIGNREQUEST`** documents may still show **proposal** digests — use **`GET /getSignResultById`** for the **SignResult** snapshot all signers used after confirm.

**EVM Execute:** Callers should prefer **`?tx_params=1`** so automation gets the same nonce/gas/fees used for the signing digest (**`MessageHash`** or batch **`messageHashes`**). If **`data`** is **`null`**, proposal fields were not sent at **`multiSignRequest`** and trigger did not persist a merged snapshot — use **`--sign-request-file`** / compose output or trigger with **`txParams`** / **`txParamsBatch`** as documented under [triggerSignRequestById](#post-triggersignrequestbyid).

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getSignRequestById?id=Sign20260111003720999cf104d0f"
```

**Example (TxParams only):**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getSignRequestById?id=Sign20260111003720999cf104d0f&tx_params=1"
```

<a id="post-signrequestagree"></a>
#### `POST /signRequestAgree`
Agrees to or rejects a signing request. **Requires management key authentication** for **multi-agree** keys (same **`nonce` + `nodeKey` + `clientSig`** pattern as **`POST /triggerSignRequestById`**, **`POST /keyGenRequestAgree`**, etc.). **tx-check (relayer)** keys are unchanged: request body may be `requestId` only; no management signature is verified.

- **tx-check (relayer):** Unchanged. Request body is `requestId` (+ optional `clientSig`); no `accept` or `thoughts` field. Relayer flow is not affected.
- **multi-agree:** Optional `accept` (boolean). Omitted or `true` = agree to sign (same as before). `false` = reject: this node is recorded as having declined in **RejectedBy**. The client must sign the canonical JSON body (including `requestId`, `nonce`, `nodeKey`, `clientSig` empty, `accept`, and `thoughts` when present). Other nodes may still agree; rejection is per-node.

**Expiry:** If the sign request status is **`expired`** or **`now > expiryDate`**, the server returns an error and does not record agree/reject.

**Request Body:**
- `requestId` (required): Sign request ID
- `nonce` (required for multi-agree when management sig check enabled): From **`GET /getPublicMgtKeyNonce`** (Ed25519) or **`GET /getNodeMgtKeyNonce`** (Ethereum **`NodeMgtKey`**)
- `nodeKey` (required for multi-agree): This node's MPC public key (128 hex from **`GET /getNodeKey`**); binds the signature to this node
- `clientSig` (required for multi-agree when management sig check enabled): Management signature over **`json.Marshal`** of the body with **`clientSig`** and **`signedMessage`** cleared (includes `requestId`, `nonce`, `nodeKey`, `accept`, `thoughts` when present)
- `accept` (optional, **multi-agree only**): `true` or omitted = agree to sign; `false` = reject (drops from this node's pending list). Ignored for tx-check.
- `thoughts` (optional): Comment from this node when agreeing or rejecting, max 256 characters; stored per node key and returned in list/get and `getSignResultById`.

**Example (multi-agree agree):**
```json
{ "requestId": "Sign20260111003720999cf104d0f", "nonce": 1, "nodeKey": "<128-hex>", "clientSig": "0x...", "accept": true }
```

**Example (multi-agree agree with thoughts):**
```json
{ "requestId": "Sign20260111003720999cf104d0f", "nonce": 1, "nodeKey": "<128-hex>", "clientSig": "0x...", "accept": true, "thoughts": "Verified on explorer" }
```

**Example (multi-agree reject):**
```json
{ "requestId": "Sign20260111003720999cf104d0f", "nonce": 1, "nodeKey": "<128-hex>", "clientSig": "0x...", "accept": false }
```

**Example (multi-agree reject with thoughts):**
```json
{ "requestId": "Sign20260111003720999cf104d0f", "nonce": 1, "nodeKey": "<128-hex>", "clientSig": "0x...", "accept": false, "thoughts": "Risk too high" }
```

**Response:**
- On agree: `"data": "success to agree signrequest with requestid ..."`
- On reject (multi-agree only): `"data": "success to reject signrequest with requestid ..."`

<a id="get-listsignresults"></a>
#### `GET /listSignResults`
Lists sign results with optional filter and pagination. Each item in the response has the **same fields** as a single `GET /getSignResultById` result (requestid, messagehash, sigdata, sigr, sigs, sigrecover, timepoint, keylist, participatingkeys, signaturehex, keytype, signatureformat, DestinationChainID, DestinationAddress, ExtraJSON, RejectedBy, Purpose, Thoughts, KeyGenRequestId, status, transactionhash, shelved, and ethereumSignature when applicable). A Railgun shield-key result also includes `railgunAddress` and `shieldSignature`. For **batch** sign results, each item also includes `batchSignResult`, `batchSize`, and `batchSignatures` (array of N signature entries); see `GET /getSignResultById` for the batch response shape.

**Query Parameters:**
- `filter` (optional, default `"all"`): `"all"` — all sign results (including **`failed`** for History); `"active"` — status is not `"executed"` and not `"shelved"` (includes never-updated, **`failed`** single-tx awaiting retry, and batch **`failed`**); `"originator"` — only results where this node's key is the key in the **Purpose** map.
- `pagenum` (optional): Page number (0-based). Used only when `pagesize` > 0.
- `pagesize` (optional): Page size. Use `0` to return all results for the filter (no pagination).
- `fromTime` (optional): Unix timestamp in seconds (Linux time). Only include sign results whose stored **timepoint** is greater than or equal to this time. Ignored if omitted.
- `toTime` (optional): Unix timestamp in seconds (Linux time). Only include sign results whose stored **timepoint** is less than or equal to this time. Ignored if omitted. If both `fromTime` and `toTime` are set, `fromTime` must be ≤ `toTime`.

**Response:** When pagination is used (`pagesize` > 0), the response includes a top-level `total` field with the total number of items matching the filter (so clients can show "Page X of Y" and compute total pages).
```json
{
  "code": 0,
  "error": "",
  "data": [
    {
      "requestid": "Sign20260111003720999cf104d0f",
      "messagehash": "...",
      "sigdata": { "R": "...", "S": "..." },
      "sigr": "...",
      "sigs": "...",
      "sigrecover": "...",
      "timepoint": "2026-01-11T00:37:25.123Z",
      "keylist": ["..."],
      "participatingkeys": ["..."],
      "signaturehex": "...",
      "keytype": "ed25519",
      "signatureformat": "ed25519",
      "DestinationChainID": "11155111",
      "DestinationAddress": "0x...",
      "ExtraJSON": "{}",
      "RejectedBy": [],
      "Purpose": { "04a1b2...128hex": "Bridge transfer to L2" },
      "Thoughts": {},
      "KeyGenRequestId": "KeyGen20260217130529999704c2304",
      "status": "executed",
      "transactionhash": "0xabc123...",
      "shelved": false
    }
  ],
  "total": 42
}
```

- `data`: Array of sign result objects for the requested page.
- `total`: Total number of sign results matching the filter (all pages). Always returned so clients can show "Page X of Y" when using pagination.

Results are sorted by **timepoint** descending. Field meanings are the same as in `GET /getSignResultById`.

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listSignResults?filter=active&pagenum=0&pagesize=10"
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listSignResults?filter=originator&pagesize=0"
# Date filter: only results between two Unix timestamps (e.g. 1704931200 = 2024-01-11 00:00:00 UTC and 1705017600 = 2024-01-12 00:00:00 UTC)
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listSignResults?filter=all&fromTime=1704931200&toTime=1705017600&pagenum=0&pagesize=10"
```

<a id="get-getsignresultbyid"></a>
#### `GET /getSignResultById`
Gets a specific signing result by ID. Returns the signature data. For **single** requests the result has one signature in the top-level fields; for **batch** requests the result has `batchSignResult: true`, `batchSize`, and `batchSignatures` (array of N signature entries).

**Query Parameters:**
- `id` (required): Sign request ID

**Not ready:** Until the signature(s) are ready, the API returns `code: 1` with error message `signresults with id ... is not ready, pls query again after 5 seconds` (single) or `signresults with id ... is not ready (batch), pls query again after a few seconds` (batch). For batch, "ready" means all N slots in `batchSignatures` have been filled.

**Response (single):**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "requestid": "Sign20260111003720999cf104d0f",
    "messagehash": "751f68b43977269a16128143fa15e0e7ab3c15ba52484fe8278796561505698b",
    "sigdata": {
      "R": "...",
      "S": "..."
    },
    "sigr": "...",
    "sigs": "...",
    "sigrecover": "...",
    "timepoint": "2026-01-11T00:37:25.123Z",
    "keylist": ["node1_key", "node2_key", "node3_key"],
    "participatingkeys": ["1711c3077fc974b538fe6a786aae141f35f07e0ae7a91e89ebd1aed67f16846fea83a3d3b51a0c30d1d908dbf3f5ddfe71e0c03a0a0afa200a1e4cacfe223c3e", "a14ed80f88e0ce9cca05e3e11fe5475430d0908536dfc9584bb4544f5029a271a74b743f3865ce4f5c6e6f0ea3079ed040404bdb366eedd2bac7f460f2db2e1a"],
    "signaturehex": "...",
    "keytype": "ed25519",
    "signatureformat": "ed25519",
    "DestinationChainID": "11155111",
    "DestinationAddress": "0x...",
    "ExtraJSON": "{}",
    "RejectedBy": [],
    "Purpose": { "04a1b2c3d4e5f6...128hex": "Bridge transfer to L2" },
    "Thoughts": {},
    "KeyGenRequestId": "KeyGen20260217130529999704c2304",
    "status": "executed",
    "transactionhash": "0xabc123...",
    "shelved": false
  }
}
```

**Response (batch):** Same as above, plus:
- `batchSignResult`: `true`
- `batchSize`: N (number of messages in the batch)
- `batchSignatures`: Array of N objects, one per message, in order. Each object has:
  - `messagehash`: The message hash that was signed
  - `sigr`, `sigs`, `sigrecover`: Signature components (same as top-level for single)
  - `signaturehex`: Full signature as hex (convenience)
  - `ethereumsignature`: Ethereum r\|s\|v format when key type is secp256k1

Use `data.batchSignatures[i]` to get the signature for the i-th message (index 0 to N−1). Execute transactions in order: get signature for index 0, broadcast tx 0, then index 1, etc.

**Note:** `Purpose` in the result is a key/value map (node key → purpose text). `KeyGenRequestId` is the keygen id for the MPC key. **Status** is set via `POST /updateSignResultStatusById`: `"executed"` (with `transactionHash` or `batchTransactionHashes`), `"failed"` (single-tx or partial batch), or `"shelved"`. **`batchTransactionHashes`** (array) is stored for batch **executed** and partial **failed**; list/get return it when the node persists it. Single-tx **`failed`** can later become **`executed`** on retry.

**Field Descriptions:**
- `keylist`: Array of node keys that were selected to participate in signing (filtered to only online nodes)
- `participatingkeys`: Array of node keys that actually participated in signing (derived from `SigList`, sorted alphabetically). This is the definitive list of nodes that contributed to the signature.
- `signaturehex` (single): Full signature as hex string (64 bytes = 128 hex chars for secp256k1, ed25519, bitcoin-taproot, and stark)
- `keytype`: Key type used (`"secp256k1"`, `"ed25519"`, `"bitcoin-taproot"`, or `"stark"`)
- `signatureformat`: Signature format (`"ieee-p1363"` for secp256k1, `"ed25519"` for ed25519, `"bip340"` for bitcoin-taproot, `"stark-ecdsa"` for stark)
- `DestinationChainID`, `DestinationAddress`, `ExtraJSON`, `RejectedBy`, `Purpose`, `Thoughts`, `KeyGenRequestId`: Same as in the sign request; merged from the latest sign request so the result includes this metadata. For **send-gas** (multi-agree native transfer) requests, `ExtraJSON` contains `sendGas` and `value` (wei) so the app can build the native transfer at Execute. `Purpose` is a key/value map (node key → purpose text); see note above and listSignRequests field descriptions. `KeyGenRequestId` is the key generation request ID (keyGenId) for the MPC key.
- `status`: `"executed"` | `"failed"` | `"shelved"` (originator via `updateSignResultStatusById`). Omitted until set.
- `transactionhash` / `transactionHash`: Single-tx hash when executed; often last hash for display when batch executed server-side stores per-hash in `batchTransactionHashes`.
- `batchtransactionhashes` / `batchTransactionHashes`: Batch only; all hashes when executed; partial list when failed mid-batch.
- `shelved`: Boolean; `true` when the originator marked the result as shelved (not to be broadcast). Set when `status` is `"shelved"`. Omitted or false until set.
- `railgunAddress`: Present on a Railgun shield-key `personal_sign`. The KeyGen `0zk` address. Omitted until that wallet exists.
- `shieldSignature`: Present on the same result. `0x` + `r` + `s` + `v`, with `v` `1b` or `1c`. This is the shield key. It is built from `sigr`, `sigs`, and `sigrecover`. These fields are computed for the response and are not stored on the sign-result document. The same value is stored on the KeyGen and returned by [`GET /getKeyGenRailgun`](#get-getkeygenrailgun).

**Railgun shield key:** `ExtraJSON` has `signRequestKind` `personal_sign` and `delivery.kind` `railgun_shield_signature`. The signed text is `RAILGUN_SHIELD`. `GET /getSignResultById` and each matching item in `GET /listSignResults` add `railgunAddress` and `shieldSignature` as above. `signaturehex` and `ethereumsignature` are still present. A later approve-and-shield batch does not use these two fields. Its signatures are the EVM transaction signatures in `batchSignatures`. Those two fields are omitted on every other sign result.

```json
{
  "requestid": "Sign20260111003720999cf104d0f",
  "ExtraJSON": "{\"signRequestKind\":\"personal_sign\",\"delivery\":{\"kind\":\"railgun_shield_signature\",\"message\":\"RAILGUN_SHIELD\"}}",
  "KeyGenRequestId": "KeyGen20260217130529999704c2304",
  "signaturehex": "…",
  "ethereumsignature": "0x…",
  "railgunAddress": "0zk1…",
  "shieldSignature": "0x…1b"
}
```

**When `status` is `"shelved"`:** The API does not return the signature. The fields `sigdata`, `sigr`, `sigs`, `sigrecover`, `signaturehex`, and `ethereumsignature` are omitted from the response for both `GET /getSignResultById` and each item in `GET /listSignResults`. For batch, each entry in `batchSignatures` is also redacted (signature fields cleared). A Railgun shield-key result is the exception: those signature fields stay, and `railgunAddress` and `shieldSignature` are still returned, because later shields reuse that personal_sign.

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getSignResultById?id=Sign20260111003720999cf104d0f"
```

<a id="get-issignrequestreadybyid"></a>
#### `GET /isSignRequestReadyById`
Returns whether a sign request is **ready to trigger** (multi-agree only). Ready means **SigList** has at least the **MPC quorum** (see keygen **`threshold`** semantics). For tx-check or non–multi-agree keys, returns `ready: false`. Returns **`ready: false`** when status is **`shelved`**, **`blocked`**, **`expired`**, or when past **`expiryDate`**. Use this before calling `POST /triggerSignRequestById`.

**Query Parameters:**
- `id` (required): Sign request ID.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "ready": true,
    "requestId": "Sign20260111003720999cf104d0f"
  }
}
```

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/isSignRequestReadyById?id=Sign20260111003720999cf104d0f"
```

<a id="get-listsignrequestsready"></a>
#### `GET /listSignRequestsReady`
Lists **multi-agree** sign requests that are **ready to trigger**: this node is in the agreeing set (**SigList**), at least **MPC quorum** have agreed (see keygen **`threshold`**), and the request has **not** yet been triggered (no sign result). Excludes **`shelved`**, **`blocked`**, **`expired`**, and requests past **`expiryDate`**. Use `GET /getSignResultById` to see when the signature is ready after triggering. Supports pagination.

**Query Parameters:**
- `pagenum` (optional): Page number (default `0`).
- `pagesize` (optional): Page size (default `10`). Use `0` to return all.

**Response:** Same structure as `GET /listSignRequests` (array of sign request objects, including `KeyGenRequestId`). Only includes requests that are ready and where this node is in **SigList**. A Railgun shield-key row is recognized from `ExtraJSON`. Its KeyGen `0zk` address is `railgunAddress` on the sign result ([`GET /getSignResultById`](#get-getsignresultbyid), [`GET /listSignResults`](#get-listsignresults)), together with `shieldSignature`.

**Rejections and keyGen:** Rejecting a sign request (`POST /signRequestAgree` with `accept: false`) only adds this node to **RejectedBy**; it does **not** remove or alter the keyGen request or keyGen result. "Ready" is based solely on **SigList** (agreeing nodes): if **SigList** reaches the **MPC quorum** for this key (**t** parties for CGGMP24 and FROST), the request is ready regardless of **RejectedBy** (unless blocked by remaining-participant logic). If a quorum-ready agreement does **not** appear in `listSignRequestsReady` or `triggerSignRequestById` fails with "keygen result for pubkey ... not found", the **keyGen result** is missing on this node. The keyGen result is only deleted when **keygen** failed: fewer than **MPC quorum** parties sent KEYGENRESULTCONFIRMSUCCESS within 7 days; then the result is deleted and the keyGen **request** is marked `"failed"` (the request document is not deleted). In that case the key is unusable for signing. The keyGen request remains in the DB with status `"failed"`; only the keyGen **result** (the actual key material) is removed.

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listSignRequestsReady?pagenum=0&pagesize=10"
```

<a id="post-triggersignrequestbyid"></a>
#### `POST /triggerSignRequestById`
**Multi-agree only.** When at least the **MPC quorum** for this key have accepted in **SigList** (and rejections are excluded), triggers signature generation: sends **SIGNREQUESTCONFIRMSUCCESS** and starts the sign worker(s). For **single** requests, one signature is produced; for **batch** requests, one trigger produces one SignResult with N signatures (retrieved via `GET /getSignResultById` as the `batchSignatures` array). **Only the originator may call this:** the request’s **Purpose** map must have this node’s key as the (originator) key; otherwise the server returns an error. **If the sign request status is `"shelved"` or `"expired"`**, or **`now > expiryDate`**, the server returns an error and does not trigger. **Idempotent:** if the request was already triggered, returns success with data `"Already triggered"`. Does not affect tx-check flow. Requires management key signature (Ethereum wallet / NodeMgtKey or Ed25519).

**EVM unsigned transaction (typical `trigger_sign_result` / `broadcast_sign_result`):** The originator should include **`messageHash`** (single-tx: the **RLP/unsigned-tx** signing hash the MPC will sign; if present, the backend updates the sign request’s **MessageHash** on this node before the worker runs). For gas/nonce/fees stored on **this node only** (not propagated), send:
- **`txParams`**: one object — used for **single-tx**, or for **batch** merged **only at index 0** with **`proposal_tx_params[0]`** unless **`txParamsBatch`** is set (see below).
- **`txParamsBatch`** (optional, **batch only**): array of length **N** = **`len(messageHashes)`**; each element merges with **`proposal_tx_params[i]`** into **`execute_tx_params[i]`** on this node. Do not send both **`txParams`** and **`txParamsBatch`** in the same request.

**Batch digests (fee bump / raw refresh / skip a leg):** Optional **`messageHashes`** and **`messageRawBatch`** (each length **N**, same as the batch agreed at **`multiSignRequest`**) update the per-leg signing digests and optional raw tx bytes on the **originator** only. **`SIGNREQUESTCONFIRMSUCCESS`** carries the new list so all participating nodes run MPC against the same hashes. Use this when EIP-1559 / legacy fee fields change the unsigned tx (new **keccak** per leg). **Skipping a leg:** set **`messageHashes[i]`** to **`""`** (empty string); that index gets **no** signature slot (at least one index must remain non-empty). **`messageRawBatch`** must be sent with the **same length** as **`messageHashes`** when both are present. **`messageHashes`** / **`messageRawBatch`** are invalid on **single-tx** triggers.

**Automation note (this repo):** **continuum-node-sdk** MCP tools (**`trigger_sign_result`**, **`broadcast_sign_result`**) and **continuumdao-node-app** support these create shapes. **EVM txs:** `POST /multiSignRequest` carries unsigned transaction material (`msgRaw` / `messageRawBatch` + `proposalTxParams`); trigger includes `txParams` / `txParamsBatch` and refreshed `messageHash` / `messageHashes`. **EIP-712:** `extraJSON.signRequestKind` is `eip712` and `extraJSON.eip712` is a non-empty array of typed-data legs; trigger omits all `txParams*` and sends the stored digest (`messageHash` or `messageHashes`). **Paradex SNIP-12:** `extraJSON.signRequestKind` is `stark_snip12` and `extraJSON.snip12` is a non-empty array of typed-data legs on a **stark** KeyGen; trigger omits all `txParams*` and signs the stored 32-byte digest. After Execute, delivery posts the stark `r,s` signature to Paradex. mpc-auth may still accept a **minimal** trigger body (management **`requestId`**, **`nonce`**, **`sig`** only); that path is **not** used by the supported harness automation.

After trigger, **`GET /getSignRequestById?tx_params=1`** returns the **merged** execute snapshot(s) when present; if the client already sent full **`proposalTxParams`** at **`multiSignRequest`**, **`?tx_params=1`** can still return usable params **before** trigger (proposal only).

**Request Body:**
```json
{
  "requestId": "Sign20260111003720999cf104d0f",
  "nonce": 1,
  "sig": "0x..."
}
```

Minimal body above is structurally valid. **For supported automation,** add `messageHash` and `txParams` and/or `txParamsBatch` as below (see continuum-node-sdk **`trigger_sign_result`** / **`broadcast_sign_result`**).

- `requestId` (required): Sign request ID.
- `nonce`, `sig`: Management key signature over the JSON body with `sig` set to empty (same as other mgt-key endpoints).
- `txParams` (**EVM**): Object with `nonce` (number), `gasLimit` (string), `txType` (`"eip1559"` or `"legacy"`), and for EIP-1559: `maxFeePerGas`, `maxPriorityFeePerGas` (strings); for legacy: `gasPrice` (string). **Local only** (not propagated). Merged with **`proposal_tx_params[0]`** into the Execute snapshot (**`TxParams`** for single-tx; index **0** for batch when **`txParamsBatch`** is omitted). Returned via **`GET ...?tx_params=1`** (single object or array index 0) after merge.
- `txParamsBatch` (optional, **EVM**, **batch**): Array of **N** objects (same shape as `txParams`); merges per index with **`proposal_tx_params`** into **`execute_tx_params`**. Mutually exclusive with **`txParams`**.
- `messageHash` (optional, **EVM** single-tx when the preimage is an **unsigned transaction**): The **transaction signing hash** (hex, typically 64 hex chars without `0x`) for the unsigned RLP-style tx. The backend updates the sign request's **`MessageHash`** on **this node only** before starting the sign worker. Not propagated. For **batch**, do not use this field for per-leg hashes — use **`messageHashes`** instead.
- `messageHashes` (optional, **batch only**): Array of length **N** = agreed batch size. Replaces the **`messageHashes`** on the originator’s sign request and is embedded in **`SIGNREQUESTCONFIRMSUCCESS`** so every node signs the same digests. Each element is hex (same rules as at **`multiSignRequest`**) or **`""`** to **skip** MPC for that index. At least one element must be non-empty.
- `messageRawBatch` (optional, **batch only**): Array of length **N**; must match **`messageHashes`** length when both are sent. Updates stored per-leg raw material (e.g. serialized unsigned txs) on the originator. If you only send **`messageHashes`**, stale **`messageRawBatch`** may be cleared when its length no longer matches (backend behavior); prefer sending both when execution tooling needs updated raws.

**Response (triggered):**
```json
{
  "code": 0,
  "error": "",
  "data": "Triggered"
}
```

**Response (already triggered):**
```json
{
  "code": 0,
  "error": "",
  "data": "Already triggered"
}
```

**Errors:** If the node posting is not the originator (this node’s key is not the key in the Purpose map), the server returns `500` with error message like: `only the originator (node key in Purpose) can trigger this sign request`. If the sign request status is `"shelved"`, the server returns `500` with error: `sign request ... is shelved; cannot trigger signature generation`.

**Example (management + request id only — minimal trigger; may apply to legacy proposals outside supported automation):**
```bash
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/triggerSignRequestById \
  -H "Content-Type: application/json" \
  -d '{
    "requestId": "Sign20260111003720999cf104d0f",
    "nonce": 1,
    "sig": "0x..."
  }'
```

**Example (EVM unsigned tx):** include **`txParams`** and **`messageHash`** in the JSON body (values must match the unsigned tx you intend to broadcast). Shape matches **`continuumdao-node-app`** Get Sig / **`docs/SIGN_REQUEST_TX_PARAMS.md`** in the **continuumdao-node-app** repo.

<a id="post-updatesignresultstatusbyid"></a>
#### `POST /updateSignResultStatusById`
**Originator only.** Updates the sign result status so that nodes see it in `GET /getSignResultById` and `GET /listSignResults`. Only the node that created the sign request (originator: node key in **Purpose**) may call. Requires management key signature (Ethereum wallet / NodeMgtKey or Ed25519).

**Final vs retryable:**
- **`executed`** and **`shelved`** are terminal for a sign result (no further status updates except as below).
- **`failed`**: Broadcast did not complete as intended. **Single-tx only**—after `failed`, the originator may call again with **`executed`** and `transactionHash` when a retry broadcast succeeds (**failed → executed**). **Batch** results cannot be retried via status; use `failed` with `batchTransactionHashes` listing only the txs that did broadcast before the failure.
- For **`executed`**, at most one successful update applies unless the current status is **`failed`** (single tx retry).

**Status values:**
- **`executed`**: Success. **Single tx:** send `transactionHash`. **Batch:** send `batchTransactionHashes` (array length = batch size; one hash per broadcast tx in order). For batch indices **skipped** at trigger (**`messageHashes[i]`** was empty — no signature), **`batchTransactionHashes[i]`** may be **`""`**; every **signed** leg must have a non-empty tx hash. Do not send a redundant `transactionHash` for batch when all hashes are in `batchTransactionHashes`.
- **`failed`**: **Single tx:** broadcast failed (or not attempted); omit `transactionHash` and `batchTransactionHashes`. **Batch partial:** send `batchTransactionHashes` with only the hashes that were broadcast successfully before stopping (length ≤ batch size).
- **`shelved`**: Will not broadcast. Set `shelved: true` (or omit; backend sets true). No `transactionHash` / `batchTransactionHashes`.

**Request Body (single tx executed):**
```json
{
  "requestId": "Sign20260111003720999cf104d0f",
  "status": "executed",
  "transactionHash": "0xabc123...",
  "nonce": 1,
  "sig": "0x..."
}
```

**Request Body (batch executed — all txs broadcast):**
```json
{
  "requestId": "Sign20260111003720999cf104d0f",
  "status": "executed",
  "batchTransactionHashes": ["0xaaa...", "0xbbb..."],
  "nonce": 1,
  "sig": "0x..."
}
```

**Request Body (single tx failed, e.g. after RPC error):**
```json
{
  "requestId": "Sign20260111003720999cf104d0f",
  "status": "failed",
  "nonce": 1,
  "sig": "0x..."
}
```

**Request Body (batch partial failure):**
```json
{
  "requestId": "Sign20260111003720999cf104d0f",
  "status": "failed",
  "batchTransactionHashes": ["0xaaa..."],
  "nonce": 1,
  "sig": "0x..."
}
```

For shelved:
```json
{
  "requestId": "Sign20260111003720999cf104d0f",
  "status": "shelved",
  "shelved": true,
  "nonce": 1,
  "sig": "0x..."
}
```

- `requestId` (required): Sign request ID (must already have a sign result).
- `status` (required): `"executed"`, `"failed"`, or `"shelved"`.
- `transactionHash`: Required when `status` is `"executed"` **for a single-tx** sign result (or use one element in `batchTransactionHashes` only for batch).
- `batchTransactionHashes`: Required when `status` is `"executed"` **for a batch** (length = batch size). Required when `status` is `"failed"` **for a batch** (partial list of successful tx hashes). Omit for single-tx `failed`.
- `shelved`: Optional when `status` is `"shelved"`.
- `nonce`, `sig`: Management key signature over the JSON body with `sig` set to empty (canonical JSON of the struct fields the server unmarshals).

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": "Updated"
}
```

**Errors:** Non-originator or missing Purpose returns 500. Sign result not found returns 500. Status already **`executed`** or **`shelved`** returns 500. From **`failed`** (single tx), only **`executed`** is accepted next.

**Examples:**
```bash
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/updateSignResultStatusById \
  -H "Content-Type: application/json" \
  -d '{"requestId":"...","status":"executed","transactionHash":"0x...","nonce":1,"sig":"0x..."}'
```

<a id="post-shelvesignrequest"></a>
#### `POST /shelveSignRequest`
**Originator only.** Sets the sign request lifecycle status to `"shelved"`. Only the node that created the sign request (originator: node key in **Purpose**) may call. The update is propagated to other nodes so all nodes see the status in `GET /getSignRequestById` and `GET /listSignRequests`. **Cannot shelve** requests with status **`expired`** or past **`expiryDate`**. **The update can only happen once:** if the sign request is already shelved, blocked, or expired, a second call returns an error. Requires management key signature (Ethereum wallet / NodeMgtKey or Ed25519). **Note:** When a node rejects via `POST /signRequestAgree` with `accept: false`, if the number of remaining nodes that could still agree falls below the **MPC quorum** for this key, the backend automatically sets the sign request status to `"blocked"` and propagates it to other nodes; `GET /getSignRequestById` then returns `"status": "blocked"`.

**Request Body:**
- `requestId` (required): Sign request ID.
- `nonce`, `sig`: Management key signature over the JSON body with `sig` set to empty.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": "Shelved"
}
```

**Errors:** Non-originator or missing Purpose returns 500. Sign request not found or already shelved returns 500.

**Example:**
```bash
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/shelveSignRequest \
  -H "Content-Type: application/json" \
  -d '{
    "requestId": "Sign20260111003720999cf104d0f",
    "nonce": 1,
    "sig": "0x..."
  }'
```

### 9. Relayer Management

All relayer management endpoints are under the `/admin/` prefix.

<a id="post-admin-registerrelayer"></a>
#### `POST /admin/registerRelayer`
Registers a new relayer in the whitelist. **Can only be called once per node** - subsequent attempts will be rejected.

**Request Body:**
```json
{
  "relayerPublicKey": "ed8639ee02b0e0cb8caade8ea24c71b1c60c55fa241032767e67c4da6e691f5fd08a36b005a2c1fd68c9b5a04137c406d458ba73b562aa269f52ceb6a285e41a",
  "relayerName": "my-relayer",
  "allowedChains": ["11155111", "1", "421614"],
  "registeredBy": "node-operator",
  "metadata": {
    "relayerAPIURL": "https://relayer.continuumdao.org",
    "source": "manual-registration"
  }
}
```

**Field Descriptions:**
- `relayerPublicKey` (optional if `RelayerAPIURL` configured): Relayer public key (128 hex characters, no `0x` prefix). If omitted, will be fetched from `RelayerAPIURL` in config.
- `relayerName` (required): Human-readable name for the relayer
- `allowedChains` (optional): Array of chain IDs the relayer can access. Empty array means access to all chains.
- `registeredBy` (optional): Who registered the relayer
- `metadata` (optional): Additional metadata (e.g., `relayerAPIURL`, `source`)

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": "Relayer my-relayer registered successfully with public key"
}
```

**Error Responses:**
- `400 Bad Request`: Invalid public key format or missing required fields
- `403 Forbidden`: Relayer already registered (only one registration allowed per node)
- `500 Internal Server Error`: Failed to register relayer

**Example:**
```bash
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/admin/registerRelayer \
  -H "Content-Type: application/json" \
  -d '{
    "relayerPublicKey": "ed8639ee02b0e0cb8caade8ea24c71b1c60c55fa241032767e67c4da6e691f5fd08a36b005a2c1fd68c9b5a04137c406d458ba73b562aa269f52ceb6a285e41a",
    "relayerName": "my-relayer",
    "allowedChains": ["11155111"],
    "registeredBy": "operator",
    "metadata": {}
  }'
```

<a id="get-admin-listrelayers"></a>
#### `GET /admin/listRelayers`
Lists all whitelisted relayers.

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": [
    {
      "publicKeys": ["ed8639ee02b0e0cb8caade8ea24c71b1c60c55fa241032767e67c4da6e691f5fd08a36b005a2c1fd68c9b5a04137c406d458ba73b562aa269f52ceb6a285e41a"],
      "relayerName": "my-relayer",
      "allowedChains": ["11155111"],
      "registeredAt": "2025-12-30 01:37:29.217",
      "registeredBy": "operator",
      "isActive": true,
      "metadata": {
        "relayerAPIURL": "https://relayer.continuumdao.org",
        "source": "manual-registration"
      },
      "lastSeen": "",
      "requestCount": 0
    }
  ]
}
```

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/admin/listRelayers"
```

<a id="get-admin-getrelayer"></a>
#### `GET /admin/getRelayer`
Gets a specific relayer by public key.

**Query Parameters:**
- `publicKey` (required): Relayer public key (128 hex characters, no `0x` prefix)

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": {
    "publicKeys": ["ed8639ee02b0e0cb8caade8ea24c71b1c60c55fa241032767e67c4da6e691f5fd08a36b005a2c1fd68c9b5a04137c406d458ba73b562aa269f52ceb6a285e41a"],
    "relayerName": "my-relayer",
    "allowedChains": ["11155111"],
    "registeredAt": "2025-12-30 01:37:29.217",
    "registeredBy": "operator",
    "isActive": true,
    "metadata": {},
    "lastSeen": "",
    "requestCount": 0
  }
}
```

**Error Responses:**
- `404 Not Found`: Relayer not found

**Example:**
```bash
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/admin/getRelayer?publicKey=ed8639ee02b0e0cb8caade8ea24c71b1c60c55fa241032767e67c4da6e691f5fd08a36b005a2c1fd68c9b5a04137c406d458ba73b562aa269f52ceb6a285e41a"
```

**Note:** The `publicKey` parameter is case-sensitive and must match exactly what's stored in the database (MongoDB field is `publicKeys` with camelCase).

<a id="post-updaterelayer"></a>
#### `POST /updateRelayer`
Updates relayer public keys. **Self-managed by relayers** - requires signature from an existing public key.

**Request Body:**
```json
{
  "relayerPublicKey": "<existing public key>",
  "newPublicKeys": ["<new_key1>", "<new_key2>"],
  "signature": "<signature from existing key>"
}
```

**Response:**
```json
{
  "code": 0,
  "error": "",
  "data": "Relayer public keys updated successfully"
}
```

**Example:**
```bash
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/updateRelayer \
  -H "Content-Type: application/json" \
  -d '{
    "relayerPublicKey": "ed8639ee02b0e0cb8caade8ea24c71b1c60c55fa241032767e67c4da6e691f5fd08a36b005a2c1fd68c9b5a04137c406d458ba73b562aa269f52ceb6a285e41a",
    "newPublicKeys": ["new_key1", "new_key2"],
    "signature": "0x..."
  }'
```

## Authentication

### Management Key Authentication

Endpoints marked with "**Requires management key authentication**" require:
1. A valid `NodeMgtKey` signature
2. A valid nonce (obtained via `/getNodeMgtKeyNonce`)
3. The signature must be over the request body (excluding the `sig` field)

**Note:** Can be disabled for testing via `IgnoreMgtKeySigCheck: true` in config (NOT recommended for production).

### Relayer Authentication

Signing requests require:
1. `relayerPublicKey` and `relayerSignature` in the request
2. Relayer must be registered and active
3. Signature verification over the request data
4. Chain access control (if `chainID` is provided)

### Client Signature Authentication

For MPC operations (keygen, signing), client signatures are verified using the client key saved during key generation.

## Error Handling

### HTTP Status Codes
- `200 OK`: Successful request
- `400 Bad Request`: Invalid parameters
- `401 Unauthorized`: Authentication failed
- `403 Forbidden`: Access denied (e.g., inactive relayer)
- `404 Not Found`: Resource not found
- `500 Internal Server Error`: Server error

### Error Response Format
```json
{
  "code": 1,
  "error": "Error message describing what went wrong",
  "data": null
}
```

## Logging Implementation

### Log File Structure
- **Format:** JSON (logrus JSONFormatter)
- **Location:** Configurable via `LogPath` in `configs.yaml` (default: `logs/MPCAuth.log`)
- **Rotation:** Managed by lumberjack
  - Max size: 10 MB per file
  - Max backups: 100 files
  - Max age: 90 days
  - Compression: Disabled by default

### Log Entry Structure
Each log entry is a JSON object with fields such as:
- `time`: RFC3339 timestamp
- `level`: Log level (panic, fatal, error, warn, info, debug, trace)
- `msg`: Log message
- Additional context fields as needed

### Log Retrieval Implementation

The `/getLogs` endpoint implementation:

1. **File Reading:**
   - Reads current log file: `logs/MPCAuth.log`
   - Reads rotated files: `logs/MPCAuth.log.1`, `logs/MPCAuth.log.2`, etc.
   - Stops when a rotated file doesn't exist (up to 100 backups)

2. **Parsing:**
   - Each line is parsed as a JSON object
   - Invalid JSON lines are skipped
   - Timestamp is extracted and parsed (supports RFC3339 and RFC3339Nano)

3. **Filtering:**
   - Only entries with timestamp >= (current time - hours) are included
   - Entries are sorted by time (newest first)

4. **Performance Considerations:**
   - Reads entire log files (no early termination for efficiency)
   - Processes all files sequentially
   - Suitable for reasonable log file sizes (10MB per file)

## Configuration

API behavior is controlled via `configs.yaml`:

```yaml
# Management API port
ManagementAPIsPort: 8080

# Logging
LogLevel: 6  # 0: Panic, 1: Fatal, 2: Error, 3: Warn, 4: Info, 5: Debug, 6: Trace, 7: All
LogPath: "logs/MPCAuth.log"

# Authentication
NodeMgtKey: "0x..."
IgnoreMgtKeySigCheck: false  # WARNING: Set to false in production

# Swagger documentation
DisableDocs: false
```

## Swagger Documentation

Interactive API documentation is available at:
- **URL:** `$MPC_AUTH_URL:$MANAGEMENT_PORT/swagger/index.html`
- **Format:** OpenAPI 3.0 (Swagger)
- **Files:**
  - `docs/swagger.yaml` - YAML format
  - `docs/swagger.json` - JSON format

The Swagger documentation is automatically generated from code annotations and includes:
- All endpoint definitions
- Request/response schemas
- Parameter descriptions
- Example values

## Best Practices

1. **Error Handling:**
   - Always check the `code` field in responses
   - Handle `400` and `500` errors appropriately
   - Log errors for debugging

2. **Authentication:**
   - Never disable `IgnoreMgtKeySigCheck` in production
   - Always verify relayer signatures
   - Use proper nonce management for management key operations

3. **Log Retrieval:**
   - Use reasonable `hours` values (avoid very large values that may return too much data)
   - Consider pagination for large log sets (future enhancement)
   - Monitor log file sizes to prevent disk space issues

4. **Rate Limiting:**
   - Consider implementing rate limiting for production deployments
   - Monitor API usage patterns

## Future Enhancements

Potential improvements to the API:

1. **Log Retrieval:**
   - Add pagination support
   - Add filtering by log level
   - Add filtering by specific fields
   - Add streaming support for large log sets

2. **Performance:**
   - Implement caching for frequently accessed data
   - Add response compression
   - Optimize log file reading (reverse reading, indexing)

3. **Monitoring:**
   - ✅ Health check endpoint (`/health`) - **IMPLEMENTED**
   - ✅ Connectivity health endpoint (`/connectivityHealth`) - **IMPLEMENTED**
   - Add metrics endpoint
   - Add performance monitoring

4. **Security:**
   - Add rate limiting
   - Add request size limits
   - Add IP whitelisting options

## Common Workflows

### 1. Creating a Group and Generating a Key

```bash
# Step 1: Get node keys
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getConfiguredNodeKeys"

# Step 2: Create group
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/newGroupRequest \
  -H "Content-Type: application/json" \
  -d '{
    "keyList": ["node1_key", "node2_key", "node3_key"],
    "BrokerArray": ["ssl://82.180.145.77:8883"],
    "nonce": 1,
    "sig": "0x..."
  }'

# Step 2b (optional): Initiator only — retry NEWGROUPREQUEST to one peer that missed MQTT delivery
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/newGroupRequestRetry \
  -H "Content-Type: application/json" \
  -d '{
    "requestId": "NewGroup20241228123456789abc123",
    "targetNodeKey": "128_hex_pubkey_of_peer",
    "nonce": 1,
    "sig": "0x..."
  }'

# Step 3: Each node agrees
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/newGroupRequestAgree \
  -H "Content-Type: application/json" \
  -d '{
    "requestId": "NewGroup20241228123456789abc123",
    "nonce": 1,
    "sig": "0x..."
  }'

# Step 4: Request key generation
# Note: clientPk should be generated by the client/dApp (not by the node)
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/keyGenRequest \
  -H "Content-Type: application/json" \
  -d '{
    "nonce": 2,
    "sig": "0x...",
    "clientPk": "<client_public_key>",
    "threshold": 2,
    "groupId": "<group_id_from_step_2>",
    "msgCheck": "multi-agree",
    "keyType": "secp256k1"
  }'

# Step 4b (optional): Initiator only — retry KEYGENREQUEST to one peer that missed MQTT delivery
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/keyGenRequestRetry \
  -H "Content-Type: application/json" \
  -d '{
    "requestId": "KeyGen20260111003720999cf104d0f",
    "targetNodeKey": "128_hex_pubkey_of_peer",
    "nonce": 2,
    "sig": "0x..."
  }'

# Step 5: Each node agrees to keygen
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/keyGenRequestAgree \
  -H "Content-Type: application/json" \
  -d '{
    "requestId": "KeyGen20260111003720999cf104d0f",
    "nonce": 2,
    "sig": "0x..."
  }'

# Step 6: Get key generation result
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getKeyGenResultById?id=KeyGen20260111003720999cf104d0f"
```

### 2. Signing a Transaction

```bash
# Step 1: Register relayer (one-time per node)
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/admin/registerRelayer \
  -H "Content-Type: application/json" \
  -d '{
    "relayerPublicKey": "ed8639ee02b0e0cb8caade8ea24c71b1c60c55fa241032767e67c4da6e691f5fd08a36b005a2c1fd68c9b5a04137c406d458ba73b562aa269f52ceb6a285e41a",
    "relayerName": "my-relayer",
    "allowedChains": ["11155111"],
    "registeredBy": "operator"
  }'

# Step 2: Create sign request (from relayer)
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/signRequest \
  -H "Content-Type: application/json" \
  -d '{
    "clientSig": "0x...",
    "keyList": [],
      "pubKey": "08caf50811eb4c2bed7b3f8dc9c292b5cf521ba3774ea49dcd949e8235a48b22e8c1f16b356710aae4095e498bfff8385eada1e53a47dbdd984d32ae4d20a5de",
    "msgHash": "751f68b43977269a16128143fa15e0e7ab3c15ba52484fe8278796561505698b",
    "relayerPublicKey": "ed8639ee02b0e0cb8caade8ea24c71b1c60c55fa241032767e67c4da6e691f5fd08a36b005a2c1fd68c9b5a04137c406d458ba73b562aa269f52ceb6a285e41a",
    "relayerSignature": "0x...",
    "chainID": "11155111"
  }'

# Step 3: Each node agrees
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/signRequestAgree \
  -H "Content-Type: application/json" \
  -d '{
    "requestId": "Sign20260111003720999cf104d0f"
  }'

# Step 4: Get signature result
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getSignResultById?id=Sign20260111003720999cf104d0f"
```

### 3. Multi-Agree Signing (Ready / Trigger Flow)

For **multi-agree** keys, nodes agree via `POST /signRequestAgree`. Once **SigList** reaches the **MPC quorum** for this key (**t** parties for CGGMP24 and FROST), **only the originator** (the node whose key is the key in the Purpose map, i.e. the one that created the request via multiSignRequest) may call `POST /triggerSignRequestById` to trigger signature generation. Use `GET /getSignResultById` to poll for the signature. The originator can then call `POST /updateSignResultStatusById` to set status to `"executed"` (with transaction hash) or `"shelved"` (transaction will not be broadcast); these fields appear in `getSignResultById`. The originator can also call `POST /shelveSignRequest` to set the **sign request** status to `"shelved"` (e.g. to cancel or defer the request before triggering); this status appears in `getSignRequestById` and `listSignRequests` and is propagated to all nodes.

**Batch sign request:** To request N signatures in one go (e.g. a sequence of transactions), call `POST /multiSignRequest` with `messageHashes` (array of N hex hashes) and optionally `messageRawBatch`. One `POST /signRequestAgree` agrees to the entire batch. After trigger, `GET /getSignResultById` returns one result with `batchSignResult: true`, `batchSize: N`, and `batchSignatures` (array of N entries: `messagehash`, `sigr`, `sigs`, `sigrecover`, `signaturehex`, `ethereumsignature`). Use `data.batchSignatures[i]` for the i-th signature and execute transactions in order (e.g. consecutive nonces on EVM). Each message in a batch runs an interactive sign worker in parallel.

```bash
# Step 1: Create multi-agree sign request (e.g. from dApp)
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/multiSignRequest \
  -H "Content-Type: application/json" \
  -d '{
    "pubKey": "<mpc_public_key>",
    "msgHash": "<message_hash_hex>",
    "clientSig": "0x...",
    "keyList": ["node1_key", "node2_key", "node3_key"],
    ...
  }'
# Returns requestId, e.g. "Sign20260111003720999cf104d0f"

# Step 2: Each node agrees (or rejects) via signRequestAgree
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/signRequestAgree \
  -H "Content-Type: application/json" \
  -d '{"requestId": "Sign20260111003720999cf104d0f", "nonce": 1, "nodeKey": "<128-hex from GET /getNodeKey>", "clientSig": "0x...", "accept": true}'

# Step 3: Check if ready, then trigger (any node)
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/isSignRequestReadyById?id=Sign20260111003720999cf104d0f"
# When data.ready is true:
curl -X POST $MPC_AUTH_URL:$MANAGEMENT_PORT/triggerSignRequestById \
  -H "Content-Type: application/json" \
  -d '{"requestId": "Sign20260111003720999cf104d0f", "nonce": 1, "sig": "0x..."}'

# Step 4: Get signature result (poll until available)
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getSignResultById?id=Sign20260111003720999cf104d0f"

# Optional: list all sign requests ready to trigger (for this node)
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listSignRequestsReady?pagenum=0&pagesize=10"
```

### 4. Checking System Health

```bash
# Check overall health
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/health"

# Check connectivity
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/connectivityHealth"

# Check specific group connectivity
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/connectivityHealth?groupId=566633a647306335d3ad6ab49829dcfad9abe1f4d1275e4ea3c3f8c292e20ee9"

# Get logs
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getLogs?hours=24"
```

### 5. Querying Key Generation Information

```bash
# Get keyGen result (response includes status from the keygen request: pending, agree, or failed)
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getKeyGenResultById?id=KeyGen20260111003720999cf104d0f"

# Get keyGen request by id (includes status)
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getKeyGenRequestById?id=KeyGen20260111003720999cf104d0f"

# List keyGen requests (each item includes status)
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/listKeyGenRequests?filter=all&pagenum=0&pagesize=10"

# Get GroupId for a keyGen
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getKeyGenGroupId?id=KeyGen20260111003720999cf104d0f"

# Get all groups and their keyGens
curl "$MPC_AUTH_URL:$MANAGEMENT_PORT/getAllGroupIds"
```

## See Also

- `API_docs.md` - Usage examples and workflows
- `README.md` - General project documentation
- `docs/swagger.yaml` - Complete API specification
- `node/managementapi.go` - API implementation source code

