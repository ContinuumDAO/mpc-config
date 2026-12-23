# Agent hooks — user guide

This guide explains how to use **inbound webhooks**, **KeyGen `@agent` messaging**, **Plan mode**, and **multi-task orchestration** on an mpc-auth node. It is written for operators and integrators.

For HTTP API field names and auth rules, see **[`docs/references/API_IMPLEMENTATION.md`](references/API_IMPLEMENTATION.md)** (Agent hooks) and **[`docs/references/API_KEYGEN_MESSAGING.md`](references/API_KEYGEN_MESSAGING.md)**. Bundled webhook **templates** live under **`agent_llm_config.defaults/hooks/webhooks.json`** in mpc-config (catalog only — not copied to runtime). **`message_hook.json`** and prompt stubs are copied into runtime **`agent_llm_config/hooks/`** by **`process_config.sh`** (once per file if missing). **Active webhook jobs** are stored in MongoDB **`LocalAgentWebhooks`** on the node.

---

## What agent hooks do

Agent hooks wake the node’s **automated agent** (same engine as cron jobs: LLM + MCP tools, no interactive elicitation). Three triggers exist:

| Trigger | Source | Typical use |
|---------|--------|-------------|
| **Inbound webhook** | External system `POST`s to your node | GitHub, Stripe, Slack, Telegram, custom scripts |
| **KeyGen `@agent` message** | `POST /sendMessage` or peer via MQTT | Coordinate across MPC nodes; simple one-shot automation |
| **Orchestration** | Top-level KeyGen message with `mpc-orchestrate v1` | Several parallel sub-agents, optional synthesis cron |

```mermaid
flowchart TB
  subgraph external [External]
    WH[Webhook POST]
    TG[Telegram Bot API]
  end
  subgraph node [mpc-auth node]
    IN[/hooks/inbound/id]
    KG[KeyGen channel]
    AG[runAgentChatTurn]
  end
  WH --> IN --> AG
  TG --> IN
  KG -->|@agent simple| AG
  KG -->|@agent + manifest| ORCH[Orchestrator + sub-agents]
  ORCH --> AG
```

**Important:** KeyGen hooks run **inside the node** when messages arrive. You do **not** need a separate poll script on a schedule.

---

## Before you start

### Enable hooks and provision files

1. In **`configs.yaml`** (from **`configs-original.yaml`**), ensure:

   ```yaml
   EnableAgentHooks: true
   EnableMcpChat: true
   ```

   Optional (defaults shown):

   ```yaml
   AgentHookListenAddr: 127.0.0.1
   AgentHookListenPort: 18090
   ```

2. Run **`process_config.sh`** (or **`scripts/provision-node.sh`**) so bundled **message hook** files are copied into **`agent_llm_config/hooks/`** next to **`configs.yaml`** (existing files are not overwritten). Webhook templates stay in **`.defaults/`** until you add them from the UI or API.

3. **Restart mpc-auth** after changing hook config or adding webhooks (same pattern as MCP/cron updates in the node app).

4. Configure the **agent LLM** (provider, model, API key) and **MCP servers** (e.g. **continuum**) in the node UI or via **`POST /agentLlmConfig`** / Variables.

### Secrets and Variables

Webhook signing secrets are **never** stored in webhook job documents. Each webhook uses a Variables entry:

- **`WEBHOOK_SECRET_<WEBHOOK_NAME>`** — e.g. `WEBHOOK_SECRET_GITHUB_EVENTS` for webhook name `github_events`
- **`TELEGRAM_BOT_TOKEN`** — required for Telegram **replies** and **`send_telegram_message`** (separate from the webhook secret)
- **`TELEGRAM_OPERATOR_CHAT_ID`** — numeric private chat id for proactive **`send_telegram_message`**. Auto-stored on first private inbound after the user `/start`s the bot; can also be set manually. This value is **outbound notify only**. It is **not** an inbound allow-list.

Set values in **AI Agent → Variables** or **`POST /addEnvironmentVariable`**. When you **add** a webhook (custom or from catalog), mpc-auth creates the variable name and stores an auto-generated placeholder secret; replace it with the real provider secret before **activating** the webhook.

### Inbound URL (webhooks only)

mpc-auth exposes inbound webhooks on a **dedicated HTTP listener**, separate from management (**8080**) and from the node-hosted dashboard (**3333**).

| Listener | Default bind | Purpose |
|----------|--------------|---------|
| **Hook inbound** | **`127.0.0.1:18090`** | `POST /hooks/inbound/{webhookId}` only |
| **Dashboard** | **`127.0.0.1:3333`** | Node-hosted continuumdao-node-app; SSH-tunnel attach |
| **Management API** | **`127.0.0.1:8080`** | Operator API; webhook CRUD, not provider POST target |
| **Discovery** | **18080** (public) | Peer/discovery HTTP; **not** webhook ingress |

**There is no built-in public webhook URL** on a stock node. The Webhooks tab shows the real target:

```http
http://127.0.0.1:18090/hooks/inbound/{webhookId}
```

That address is correct **on the server** (or via an SSH `-L` forward for **your** testing). GitHub, Stripe, and Telegram **cannot** call it from the internet unless **you** add exposure (below). Webhook routes are **not** registered on the dashboard (**3333**), management (**8080**), or discovery (**18080**).

#### What is not automatic

- Remote operator attach is an **SSH tunnel** to the node-hosted app **`127.0.0.1:3333`**, management **`127.0.0.1:8080`**, and discovery **18080**. That path is for **operating** the node, not for provider webhooks.
- Providers that require **publicly trusted HTTPS** (GitHub, Stripe, Telegram `setWebhook`, etc.) need a **CA-backed** certificate (Let’s Encrypt, commercial CA, or a tunnel provider’s hostname) in front of **18090**.
- mpc-auth does **not** ship nginx, Let’s Encrypt, or a second TLS vhost for **18090**. **`your-proxy`** in examples means **whatever URL you configure** to reach `http://127.0.0.1:18090` — not the attach URL from the app.

#### How to expose webhooks (choose one)

| Approach | When to use | What you put in GitHub / Stripe / Telegram as **`your-proxy`** |
|----------|-------------|----------------------------------------------------------------|
| **A. Relay / forwarder** (recommended if the node has no public TLS) | Same pattern as **Gmail** / **Proton** in this guide | The relay’s **HTTPS** URL (e.g. `https://hooks.mycompany.com/...`). The relay `POST`s to the node with `Authorization: Bearer <WEBHOOK_SECRET_*>` to `http://127.0.0.1:18090/hooks/inbound/<id>` from a process that can reach the node hook listener (LAN or SSH from the relay host). Admin VPN is a network path only and cannot reach the node API. |
| **B. Tunnel on the node** | Dev / small deployments | Tunnel URL, e.g. `https://abc123.ngrok-free.app` → `http://127.0.0.1:18090` (ngrok, Cloudflare Tunnel, Tailscale Funnel). |
| **C. Reverse proxy + CA cert on the node** | Production on a VPS | `https://node.example.com/hooks/inbound/<id>` where **nginx/Caddy** on **443** (Let’s Encrypt) proxies to **`127.0.0.1:18090`**. You install and renew certs; mpc-auth stays on loopback **18090**. |
| **D. Local / same-host only** | Testing, cron, scripts on the node | `http://127.0.0.1:18090/hooks/inbound/<id>` — use **`POST /runWebhook`** in the UI or `curl` on the server. |
| **E. SSH `-L` on your laptop** | Debug only | `http://127.0.0.1:18090` **on your PC** after `ssh -L 127.0.0.1:18090:127.0.0.1:18090 user@node`. **Not** a GitHub webhook URL. |

**Minimal nginx on the node** (option C; Let’s Encrypt on **443** in front of this `location`):

```nginx
location /hooks/inbound/ {
    proxy_pass http://127.0.0.1:18090/hooks/inbound/;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

#### Attach URL in the app (not the provider webhook URL)

**continuumdao-node-app** only controls how **your browser** reaches mpc-auth. None of these are valid **GitHub webhook Payload URLs** without extra exposure (table above):

| Attach mode | What you enter in the app | Relation to webhooks |
|-------------|---------------------------|----------------------|
| **SSH tunnel** to node-hosted app | **`http://127.0.0.1:3333`** locally + **Public node IP/hostname** for `ssh` | Tunnel carries **browser** traffic to the loopback dashboard. Also forward **8080** (management) and **18080** (discovery). Providers still need **A/B/C**; optional **E** for local `curl`. See [SSH tunnel attach](#ssh-tunnel-attach-127001) below. |
| **Plain HTTP** on the node | **`http://127.0.0.1:3333`** (dashboard) / **`http://127.0.0.1:8080`** (management) | **D**: `curl` / **runWebhook** to **`http://127.0.0.1:18090`**. Internet providers need **A/B/C**. |

#### Placeholder in examples

When docs say:

```http
POST https://your-proxy/hooks/inbound/{webhookId}
```

**`your-proxy`** is the **origin you chose in the exposure table** (relay hostname, tunnel URL, or Let’s Encrypt vhost) — **not** the SSH-tunnel attach host, and **not** `127.0.0.1` on your laptop unless you are only testing locally.

#### SSH tunnel attach (`127.0.0.1`)

Remote operators attach with an **SSH tunnel** to the node-hosted app **`http://127.0.0.1:3333`**, management **`http://127.0.0.1:8080`**, and discovery **18080**. Dashboard **3333** is loopback-only. That is **plain HTTP** protected by **SSH**.

```bash
ssh -N \
  -L 127.0.0.1:3333:127.0.0.1:3333 \
  -L 127.0.0.1:8080:127.0.0.1:8080 \
  -L 127.0.0.1:18080:127.0.0.1:18080 \
  user@YOUR_NODE_PUBLIC_IP
```

| Action | Works over SSH tunnel attach? | HTTPS required? |
|--------|------------------------------|-----------------|
| **Add / edit / enable webhooks** in the UI (`POST /addWebhook`, etc.) | **Yes** — management POSTs go through the tunnel to **8080**; you sign with Ed25519 / NodeMgtKey. | **No** for the app — `http://127.0.0.1:3333` is enough. |
| **List webhooks**, agent chat, cron reads | **Yes** — same SSH-tunnel attach to the loopback dashboard / management API. | **No** in the browser — still `http://127.0.0.1:…`. |
| **Set Variables** (`TELEGRAM_BOT_TOKEN`, `WEBHOOK_SECRET_*`) | **Yes** | **No** |
| **`POST /runWebhook`** (test) | **Yes** | **No** |
| **Telegram (or GitHub/Stripe) calling your node** | **Not via the attach URL alone** — Telegram’s servers are not on your laptop and cannot use `127.0.0.1:3333` or the SSH tunnel. | **Yes** for Telegram — you still need [exposure on the node](#how-to-expose-webhooks-choose-one) (**tunnel**, **relay**, or **nginx + CA cert** → `127.0.0.1:18090`). Then `setWebhook` uses that **public HTTPS** URL, not `http://127.0.0.1:3333`. |
| **Telegram bot replies** (`sendMessage`) | Works once inbound events arrive and **`TELEGRAM_BOT_TOKEN`** is set — outbound from the **node** to `api.telegram.org`, not through your browser. | N/A (outbound HTTPS to Telegram). |

**Practical split:** use SSH tunnel for **operating** the node (webhooks tab, variables, agent). Use a **separate** public HTTPS path to **18090** on the **server** for **Telegram / GitHub / Stripe** to deliver events. Optional: add `-L 127.0.0.1:18090:127.0.0.1:18090` to your `ssh` command only to **`curl` test** the hook URL on your PC — that still does **not** give Telegram a URL it can call unless you also run something like ngrok on that local port.

Authenticate inbound calls with one of:

- `Authorization: Bearer <WEBHOOK_SECRET_…>`
- `X-Mpc-Auth-Hook-Token: <WEBHOOK_SECRET_…>`
- Provider-specific headers (GitHub, Stripe, Slack, Telegram — see per-type sections below)

---

## Managing webhooks (UI and API)

### Webhooks tab (continuumdao-node-app)

1. Open **AI Agent → Webhooks**.
2. **Active webhooks** — jobs stored in the node database (`LocalAgentWebhooks`).
3. **Available from repository** — bundled templates from **`agent_llm_config.defaults/hooks/webhooks.json`** (updates when you pull mpc-config). Click **Add** to create a disabled job and `WEBHOOK_SECRET_*` in Variables.
4. **Custom webhook** — choose **type**, set **name** (lowercase `a-z`, digits, `-`, `_`), edit **prompt**, enable when ready.
5. Copy **inbound URL** (`http://127.0.0.1:18090/…` on the node) and set the secret in **Variables**. For internet providers, set up [exposure](#how-to-expose-webhooks-choose-one) first — the tab URL is not enough by itself.
6. Use **Run** for a test payload, **Activate/Deactivate** without deleting, **Restart node** when prompted after add/update.

### API equivalents

| Action | Method |
|--------|--------|
| List active + catalog | `GET /listWebhooks` (SSH-tunnel / loopback management attach) |
| Detail + inbound URL | `GET /getWebhookById?id=` |
| Create custom | `POST /addWebhook` (management signature) |
| Add from catalog | `POST /addWebhookFromCatalog` |
| Edit prompt/type | `POST /updateWebhook` |
| Enable/disable | `POST /activateWebhook` / `POST /deactivateWebhook` |
| Test | `POST /runWebhook` |
| Delete | `POST /removeWebhook` |

Each webhook keeps **one agent conversation** (`conversationId`). History accumulates across events until you delete that conversation in the chat UI.

---

## Inbound webhooks — setup by type

All types run your **prompt** plus a formatted event body. Max payload **256 KiB**. The agent turn runs **asynchronously**; HTTP returns **202 Accepted** (Telegram returns **200** immediately and sends chat replies after the turn).

### Generic (`generic`)

**Use when:** any script, CI system, or custom integration can `POST` JSON or text.

**Steps:**

1. **Add from repository** template **`generic_inbound`** (or create a custom webhook named `my_integration` with type **generic**).
2. Set **`WEBHOOK_SECRET_GENERIC_INBOUND`** in Variables (replace auto-generated value if needed).
3. Point your sender at:

   ```bash
   curl -sS -X POST "https://your-proxy/hooks/inbound/<webhook-id>" \
     -H "Authorization: Bearer $WEBHOOK_SECRET" \
     -H "Content-Type: application/json" \
     -d '{"event":"deploy","status":"ok","repo":"mpc-auth"}'
   ```

4. Edit the **prompt** in the Webhooks tab (or **`POST /updateWebhook`**) to tell the agent what to do with unknown JSON shapes.

**Default prompt (bundled):** summarize the body and use MCP tools as appropriate.

---

### GitHub (`github`)

**Use when:** repository webhooks (push, PR, issues, etc.).

**Steps:**

1. **Add from repository** template **`github_events`** (or add a custom webhook with type **github**).
2. In GitHub → **Settings → Webhooks → Add webhook**:
   - **Payload URL:** `https://your-proxy/hooks/inbound/<webhook-id>`
   - **Content type:** `application/json`
   - **Secret:** same value as **`WEBHOOK_SECRET_GITHUB_EVENTS`** in Variables
3. Select events (e.g. **Pull requests**, **Pushes**).
4. mpc-auth verifies **`X-Hub-Signature-256`** against your Variables secret.

**Example:** after a PR opened event, the agent might summarize repo, action, and PR number and suggest follow-up on this node.

---

### Gmail (`gmail`)

**Use when:** you have a **relay** that forwards mail or Pub/Sub notifications. Gmail does **not** call mpc-auth directly.

**Steps:**

1. **Add from repository** template **`gmail_inbox`**.
2. Set **`WEBHOOK_SECRET_GMAIL_INBOX`**.
3. Configure a forwarder (Apps Script, Cloud Function, etc.) to `POST` to your inbound URL with:

   ```http
   Authorization: Bearer <WEBHOOK_SECRET_GMAIL_INBOX>
   Content-Type: application/json
   ```

   **Recommended JSON body:**

   ```json
   {
     "from": "alice@example.com",
     "to": "ops@example.com",
     "subject": "Alert: threshold",
     "snippet": "Short preview…",
     "body": "Full plain-text body if available"
   }
   ```

4. If the payload is only a Pub/Sub **`historyId`**, the agent is prompted to note that full content needs Gmail API or a richer bridge.

---

### Proton Mail (`proton`)

**Use when:** mail arrives via **Proton Bridge + IMAP** poller or a custom forwarder (no native Proton webhooks).

**Steps:**

1. **Add from repository** template **`proton_inbox`**.
2. Set **`WEBHOOK_SECRET_PROTON_INBOX`**.
3. Forwarder `POST` with Bearer auth, body like:

   ```json
   {
     "provider": "proton",
     "from": "bob@proton.me",
     "subject": "Review requested",
     "body": "…",
     "receivedAt": "2026-06-02T10:00:00Z"
   }
   ```

---

### Stripe (`stripe`)

**Use when:** payment and billing events from Stripe Dashboard webhooks.

**Steps:**

1. **Add from repository** template **`stripe_events`**.
2. Stripe Dashboard → **Developers → Webhooks → Add endpoint**:
   - **URL:** `https://your-proxy/hooks/inbound/<webhook-id>`
   - Copy the **Signing secret** (`whsec_…`) into Variables as **`WEBHOOK_SECRET_STRIPE_EVENTS`** (replace placeholder).
3. mpc-auth verifies **`Stripe-Signature`** against that variable.

**Example prompt outcome:** summarize `type`, customer/payment ids, amounts; flag actions for the operator.

---

### Slack (`slack`)

**Use when:** Slack **Event Subscriptions** or interactivity.

**Steps:**

1. **Add from repository** template **`slack_events`**.
2. Slack app → **Event Subscriptions**:
   - **Request URL:** `https://your-proxy/hooks/inbound/<webhook-id>`
   - Put the app **Signing Secret** in **`WEBHOOK_SECRET_SLACK_EVENTS`**.
3. mpc-auth verifies **`X-Slack-Signature`** and **`X-Slack-Request-Timestamp`**.
4. URL verification challenges (`url_verification`) are answered automatically with `{ "challenge": "…" }`.

---

### Telegram (`telegram`) — bidirectional

**Use when:** operators chat with a **bot** and get agent replies in Telegram.

**Step-by-step with free ngrok (Docker + Agent Endpoint):** **[`TELEGRAM_WEBHOOK_NGROK.md`](TELEGRAM_WEBHOOK_NGROK.md)**

**Steps:**

1. Create a bot with **@BotFather**; copy the **bot token**.
2. **Add from repository** template **`telegram_updates`**, then enable when Variables are set.
3. In **Variables**:
   - **`TELEGRAM_BOT_TOKEN`** — bot token (sensitive; not shown to the agent in prompts)
   - **`WEBHOOK_SECRET_TELEGRAM_UPDATES`** — choose a random string; used as Telegram `secret_token`. Rotate this secret (and re-run `setWebhook`) before exposing **18090** through ngrok.
   - **`TELEGRAM_OPERATOR_CHAT_ID`** — optional until the first private `/start`; required for **`send_telegram_message`** (proactive notify). Auto-stored on first inbound. **Outbound notify only** — not an inbound allow-list.
4. Register webhook with Telegram (public HTTPS required):

   ```bash
   curl -sS "https://api.telegram.org/bot<TOKEN>/setWebhook" \
     -d "url=https://your-proxy/hooks/inbound/<webhook-id>" \
     -d "secret_token=<WEBHOOK_SECRET_TELEGRAM_UPDATES>"
   ```

5. Users message the bot; each text message triggers an agent turn on **one shared** webhook conversation. Long replies are **split** at 4096 characters automatically.
6. After the operator `/start`s once, the agent can push later with MCP **`send_telegram_message`** (cron, web chat, or “notify me when X”) using **`TELEGRAM_OPERATOR_CHAT_ID`**. Telegram still blocks DMs if the user never started the bot.
7. To reset context, delete that conversation in the agent UI or clear the thread; the webhook keeps the same `conversationId` until you recreate the webhook.

**Note:** Inbound listener must be reachable from Telegram’s servers (not loopback-only without a tunnel/proxy). Inbound Telegram handling accepts **any chat that can reach the bot webhook**. **`TELEGRAM_OPERATOR_CHAT_ID`** is outbound notify only, not an inbound allow-list. Keep **`WEBHOOK_SECRET_TELEGRAM_UPDATES`** secret and rotate it when you expose **18090**.

#### Interactive charts (Telegram Mini App)

After **`prepare_chart*`** tools run in a Telegram hook turn, mpc-auth stores the chart envelope and sends an **Open chart** button (`web_app`). After a later analysis run, the bot re-sends **Open chart** and any other current Mini App buttons so they appear with the latest reply. The Mini App loads from the **same public hook host** as webhooks (not the SSH-tunnel dashboard **:3333**):

| Route | Purpose |
|-------|---------|
| **`GET /telegram/chart/{token}`** | Full-screen chart HTML (scroll / zoom) |
| **`GET /telegram/chart/{token}/envelope`** | JSON chart envelope for the viewer |
| **`POST /telegram/chart/{token}/drawings`** | Save Mini App hand-drawn chart lines |
| **`GET /telegram/chart/static/*`** | Embedded viewer assets |

**Once per bot:** in **@BotFather** → **Bot Settings** → set **Mini App domain** to your ngrok hostname (e.g. `abc123.ngrok-free.dev`, no path). Optional env override: **`TELEGRAM_WEBAPP_BASE_URL=https://…`**.

Chart tokens live in memory (**7-day TTL**; cleared on restart). Operator walkthrough: **[`TELEGRAM_WEBHOOK_NGROK.md`](TELEGRAM_WEBHOOK_NGROK.md)** (chart menus + Mini App setup). API detail: **[`references/API_IMPLEMENTATION.md`](references/API_IMPLEMENTATION.md)** (Telegram chart Mini App section).

---

## KeyGen messaging with `@agent`

### How triggering works

A message runs a hook when **`EnableAgentHooks`** is on and:

- **`agent_llm_config/hooks/message_hook.json`** has `"enabled": true` (default in mpc-config bundle), and
- **`title`** or **`body`** contains **`@agent`** as a word (default token; `@agentic` does **not** match).

| Message kind | Fields | `@agent` location |
|--------------|--------|-------------------|
| **Top-level** | `title` + `body`, no `replyTo` | Title and/or body |
| **Reply** | `body` only, `replyTo` set | Body only |

**Same node vs peer:**

- You **`POST /sendMessage`** from this node → **same-node** prompt file.
- Another node’s message arrives via MQTT → **other-node** prompt file.

Prompt text is loaded from four bundled files (editable on disk):

| File | When used |
|------|-----------|
| `message_hook_same_node_top_level.md` | You post a new thread |
| `message_hook_same_node_reply.md` | You reply (often empty unless you customize) |
| `message_hook_other_node_top_level.md` | Peer posts a new thread |
| `message_hook_other_node_reply.md` | Peer replies |

Optional **`message_hook.json`** fields:

```json
{
  "enabled": true,
  "triggerToken": "agent",
  "markReadAfterRun": true,
  "conversationId": "",
  "keyGenIds": []
}
```

- **`markReadAfterRun`:** after the agent turn, this node marks the message read.
- **`conversationId`:** empty = auto UUID; set to reuse one hook conversation for all simple `@agent` messages.
- **`keyGenIds`:** empty = all KeyGens where this node is in **KeyList**; non-empty = allowlist.

### Simple example (no orchestration)

Post a top-level message in a KeyGen channel (management-signed **`POST /sendMessage`**):

```json
{
  "keyGenId": "<your-keygen-id>",
  "title": "Review sign queue",
  "body": "@agent List sign requests ready on this node and summarize.",
  "nonce": 0,
  "clientSig": "...",
  "nodeKey": "<128-hex>"
}
```

The node appends the **same-node top-level** prompt file, then a structured envelope (`keyGenId`, `messageId`, `body`, …), and runs one agent turn.

**Without** a `mpc-orchestrate` block, this is a **single** automation — not multi-task orchestration.

### Message body size

KeyGen message bodies support up to **16 384** UTF-8 bytes. Orchestration manifests must fit **inline** in the body (fenced YAML block).

---

## Plan mode (draft orchestration in agent chat)

**Plan mode** is for **designing** a multi-workstream plan in private agent chat, then executing it on KeyGen. While drafting, the plan thread does **not** spawn sub-agents by itself.

**Source of truth:** `user_folder/plans/<planId>.md` — YAML frontmatter (`planId`, `mode`, `status`, …) + human markdown body + trailing fenced **`mpc-orchestrate v1`** (machine tasks). Modes: **`trade`**, **`yield`**, **`research`**, **`portfolio`**, **`dao`** (stub), **`hedging`**, **`stock-research`**, **`custom`**.

Existing nodes keep runtime **`orchestration-plan.yaml`** until **AI Agent → Skills → orchestration-plan.yaml → reset from defaults** (or **`POST /resetHostYamlFromDefaults`** with `kind=orchestration-plan`). New skill files (`hedging-trade`, `hedging-monitor`, `stock-research` and the `stock-research-*` recipes) install on next `process_config.sh` only if missing.

### Setup

1. Set a **preferred KeyGen** (node app **Settings** or **`POST /postPreferredKeyGen`**) so **Execute in KeyGen** knows where to post.
2. Start a **Plan** conversation:
   - UI: **New plan** (calls **`POST /agent/plan/start`** with `mode`, creates skeleton under `plans/`), or
   - UI: starter chips (market / yield / conditions / DAO / portfolio / **Hedging strategies** / **Stock research** / something else), or
   - UI: **Plan follow-on** — pick a prior **`[Orchestrator] …`** thread (see [Finding orchestrator threads](#finding-orchestrator-threads)), or
   - Telegram: **New plan** beside **New chat** (mode buttons including **Hedging strategies** and **Stock research** + title; Mini App view/edit when paid ngrok is configured, else text fallback). Telegram inline buttons are hardwired in **mpc-auth** — if New plan modes are a static list, add `mode=hedging` and `mode=stock-research` there; if mpc-auth iterates `orchestration-plan.yaml` `modes:`, the YAML add is enough. `callback_query` must stay in `setWebhook` `allowed_updates` (see [`TELEGRAM_WEBHOOK_NGROK.md`](TELEGRAM_WEBHOOK_NGROK.md)), or
   - API: **`POST /agent/plan/start`** with `mode` / `title` and/or prior refs (rollup injected), or
   - API: **`POST /agent/chat`** with `"conversationPurpose": "plan"` and optional `"keyGenId"` override.

The node loads the **`orchestration_planning`** skill each turn (bundled in **`agent_llm_config.defaults/Skills/`**, runtime path **`agent_llm_config/Skills/`**). When the operator agrees to run, the agent should call meta-tool **`agent_execute_plan`** (same path as UI **Execute**).

### Finding orchestrator threads

After **Execute in KeyGen**, hook threads appear in **Node → AI Agent → Conversations** and in the agent chat **history** picker:

| What you see | Meaning |
|--------------|---------|
| **Title** `[Orchestrator] …` | Main orchestrator hook conversation for that run |
| **Mode** Orchestrator | Same (API field **`conversationKind: orchestrator`**) |
| **`orchestrationTopLevelMessageId`** | KeyGen top-level message id (when listed) — use with **`POST /agent/plan/start`** |

Do not pick threads by raw UUID alone: use the **title** or **Plan follow-on** (filters orchestrators via **`GET /agent/conversations?hookKind=orchestrator`**).

### Plan follow-on (next phase after synthesis)

When a run has finished (or synthesis has run), **continue in the same [Orchestrator] thread** for interactive follow-up (gas, multiSign, scheduling):

1. Node agent header → **After orchestration** → **Continue in Orchestrator chat** (calls `POST /agent/orchestration/continue` with bootstrap hint).
2. Answer questions in that chat tab (interactive; elicitation supported).
3. Agent schedules one-shot work with meta tool **`agent_schedule_orchestration_cron`** on the **orchestrator** `conversationId` (not a new cron-only thread).

Use **Plan follow-on** only when drafting a **new** `mpc-orchestrate` manifest.

When a run has finished and you need a **new** manifest from summarized context instead of re-pasting history:

1. **Plan follow-on** in the node agent chat header → select the **`[Orchestrator]`** conversation for that run.
2. The node calls **`POST /agent/plan/start`** and opens a new plan tab with an injected **`--- prior orchestration rollup ---`** block (locked inputs + host trade ideas first, then synthesis; size-capped). Host **copies every prior trade idea** onto the new conversation and seeds **`## Prior trade ideas`** in the plan file (any TA plan, not only “research market for an asset”).
3. For a **trade / research-market** follow-on the agent should first ask if you have (or recently had) a trade on that asset and which venue, then fetch open **and** closed/history. If still open, compare to that run’s analyses. If already closed, report what happened vs stored target/invalidation and ask what to do next. If none, ask whether to open the recommended pick. Do not re-run research/TA unless you ask. Refine **`mpc-orchestrate v1`**; **Execute in KeyGen** when ready.
4. For a **hedging** follow-on: inherit inventory, ratio, venue, unwind, and the synthesis pick. Compose open-hedge MultiSign legs (one theme per leg). After the hedge is live, load **`hedging-monitor`** and schedule unwind cron on the **same** `[Orchestrator]` thread (`telegramNotify: true` on triggers). Do not auto-Accept unwind.

Alternatively, call **`POST /agent/plan/start`** yourself:

```json
{
  "priorOrchestratorConversationId": "<orchestrator-conv-uuid>",
  "priorTopLevelMessageId": "<optional cross-check>",
  "title": "Plan follow-on Q3"
}
```

Then continue with **`POST /agent/chat`** on the returned **`conversationId`**.

### What to do in Plan chat

1. Describe goals in plain language: *“Research ETH and draft trade suggestions with protocol risk.”*
2. Have the agent write/update **`plans/<planId>.md`**: human sections (goals, workstreams, risks) plus a trailing **`mpc-orchestrate v1`** fence for machine tasks. Named protocols should include a lightweight protocol-risk workstream.
3. Validate the trailing manifest:
   - Each **`tasks[]`** entry needs **`id`**, **`prompt`**, **`mcpServers`** (ids from your MCP catalog, e.g. `["continuum"]`).
   - **`prompts.subAgentReply`**, **`externalReply`**, **`orchestratorOnReply`** — use **`""`** to disable that reply hook.
   - Optional **`synthesis`** for a one-shot cron synthesis job.
4. Review in UI **View plan** (or Telegram Mini App / text), then **execute**:
   - UI: **Execute in KeyGen**, or agent meta-tool **`agent_execute_plan`**, or
   - API: **`POST /agent/plan/execute`**:

     ```json
     {
       "conversationId": "<plan-thread-uuid>",
       "title": "ETH research plan",
       "keyGenId": ""
     }
     ```

   Resolution order for KeyGen: body `keyGenId` → conversation override → **preferred KeyGen**.

**Execute behavior:** the node posts **`@agent`** plus the **human plan markdown** (machine fence stripped) as the KeyGen body, then **host-starts** orchestration from the derived manifest (avoids double-start if the fence were left in the body). Leaves get tool packs **`keygen` + `keygen_messaging`**. If a leaf/orchestrator does not call `send_key_gen_message`, the host posts **`mpc-task-result`** / synthesis. Conversation todos are seeded from workstreams/tasks. Full KeyGen Telegram inbox UI for plan status remains a follow-on; Telegram status bridge reports execute progress.

---

## Orchestrator mode (Execute on KeyGen)

**Execute** runs when the node starts orchestration for a top-level KeyGen message — either from Plan **Execute** / **`agent_execute_plan`** (host-start from the plan’s derived manifest) or when a manually posted body contains both **`@agent`** and a valid **`mpc-orchestrate v1`** block.

### What the node does

```mermaid
sequenceDiagram
  participant KG as KeyGen top-level msg
  participant O as Orchestrator conversation
  participant S1 as Sub-agent task A
  participant S2 as Sub-agent task B
  participant CR as Cron synthesis

  KG->>S1: Node dispatches task A (MCP allowlist)
  KG->>S2: Node dispatches task B
  S1->>KG: Reply with mpc-task-result
  S2->>KG: Reply with mpc-task-result
  Note over O: Synthesis hook when all tasks terminal
  O->>KG: Synthesis reply (send_key_gen_message)
  KG-->>CR: Optional backup at-schedule synthesis
```

1. **Orchestrator** — one `[Orchestrator]` agent conversation per top-level message. The node does **not** run a generic top-level hook on the manifest; it tracks state in `agent_llm_config/hooks/orchestrations/` and runs **synthesis** when all tasks are terminal.
2. **Sub-agents** — one `[Sub-agent]` conversation per **`tasks[].id`**, with only the listed **`mcpServers`** enabled for that turn.
3. **Sub-agent contract** — each sub-agent must post a **reply** to the top-level message containing:

   ```yaml
   ```mpc-task-result v1
   taskId: <task-id>
   status: complete
   summary: |
     Findings for the KeyGen group
   ```
   ```

   Replies do **not** need `@agent`. Do **not** use `mpc-orchestrate-task` or post dispatch/progress-only messages. Use MCP **`send_key_gen_message`** once; do not poll `listMessages`.

4. **Reply hooks** — same-node replies **without** `mpc-task-result` do **not** re-trigger orchestrator hooks (avoids progress/dispatch echo loops). **`prompts.externalReply`** runs for **peer** replies. **`prompts.subAgentReply`** is optional per-task ack (skipped when synthesis runs). **`prompts.orchestratorOnReply`** runs **once** when all tasks are terminal (`synthesis.onPartial` controls whether `failed` counts).
5. **Synthesis** — automated hook in `[Orchestrator]` with MCP `continuum` (including `send_key_gen_message` to post a **KeyGen reply** for the group). Optional **`synthesis.at`** + **`cronPrompt`** schedules a **follow-up** turn (e.g. offer multiSign drafts via `ctm_*` tools); requires both fields non-empty. Scheduled cron runs **start** with **`initialLoad`** MCP servers only (not per-task allowlists). A cron prompt may also call **`agent_load_mcp_server`** to attach other configured servers for that job’s **`conversationId`**; those loads persist across subsequent runs of the same cron job. Sub-agent orchestration tasks still use explicit per-task **`mcpServers`** allowlists instead of conversation dynamic load.

### Manual Execute (without Plan UI)

You can **`POST /sendMessage`** directly:

```json
{
  "keyGenId": "<keygen-id>",
  "title": "Run orchestration",
  "body": "@agent\n\n```mpc-orchestrate v1\nversion: 1\ntasks:\n  - id: t1\n    prompt: \"Do X\"\n    mcpServers: [\"continuum\"]\nprompts:\n  subAgentReply: \"\"\n  externalReply: \"\"\n  orchestratorOnReply: \"\"\nsynthesis:\n  at: \"\"\n  rescheduleOnReply: false\n  cronPrompt: \"\"\n```",
  "nonce": 0,
  "clientSig": "...",
  "nodeKey": "<128-hex>"
}
```

Use Plan mode when the manifest is large or iterative; use manual post for fixed playbooks.

### Orchestrator vs simple `@agent`

| Top-level message | Behavior |
|-------------------|----------|
| `@agent` only | One hook turn (preset MD prompt) |
| `@agent` + `mpc-orchestrate v1` | Orchestrator + N sub-agents + optional synthesis |
| No `@agent` | No hook |

---

## End-to-end example: Plan → KeyGen → sub-agents

1. **Preferred KeyGen** set to your operational keygen id.
2. **New plan** (or Telegram **New plan** → mode) → pick a starter or describe the goal; agent writes `user_folder/plans/<planId>.md`.
3. Refine in chat / **View plan**; ensure trailing **`mpc-orchestrate v1`** tasks have `mcpServers` allowlists.
4. **Execute** (UI or **`agent_execute_plan`**) → KeyGen shows human plan markdown; node host-starts specialists.
5. Watch **agent conversations**: `[Orchestrator] …`, `[Sub-agent] …` (messaging tools available via **`keygen_messaging`**).
6. Task results / synthesis appear on KeyGen (leaf `send_key_gen_message` or host-post fallback).
7. Optional **Plan follow-on**: select the **`[Orchestrator]`** thread → draft the next plan from the injected rollup → **Execute** again.

---

## Troubleshooting

| Symptom | Check |
|---------|--------|
| Webhooks return 401 | Webhook **enabled**; secret in Variables matches provider; correct **webhook id** in URL |
| Provider cannot reach URL | Node only listens on **`127.0.0.1:18090`** by default. Add a [relay, tunnel, or nginx+LE](#how-to-expose-webhooks-choose-one) — not the SSH-tunnel dashboard **:3333** URL. |
| GitHub/Stripe SSL error | Use **CA-trusted HTTPS** on a relay or **443** proxy → **18090**. |
| Used `https://node:3333/...` or management **:8080** in GitHub | Webhooks are **not** on the dashboard or management API unless you configured a reverse proxy to **18090**. |
| Used laptop `127.0.0.1` in GitHub | SSH `-L` is for **your** testing only; use relay/tunnel/LE URL as **`your-proxy`**. |
| `@agent` does nothing | `EnableAgentHooks`; `message_hook.json` **`enabled`**; message actually contains `@agent` |
| Plan execute fails | Thread is **plan** purpose; manifest fence valid; preferred KeyGen set and node in **KeyList** |
| Plan follow-on fails | Prior orchestration exists; use **`[Orchestrator]`** title or **`orchestrationTopLevelMessageId`**; at least one prior id in **`POST /agent/plan/start`** |
| Orchestration does not spawn | Body includes **`@agent`** and **`mpc-orchestrate v1`**; YAML has tasks with **mcpServers** |
| Orchestrator hook loop / no synthesis | Sub-agents must use **`mpc-task-result`** (not **`mpc-orchestrate-task`**). Set **`subAgentReply: ""`**. Use **`orchestratorOnReply`** for synthesis. Same-node progress replies are ignored by the node. |
| Plan asks to Execute again | Normal after Execute — check for a **system** message on the plan thread; watch **`[Sub-agent]`** / KeyGen thread instead. |
| Telegram no reply | **`TELEGRAM_BOT_TOKEN`** set; `setWebhook` **secret_token** matches **`WEBHOOK_SECRET_TELEGRAM_UPDATES`** |
| Agent asks for user input | Hook/cron modes do not support MCP elicitation; simplify prompt or use interactive chat |
| Cron runs every 5 minutes | Agent copied bundled `auto-sign-and-broadcast` (`every` + `everyMs: 300000`). Use **`schedule.kind: at`** for one-shot sign/trade follow-up |
| Cron questions (gas, etc.) but no way to answer | Cron **View** is read-only. Use Cron tab **Agent chat** (or Conversations → **Cron**) to reply in interactive chat |
| Post-synthesis follow-up confusing | Use **After orchestration → Continue in Orchestrator chat** (not Plan follow-on for execution) |
| Cron on wrong thread | `addCronJob` must set **`conversationId`** or **`orchestrationTopLevelMessageId`**; or use **`agent_schedule_orchestration_cron`** in Orchestrator chat |

---

## Related documentation

| Document | Content |
|----------|---------|
| [`references/API_IMPLEMENTATION.md`](references/API_IMPLEMENTATION.md) | Webhook CRUD, inbound HTTP, `POST /agent/plan/start`, `POST /agent/plan/execute`, conversations list, feature flags |
| [`references/API_KEYGEN_MESSAGING.md`](references/API_KEYGEN_MESSAGING.md) | `sendMessage`, threading, signatures |
| [`agent_llm_config.defaults/hooks/README.md`](../agent_llm_config.defaults/hooks/README.md) | Bundled hook files |
| [`agent_llm_config.defaults/hooks/orchestration_manifest_example.md`](../agent_llm_config.defaults/hooks/orchestration_manifest_example.md) | Copy-paste manifest |
| [`references/ED25519_MANAGEMENT_KEY_SIGNING.md`](references/ED25519_MANAGEMENT_KEY_SIGNING.md) | Signing `sendMessage` and management POSTs |
