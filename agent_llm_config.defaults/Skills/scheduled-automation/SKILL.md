---
name: scheduled-automation
description: Cron & webhook behavior: non-interactive runs, schedule kinds, conversation threading
---

# Scheduled automation (cron & webhooks)

Load this skill when creating or editing **cron jobs**, **inbound webhooks**, or **one-shot scheduled agent turns** — especially when the run must execute **without** an operator present.

Tool reference: continuum MCP **`agent_cron_jobs_docs`** (`agent-cron-jobs.md`), **`agent_webhooks_docs`** (`agent-webhooks.md`). For KeyGen orchestration manifests and synthesis cron, load **`orchestration_planning`** instead.

## Non-interactive runs (required)

Cron jobs, webhook handlers, and scheduled orchestration cron turns:

- **Cannot block on MCP elicitation** or open-ended questions — the turn fails if human input is required.
- Embed **confirmed** parameters in the job **`message`** / webhook **`prompt`**: chain IDs, amounts, addresses, `requestId` targets, fee speed, gas choices, and “broadcast yes/no”.
- Gather preferences in **interactive chat first**, then write the scheduled message with those values frozen.
- Do **not** use open-ended prompts like “ask the operator which chain” inside a cron/webhook body.

## Schedule kinds

| kind | Use when | Notes |
|------|----------|-------|
| **`at`** | One-shot at a specific time (RFC3339 UTC) | Defaults **`deleteAfterRun: true`**. Best for orchestration follow-up and delayed execution. |
| **`every`** | Fixed interval from activation (`everyMs`) | Good for polling/monitoring; avoid tight loops unless the operator asked. |
| **`cron`** | Clock-anchored (5-field expr, optional `tz`) | Prefer structured `{ kind, expr, tz }` over shorthands when editing via API. |

**Test before activate:** **`run_cron_job`** (works even when deactivated), then **`list_cron_job_runs`** to inspect outcome.

## Conversation threading

| Scenario | `conversationId` |
|----------|------------------|
| Standalone scheduled task | Omit or let the node assign a dedicated **`[Cron]`** thread |
| Orchestration synthesis / follow-up | **Same** `[Orchestrator]` conversation — use **`agent_schedule_orchestration_cron`** or set `conversationId` to the orchestrator id when using **`add_cron_job`** |
| Orchestration follow-up via management API | Set **`orchestrationTopLevelMessageId`** so the node resolves the orchestrator thread — **never** leave both empty for orchestration follow-up |

Wrong threading creates a confusing extra `[Cron]` thread disconnected from orchestration context.

## Webhooks

- Activate from catalog (**`add_webhook_from_catalog`**) or custom **`add_webhook`**; set **`WEBHOOK_SECRET_*`** (and **`TELEGRAM_BOT_TOKEN`** for Telegram replies) in Variables **before** enabling.
- Inbound URL is loopback by default — external providers need a relay/tunnel (see node **`AGENT_HOOKS.md`**).
- Webhook **`prompt`** must be self-contained and non-interactive, same as cron **`message`**.

## Telegram notify (cron)

When a cron job has **`telegramNotify: true`**, the **host** sends your **final assistant message** to the operator after a successful run. Do **not** call **`send_telegram_message`** from a cron turn for that delivery.

- Always end the turn with a concise operator-facing summary (what you did, skipped, or why nothing ran).
- Prerequisites: operator `/start`ed the same bot once; **`TELEGRAM_BOT_TOKEN`** and **`TELEGRAM_OPERATOR_CHAT_ID`** (auto-stored on first inbound).
- Use MCP **`send_telegram_message`** only for interactive / ad-hoc notify outside this host delivery.
- Leave **`telegramNotify`** off for high-frequency silent jobs (auto-sign, auto-accept) unless the operator asked for a ping every run.

## MultiSign in scheduled turns

When a scheduled turn should propose on-chain actions:

- End with **exactly one `requestId`** when multiple txs belong in one operator round — **`create_compose_multi_sign_request`** or **`create_joined_multi_sign_request`** (see skill **`execution-policy`**).
- Unless the embedded message already includes operator-confirmed broadcast parameters, **stop at proposal** (create + list status) — do not Get Sig/Execute without explicit embedded authorization.

## Trade analysis cron (optional)

Template: **`agent_llm_config.defaults/cron/trade_analysis_cron.example.md`** (mpc-config seed catalog).

### Cron supervisor spawn (optional Pattern C)

On **cron** turns the host may expose **`agent_spawn_sub_agent`** / **`agent_join_sub_agents`** (same Track D tools as interactive chat).

| Role | Owns |
|------|------|
| **Parent `[Cron]` turn** | `fetch_ohlcv`, OHLCV session, selection prose, **`submit_trade_from_consensus`** |
| **Leaf specialists** | Named `analyze_*` strands with `toolGroups` (typically `chart:analyze`); upsert **`tradeIdeas[]`** on the **parent** conversation; return compressed summaries |

- Prefer spawn when the cron message lists **multiple** `analyze_*` families; stay single-loop for one primary analysis.
- Specialists must **not** call submit/build/prepare_chart/apply_* (host-blocked on cron specialists).
- Spawn is LLM-opt-in (host hints only) — not forced.

- Each **`analyze_*`** step upserts a typed setup into **`conversation.tradeIdeas[]`** on the **`[Cron]`** thread (e.g. **`analyze_trend_structure`** → `trend_structure`, **`analyze_momentum`** → `momentum`, **`analyze_divergence`** → `divergence`, **`analyze_candlestick_patterns`** → `candlestick`, **`analyze_key_levels`** → `key_levels`, **`analyze_key_level_fibonacci`** → `key_level_fibonacci`, **`analyze_bollinger_bands`** → `bollinger_bands`, **`analyze_donchian_breakout`** → `donchian_breakout`, **`analyze_supertrend`** → `supertrend`, **`analyze_ichimoku`** → `ichimoku`, **`analyze_z_score`** → `z_score`, **`analyze_elliott_waves`** → `elliott_waves` — separate ideas from the same OHLCV session).
- Optional fenced **`tradeConsensus`** YAML in the job **`message`** gates multi-analysis agreement (node injects a matrix hint). Valid `requiredSources` include `trend_structure`, `key_levels`, `key_level_fibonacci`, `elliott_waves`, `chart_pattern`, `momentum`, `candlestick`, `divergence`, `bollinger_bands`, `donchian_breakout`, `supertrend`, `ichimoku`, `z_score`, `moving_averages`, …
- **Confirmation (prose):** structural primaries (pattern, trend, levels, fib, Bollinger, Donchian, Z-score, Elliott, …) should be supported by **`momentum` OR `candlestick`** with matching **long/short** side before **`submit_trade_from_consensus`**. The YAML gate runs all three types when using the default `[chart_pattern, momentum, candlestick]` template; OR logic is agent-evaluated in cron message prose (see **`trade_analysis_cron.example.md`**).
- **`analyze_candlestick_patterns`** needs **≥14** OHLCV bars; upserts **`candlestick`** with `signal` buy/sell/hold and `side` long/short/neutral — use as confirmation alongside **`analyze_momentum`**, not as a sole signal unless the cron is retargeted.
- **`analyze_elliott_waves`** needs **≥50** OHLCV bars (hard minimum); **≥200** recommended for intermediate counts, **≥400** for primary degree — embed sufficient lookback in the cron message. **`corrective`** counts stay **`unclear`**; cron submit uses **`ew-imp`** / **`ew-dia`** when `status=clear`. Chart overlay via **`apply_elliott_wave_drawings`** is optional in cron (trade submit does not require it).
- Optional fenced **`tradeBuild`** YAML — freeze **`protocolId`** (`hyperliquid` | `arcus` | `gmx` | `uniswap`), chain, sizing, offsets, and optional multisign expiry (**`expiryMinutesFromNow`** relative at build time, or absolute **`expiryDate`** Unix seconds); see template for per-protocol fields.
- **`submitTradeFromConsensus: true`** enables the cron-only **`submit_trade_from_consensus`** step — the agent must pass **`tradeIdeaId`** per prose selection rules in the message (YAML does not auto-pick).
- **Plan / orchestrator** threads use **`build_trade_from_*`** only — never **`submit_trade_from_consensus`**.
- **Uniswap V4** has no protocol OHLCV — cron message must name a separate candle source for analysis; limit-style ideas (trend, levels, fib 618 fade, Donchian, Z-score fade) usually build on **hyperliquid**, **arcus**, or **gmx** instead (see **`trade-defaults`**).

## MultiSign Join acceptance (cron)

| Catalog job | Behavior |
|-------------|----------|
| **`auto-sign-and-broadcast`** | Get Sig and broadcast ready sign requests. Skip `agreementKind: railgun_spend`. An operator executes a private transfer from the Execute tab, or in chat or Telegram. |
| **`auto-accept-sign-request`** | Blind accept every pending Join request (`accept: true`) with timestamped thoughts. Skip `agreementKind: railgun_spend`. |
| **`conditional-accept-sign-request`** | Evaluate embedded **`signAcceptPolicy`** YAML: parse ctm1 Purpose short codes (`proto`, `setup`, `sz=` / `szUsd=`, symbol) **and** additional Purpose prose after ` · `; accept or **reject** with full Purpose cited in thoughts. Template: **`cron/sign_accept_policy.example.md`**. Skip `agreementKind: railgun_spend`. |
| **`appraise-and-vote-proposals`** | ContinuumDAO **vote only**. Follow host YAML **`continuum-dao-vote-policy.yaml`**. Template: **`cron/continuum_dao_vote_policy.example.md`**. Never propose. |
| **`conditional-accept-governance-vote`** | ContinuumDAO **governor Join** only (`sign_request_agree`). Same host YAML. Always reject propose/execute/cancel. |
| **`reject-all-sign-request`** | Reject every pending Join row (`accept: false`), trades and governor included. Skip `agreementKind: railgun_spend`. One rejection can block that request for the group. |
| **`notify-forum-replies`** | Read-only Forum reply watch + **`telegramNotify`**. Template: **`cron/forum_replies_cron.example.md`**. |
| **`register-keygen-month`** | **00:00 UTC on the 1st.** Walk `keyGenIds` one at a time. Fee token (USDC by default) or CTM, unless that KeyGen's groupId already has veCTM. A waived group also includes the other secp256k1 KeyGens in that GroupId. Skill **`keygen-month-register`**. Template: **`cron/keygen_month_register.example.md`**. |

## Instant Join hook

The four Join jobs above (`auto-accept-sign-request`, `conditional-accept-sign-request`, `conditional-accept-governance-vote`, `reject-all-sign-request`) and **`auto-sign-and-broadcast`** can take an **instant hook**. One Join job and the broadcast job can both hold it. Enabling a second Join job clears the hook on the other Join jobs. `POST /enableCronInstantHook` and `POST /disableCronInstantHook` are management-signed. Catalog add, `updateCronJob`, and reset-from-defaults cannot set it.

While the hook is on, that job does not run on its schedule. A new inbound sign request runs a Join job immediately. `auto-accept-sign-request` and `reject-all-sign-request` call `sign_request_agree` in the host for each pending row. Auto-accept still skips governor rows. The two conditional jobs still use a model turn that may call only `sign_request_agree`, with the pending rows attached and without earlier chat turns. That run is an error if a row the job must decide is still pending. **`auto-sign-and-broadcast`** runs in the host when this node originated the request and the MPC quorum is reached. It lists ready requests, skips Railgun rows, triggers Get Sig with fee speed normal when a signature is still needed, then broadcasts. Scheduled runs of the same job, and `POST /runCronJob`, keep the normal tool set and do not run while the hook is on.

Enabling the hook on a job that can agree asks the operator to confirm they understand this reduces the inherent safety of an MPA wallet. `reject-all-sign-request` and `auto-sign-and-broadcast` do not show that warning. Reject-all is a safety measure: this node rejects without a person reviewing each request. Auto-sign-and-broadcast already signs and broadcasts; the hook only removes the wait for the timer.

Gather policy in **interactive chat first** (test against sample `get_sign_request_by_id`), paste frozen YAML into the cron **`message`**, **`run_cron_job`** once, then enable.

**v1:** agent-evaluated policy only (no mpc-auth parser). Originator trades should use **ctm1** Purpose (see **`trade-defaults`** §4) so peer nodes can enforce protocol, size, and suffix rules.

## Anti-patterns

- **`every` + short interval** “auto-sign-and-broadcast” loops without embedded confirmation — forbidden for orchestration follow-up; risky elsewhere.
- Copying interactive chat transcripts into cron **`message`** without extracting concrete params.
- Enabling **`initialLoad: true`** on MCP servers in cron that need secrets before Variables are set.

## Operator checklist (edit on your node)

- [ ] Cron/webhook message includes all params needed for a full unattended turn
- [ ] **`run_cron_job`** succeeded once in staging
- [ ] Orchestration follow-ups use orchestrator **`conversationId`**, not a new empty thread
- [ ] Webhook secrets configured in Variables before **activate**
- [ ] If the operator wants a Telegram ping, set **`telegramNotify: true`** on the job (host delivers the final answer)
