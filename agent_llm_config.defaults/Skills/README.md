# Agent skills (templates)

Bundled skill files for the node agent. Copied from **`agent_llm_config.defaults/Skills/`** into runtime **`agent_llm_config/Skills/`** on first provision (see **`process_config.sh`**).

| File | Purpose |
|------|---------|
| **`skills.json`** | Manifest: `name`, `filename`, `initialLoad` per skill (must match every `Skills/<name>/SKILL.md` below) |
| **`orchestration_planning`** | Plan-mode markdown plans (`user_folder/plans`); host rules live in **`orchestration-plan.yaml`** |
| **`chart-ohlcv-sources`** | OHLCV provider choice: DeFi protocols vs catalog MCP servers (host auto-loads on chart intents) |
| **`chart-periods`** | Default lookback by bar interval and source-specific fetch notes for **`prepare_chart`** |
| **`chart-defaults`** | Default EMA/RSI/volume overlays; numeric periods come from **`trade-desk.yaml`** |
| **`chart-analysis-menu`** | Analysis menu / picker guidance (host auto-loads on chart intents) |
| **`chart-analysis-trend`** | Trend-structure analysis |
| **`chart-analysis-levels`** | Key-level analysis |
| **`chart-analysis-momentum`** | RSI/MACD momentum analysis |
| **`chart-analysis-liquidity-depth`** | Liquidity depth / volume-profile style analysis |
| **`chart-analysis-divergence`** | Momentum/price divergence analysis |
| **`chart-analysis-range`** | Range / volatility analysis |
| **`chart-analysis-patterns`** | Chart-pattern analysis entry points |
| **`chart-analysis-classic-patterns`** | Classic geometric pattern analysis and drawing (scan knobs in **`trade-desk.yaml`** `classicPatterns`) |
| **`chart-analysis-bollinger`** | Bollinger Bands analysis (desk knobs in **`trade-desk.yaml`**) |
| **`chart-analysis-donchian`** | Donchian breakout analysis (desk knobs in **`trade-desk.yaml`**) |
| **`chart-analysis-supertrend`** | Supertrend analysis (desk knobs in **`trade-desk.yaml`**) |
| **`chart-analysis-ichimoku`** | Ichimoku cloud analysis (desk knobs in **`trade-desk.yaml`**) |
| **`chart-analysis-z-score`** | Z-score analysis (desk knobs in **`trade-desk.yaml`**) |
| **`chart-analysis-moving-averages`** | Moving-average analysis (desk knobs in **`trade-desk.yaml`**) |
| **`orchestration-chart-analysis`** | Orchestration chart-analysis task drafting (not a host YAML) |
| **`continuum-mcp-deferred-tools`** | Tool bundle discovery; **`load_defi_protocol`** vs **`agent_load_mcp_server`** (`initialLoad: true`) |
| **`execution-policy`** | MultiSign / on-chain execution: gas, one `requestId` per round, confirm before broadcast |
| **`scheduled-automation`** | Cron & webhook behavior: non-interactive runs, schedule kinds, conversation threading |
| **`trade-defaults`** | Policy-only trade-build guidance; analysis knobs and idea geometry live in **`trade-desk.yaml`**; venue sizing lives in **`protocol-trade.yaml`** |
| **`hedging-trade`** | Plan-mode hedge interview + overlay picker (perps, Derive, Trueo / Hyperliquid Outcomes, Pendle, Morpho/Euler Earn, hedged LP). Compose is follow-on |
| **`hedging-monitor`** | Live-hedge watch + unwind compose (hold / tighten / close / roll). Cron on the Orchestrator thread |
| **`workspace-tooling`** | Create / reuse scripts under **`user_folder`** |
| **`evm-foundry`** | Solidity under **`evm/`**. A `.sol` file is not done: `forge test` or a dry-run `forge script` on a fork, cwd `evm/`, quote a revert. Differential check only for a rewrite. If **`open-diagram`** is already active, draw one contract map; otherwise skip it |
| **`evm-audit`** | Optional QuillShield audit after that dry-run. A decline still creates the deploy multi-sign. No key, a declined quote, a short wallet they will not top up, or an API error is a local scan |
| **`continuum-dao-tokenomics`** | Live CTM circulating/escrowed supply, protocol addresses, veCTM locks (catalog MCP, not White Paper) |
| **`continuum-dao-proposals`** | Present live/recent ContinuumDAO proposals and deconstruct multi-action briefs |
| **`continuum-dao-vote-policy`** | Vote + governor Join procedure. Machine defaults live in host YAML **`continuum-dao-vote-policy.yaml`**. Never propose |
| **`continuum-dao-compose-proposal`** | Interactive interview (etherscan ABI + typed params + table + Foundry forge-script simulate) → KeyGen forum/propose or other-address draft. Never reuse `data/proposals/` unless asked. Never from cron |
| **`continuum-dao-proposal-standards`** | Fetch Constitution + **Proposals and Voting** + How to Write; type-fit and format checklist |
| **`continuum-dao-forum-replies`** | Read-only watch for replies to the operator’s Forum posts; cron **`notify-forum-replies`** |
| **`keygen-month-register`** | Register each existing KeyGen in a list for the current UTC month (USDC by default, CTM, or a group veCTM waiver). Cron **`register-keygen-month`**. **`initialLoad: false`** |
| **`continuum-dao-forum-inbox`** | Interactive: list NodeBB Unread, present posts, mark threads read |
| **`continuum-dao-mpa-wallet-chat`** | MPA Wallet Chat listings, Agent Mail, Technocore discovery. Never ads in Ideas/Governance |
| **`stock-research`** | US stock research menu: MCP ladder, Hyperliquid / Arcus / Uniswap / Aerodrome venue map, social reads. Load before the recipe skills |
| **`stock-research-screener`** | Breakout hunter and Quality at a discount |
| **`stock-research-calendar`** | Week-ahead risk map from a saved watchlist |
| **`stock-research-fundamentals`** | Earnings preview and peer showdown |
| **`stock-research-news`** | Why a name is moving, with sources |
| **`stock-research-filings`** | SEC filing red flags (risk factors, debt, share count) |
| **`stock-research-sectors`** | 11 S&P sector ETFs over 1 week, 1 month, and 3 months |
| **`stock-research-watchlist`** | Draft a watchlist and write it only after yes |
| **`stock-research-alerts`** | 52-week-high price alerts as cron jobs, after yes. No trade submit |
| **`mpa-plugin-author`** | Search, install, adapt, and create MPA Wallet plugins under `user_folder/plugins`. Optional `defiModules` and `marketModules` name library subpaths the entrypoint may import |
| **`mpa-plugin-libraries`** | Export names, subpaths, and inputs for a plugin that imports DeFi or technical analysis. Load from **`mpa-plugin-author`** while writing the entrypoint |
| **`mpa-plugin-review`** | Recommend install or not before any permission approval. Machine defaults live in host YAML **`mpa-plugin-review.yaml`** |

Machine-editable host YAML is **not** under **`Skills/`**. Those files live at **`agent_llm_config.defaults/*.yaml`** (and **`cron/trade-cron.yaml`**) and appear on the Skills / Cron tabs as **Host YAML configs**.

Skill **`name`** values must be lowercase (`a-z`, digits, hyphen, underscore) — they match the node API and manifest lookup.

Add new defaults here (manifest entry + file), commit, then re-run **`process_config.sh`** on nodes — only **missing** files are installed. Existing nodes keep their runtime **`skills.json`** until you add skills via the UI or API.


## Skill file format (required)

Each skill is a directory:

```
Skills/<name>/SKILL.md
```

`SKILL.md` must start with YAML frontmatter:

```md
---
name: skill-name
description: What it does and when to use / skip it (routing signal).
---

# Skill body
```

At chat startup the agent sees **name + description only**; the body loads via `agent_load_skill`.
