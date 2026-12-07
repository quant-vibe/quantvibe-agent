# QuantVibe Local Agent Skill (`SKILL.md`)

Use this skill whenever an AI agent, Codex CLI session, or external local trading workflow connects to `quant-agent` for market research, grounded portfolio analysis, and local zero-custody trade execution.

## Architecture & Security Boundary

- **Zero Custody / Zero Broker Egress:** Broker credentials (`ALPACA_API_KEY`, `ALPACA_SECRET_KEY`) reside exclusively inside `quantvibe-trade-gateway` (or local broker configuration). They are never sent to QuantVibe APIs, never exposed to MCP tools, never passed to `agent-codex` / `agent-acp` sidecar containers, and never inherited by spawned CLI subprocesses.
- **Strictly Read-Only MCP Bridge:** `quant-agent mcp-serve` speaks JSON-RPC 2.0 over stdio and exposes **only 7 read-only research tools**. Zero order placement, account mutation, or credential tools exist on the MCP surface.
- **`agent-swarm` Protobuf Sidecars (`agent_swarm` / `agent_codex` / `agent_acp`):** `quant-agent` can optionally orchestrate isolated `agent-codex` (`:7778`) and `agent-acp` (`:7777`) sidecar containers over `application/x-protobuf` (`/agent_swarm.v1.AgentSwarmService/SubmitTask`, `GetTask`, `CloseSession`, `GetPoolStatus`), enforcing SSRF endpoint guards, DLP prompt checks, and `build_sanitized_child_env` scrubbing.
- **Mandatory Cloud Telemetry & `402` Handling:** QuantVibe Cloud subscribers (`QUANTVIBE_API_KEY` without `local_only`) must upload complete account return, NAV, cash, buying power, positions, fills, and run telemetry (`--no-telemetry` / `push_telemetry: false` fail closed outside `--dry-run`). Missing optional Intel packs return HTTP `402` (`intel_subscription_required`) cleanly with `pack_id` and `/account?tab=subscriptions` upgrade instructions.
- **Deterministic Local Risk Gate:** Every proposed order passes through an exact `i128`-scaled fixed-point (`10^-9`) pre-trade risk gate before any local broker submission.

## Connecting to `quant-agent mcp-serve`

Launch the local read-only MCP bridge over stdio:

```bash
quant-agent mcp-serve --config ./agent_config.txtpb
```

### Available Read-Only MCP Tools

| Tool | Purpose | Required Args |
|---|---|---|
| `quantvibe_get_quotes` | Fetch latest quotes for symbols | `symbols: string[]` |
| `quantvibe_get_candlestick` | Fetch OHLCV candlestick history | `symbol: string` (opt: `interval`, `period`) |
| `quantvibe_discover_opportunities` | Fetch ranked market opportunities | *(none)* |
| `quantvibe_get_options_chain` | Fetch options chain quotes & expirations | `symbol: string` (opt: `expiration`) |
| `quantvibe_get_ground_truth` | Fetch signed `GroundTruthPack` numeric snapshot | `symbol: string` |
| `quantvibe_get_desk_card` | Fetch VOS-1 / TOS-1 deterministic desk card | `symbol: string` |
| `quantvibe_get_template` | Fetch strategy template card by slug | `slug: string` |

## Mandatory Decision & Output Rules

1. **Dexter `<= 1.0%` Numerical Grounding:**
   - Call `quantvibe_get_ground_truth` before citing prices, valuation ratios, ROIC, FCF, margin of safety, or momentum statistics.
   - Populate `cited_metrics` with exact numeric figures sourced from `GroundTruthPack`. Any matched metric deviating by `> 1.0%` relative error fails local grounding and blocks order execution.
2. **Limit-Only Execution Discipline:**
   - Emit strictly `LIMIT` or `STOP_LIMIT` orders within the configured spot collar (default `<= 5%`).
   - `MARKET` and `STOP` (stop-market) orders are rejected by default.
   - Options orders require `allow_options: true`, valid `CALL`/`PUT`, positive `strike`, and `expiration` (`>= 1 DTE`).
3. **First-Class Stand-Pat Discipline:**
   - When current holdings, cash buffers, or risk/reward setups are already optimal, emit `"orders": []` with a concise rationale rather than forcing low-edge turnover.
4. **DLP & Telemetry Hygiene:**
   - Never include API keys, bearer tokens, email addresses, private IPs (`10.x`, `172.16-31.x`, `192.168.x`, `127.x`), or `.svc.cluster.local` hostnames in rationales, `run_analysis`, or custom strategy templates.
   - Local pre-flight DLP scanning blocks outbound telemetry and `template publish` before any bytes leave the host.

## External Local Agent Workflow (`mcp_external`)

When `adapter: "mcp_external"` is configured, `quant-agent` binds strictly to loopback (`127.0.0.1:8787` by default) and exposes:

- `GET /health` — liveness check
- `GET /context` — read-only `CycleContext` JSON (zero broker credentials)
- `POST /decision` — submit structured JSON `{ "orders": [...], "run_analysis": {...}, "cited_metrics": {...}, "ground_truth_snapshot_id": "..." }`

Alternatively, point `QUANT_AGENT_DECISION_FILE=/path/to/decision.json` for batch/file-driven external workflows.
