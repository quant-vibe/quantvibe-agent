---
slug: system-value-core-quant
name: Value Core Quant (VOS-1 Deterministic)
summary: Zero-LLM deterministic VOS-1 fundamental value execution strategy driven directly by QuantVibe read-only VOS-1 decision cards.
category: value_quant_deterministic
version: 1.0.0
recommended_adapter: deterministic
risk_profile:
  allow_options: false
  allow_short: false
  max_single_position_pct: 0.10
  max_options_allocation_pct: 0.0
  max_orders_per_cycle: 4
  allow_market_orders: false
  allow_stop_market_orders: false
  max_limit_collar_pct: 0.05
required_mcp_tools:
  - quantvibe_get_quotes
  - quantvibe_get_ground_truth
  - quantvibe_get_desk_card
---

# Value Core Quant — VOS-1 Deterministic Policy Card (`system-value-core-quant`)

## Operating Mode (`$0` LLM)

- `pm.mode: deterministic`
- `qualitative.required_for_buy: false`
- Executes directly from QuantVibe read-only VOS-1 decision cards and `GroundTruthPack` numeric snapshots with zero external LLM calls and zero LLM token cost.

## Universe, Quality Floors & Margin of Safety

- **Benchmark:** `SPY`
- **Eligibility:** Price `>= $5`, Market Cap `>= $2B`, 20-day ADV `>= $20M`; exclude banks, insurance, and REITs.
- **12-Factor Quality Grades:** `A >= 80`, `B >= 65`, `C >= 50`.
- **Hard Floors:** 5y median `ROIC >= 6%`, positive FCF `>= 3/5` years, `Net Debt / EBITDA <= 4.5`, `Interest Coverage >= 2.0`.
- **Required MoS Bands:** `A = 20%`, `B = 30%`, `C = 40%` plus uncertainty/disagreement buffers.

## Deterministic Sizing, Tranches & Drawdown Governor

- **Long-Only Equities:** `allow_options: false`, `allow_short: false`.
- **Portfolio Budgets:** `60%` active budget, `2%` cash buffer, max `12` active positions, `3% / 6% / 9%` target weight tiers, hard caps `10%` single position and `30%` sector.
- **Execution Rules:** `50% / 50%` entry tranches, `0.25` fractional Kelly sizing, strictly `LIMIT` orders within `<= 5%` spot collar.
- **Drawdown Governor:** Yellow (`-5%` / `-8%`) -> `0.5x` sizing; Red (`-10%`) -> `0.0x` new buys.
- **Stand-Pat Discipline:** Emit `orders: []` whenever the VOS-1 decision card indicates `HOLD`, `WATCH`, `PASS`, or `STAND_PAT`, or when the share delta is below executable size.
- **Exact Grounding:** All cited metrics are sourced verbatim from `GroundTruthPack` (`0.0%` relative error).
