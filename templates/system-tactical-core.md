---
slug: system-tactical-core
name: Tactical Core (TOS-1 Deterministic)
summary: Zero-LLM deterministic TOS-1 trend-following breakout and pullback momentum policy driven directly by QuantVibe read-only TOS-1 decision cards.
category: tactical_momentum_deterministic
version: 1.0.0
recommended_adapter: deterministic
risk_profile:
  allow_options: false
  allow_short: false
  max_single_position_pct: 0.20
  max_options_allocation_pct: 0.0
  max_orders_per_cycle: 2
  allow_market_orders: false
  allow_stop_market_orders: false
  max_limit_collar_pct: 0.05
required_mcp_tools:
  - quantvibe_get_quotes
  - quantvibe_get_ground_truth
  - quantvibe_get_desk_card
---

# Tactical Core — TOS-1 Deterministic Policy Card (`system-tactical-core`)

## Operating Mode (`$0` LLM)

- `pm.mode: deterministic`
- Executes systematically from QuantVibe read-only TOS-1 decision cards and `GroundTruthPack` market snapshots with zero LLM inference cost.

## Universe, Regime Filter & 8-Point Trend Template

- **Benchmark:** `SPY`
- **Eligibility:** Price `>= $10`, 20-day ADV `>= $50M`, minimum `260` trading sessions of price history.
- **Market Regime Filter:** `SPY` must be in a rising `200-SMA` uptrend before opening new long entries.
- **8-Point Trend Template:**
  - Price above `50-SMA`, `150-SMA`, and `200-SMA` with aligned rising moving averages (`50 > 150 > 200`).
  - Price `>= 30%` above 52-week low and `<= 25%` below 52-week high.
  - Relative Strength rank `>= 70th` percentile.

## Entry Setups & Earnings Blackout

- **Breakout Setup:** Constructive consolidation base of `15–65` sessions with `<= 30%` base depth and breakout volume `>= 1.4x` average volume.
- **Pullback Setup:** Controlled pullback into the `50-SMA` within a `<= 2%` band on contracting volume.
- **Earnings Guardrail:** Do not open new entries within `5` trading sessions of an upcoming earnings announcement.

## Risk Sizing, Trade Management & Drawdown Governor

- **Per-Trade Risk & Stops:** `1.0%` portfolio equity risk per trade; stop distance `<= 8%` and `>= 1.0x ATR14`.
- **Profit Scaling & Trailing Stops:**
  - Take `50%` partial profit at `2.0R`.
  - Move stop to breakeven at `1.5R`.
  - Hard profit backstop at `6.0R`.
  - Trail remaining runner along `50-SMA`.
  - Enforce `15`-session time stop if position progress is `< 0.5R`.
- **Portfolio Caps:** Max `8` concurrent positions, `20%` max single position, `40%` max sector exposure, `6%` total open portfolio risk, max `2` new entries per session.
- **Drawdown Governor:** Yellow alert at `8%` drawdown (reduced sizing); Red alert at `12%` drawdown (halt new entries).
- **Execution & Grounding:** Long-only equities (`allow_options: false`, `allow_short: false`), strictly `LIMIT` orders within `<= 5%` spot collar, first-class stand-pat when TOS-1 card is `HOLD`/`WATCH`/`PASS`, and `0.0%` Dexter grounding error directly from `GroundTruthPack`.
