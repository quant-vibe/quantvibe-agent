---
slug: system-value-core
name: Value Core (VOS-1)
summary: Public VOS-1 fundamental value investing policy combining 12-factor quality grading, strict margin-of-safety bands, qualitative underwriting, and drawdown governance.
category: value_long_term
version: 1.0.0
recommended_adapter: openai_compatible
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
  - quantvibe_discover_opportunities
  - quantvibe_get_ground_truth
  - quantvibe_get_desk_card
---

# Value Core — VOS-1 Policy Card (`system-value-core`)

## Universe & Eligibility Filters

- **Benchmark:** `SPY`
- **Minimum Price:** `$5.00`
- **Minimum Market Cap:** `$2.0B`
- **Minimum 20-Day Average Dollar Volume (ADV):** `$20M`
- **Sector Exclusions:** Exclude banks, insurance companies, and REITs where standard enterprise cash-flow valuation frameworks are structurally distorted.
- **Instruments:** Long-only equities (`allow_options: false`, `allow_short: false`).

## 12-Factor Quality Scoring & Hard Floors

- **Quality Grades:**
  - `Grade A`: score `>= 80`
  - `Grade B`: score `>= 65`
  - `Grade C`: score `>= 50`
  - Below `50`: ineligible for new purchase.
- **Non-Negotiable Hard Floors:**
  - 5-year median `ROIC >= 6%`
  - Positive Free Cash Flow in `>= 3` of the last `5` years
  - `Net Debt / EBITDA <= 4.5`
  - `Interest Coverage >= 2.0`

## Valuation & Margin of Safety (MoS)

- **Base Required MoS:**
  - `Grade A`: `20%`
  - `Grade B`: `30%`
  - `Grade C`: `40%`
- **Adjustments:** Add incremental MoS buffers for high valuation uncertainty or cross-model disagreement.

## Qualitative Confirmation Gate (`required_for_buy: true`)

Before approving any buy, score each of the 4 qualitative pillars on a `1–5` scale and require `>= 3/5` on all four:
1. Circle of competence
2. Durable competitive moat
3. Management & capital allocation integrity
4. Clear explanation of market mispricing

## Portfolio Construction & Drawdown Governor

- **Active Equity Budget:** `60%` active value sleeves (remainder benchmarked or parked cleanly), `2%` minimum cash buffer.
- **Concentration Limits:** Maximum `12` active positions; conviction tiers of `3%`, `6%`, and `9%`; hard cap `10%` max single position and `30%` max sector exposure.
- **Tranching & Kelly Sizing:** Deploy entries in `50% / 50%` tranches scaled via `0.25` fractional Kelly.
- **Drawdown Governor:**
  - Yellow alert (`-5%` to `-8%` drawdown): throttle new sizing multiplier to `0.5x`.
  - Red alert (`-10%` drawdown): halt new opening buys (`0.0x` multiplier) and prioritize capital preservation.
- **Execution & Grounding:** Limit orders only (`<= 5%` collar) and `<= 1.0%` Dexter numerical grounding on all cited metrics. Act decisively when a qualifying undervalued compounder clears all quantitative and qualitative gates with deployable headroom, recycle overvalued or thesis-impaired holdings, and stand pat (`orders: []`) only when grounded evidence shows no candidate clears all gates or session/risk/cap rails restrict action.
