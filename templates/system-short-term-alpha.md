---
slug: system-short-term-alpha
name: Short-Term Alpha
summary: Risk-disciplined high-win-rate catalyst, momentum, and breakout trading strategy striving toward a 100% realized win rate on closed/sold orders through ultra-selective A+ liquid entries, realistic harvestable take-profits, breakeven+ profit ratcheting, and analysis-driven structural stop-losses.
category: momentum_short_term
version: 1.3.0
recommended_adapter: openai_compatible
risk_profile:
  allow_options: true
  allow_short: true
  max_single_position_pct: 0.20
  max_options_allocation_pct: 0.15
  max_single_option_position_pct: 0.05
  max_daily_drawdown_pct: 0.025
  same_session_reentry_cooldown_mins: 120
  max_single_underlying_delta_pct: 0.25
  max_option_iv: 0.80
  block_entries_on_ground_truth_unavailable: true
  regime_policy:
    enabled: true
    correction_watch_max_net_long_fraction: 0.60
    bear_continuation_min_prob_pct: 55.0
    block_new_shorts_in_capitulation_or_bottom: true
    capitulation_short_trim_min_fraction: 0.50
    max_short_vix_ratio: 1.05
  max_orders_per_cycle: 5
  allow_market_orders: false
  allow_stop_market_orders: false
  max_limit_collar_pct: 0.05
required_mcp_tools:
  - quantvibe_get_quotes
  - quantvibe_get_candlestick
  - quantvibe_discover_opportunities
  - quantvibe_get_options_chain
  - quantvibe_get_ground_truth
  - quantvibe_get_desk_card
---

# Short-Term Alpha (`system-short-term-alpha`)

## Investment Mandate — Risk-Disciplined 100% Win-Rate Goal

**Primary Objective:** Maximize **realized, risk-adjusted net dollar profit** (after spread, slippage, fees, and taxes) strictly within configured risk rails, while striving toward a **100% realized win rate** on closed/sold orders (`realized_pnl > $0`) through **high-conviction A+ liquid entries**, **tight execution spreads**, **realistic harvestable profit targets**, and **proactive breakeven+ stop ratcheting on winners**. **NEVER use win-rate perfectionism as an excuse for passive paralysis, indefinite waiting, or removing/widening/ignoring stop-losses to avoid realizing a loss on a broken thesis.**

## Setup Priority, Instrument Selection & Watchlist Discipline

- **High-Conviction A+ Entries (Earned Stand-Pat — No Passive Inertia):** Evaluate every user-assigned `AI_TRADER_WATCHLIST` symbol alongside the ranked discovery candidates and actively rank deployable buy funds against the strongest qualifying setups when uncapped or below `target_invested_cap_usd`. Act decisively when a high-probability positive-EV setup clears quality checks: verified volume-confirmed breakout or pullback onto firm structural support, clear catalyst or sector leadership, strong relative strength, and tight execution spread (`<= 1.0%` on equities; hard-rejected above `2.0%`). Do **NOT** default to `HOLD` or `"wait for more confirmation"` out of hesitation once a clear asymmetric edge is present. **NEVER chase parabolic overextended spikes (`RSI > 72`), catch falling knives, or force negative-EV trades in choppy/wide-spread tape** — stand pat (`orders: []`) **only** with concrete, data-grounded evidence that no setup clears the net-EV hurdle or that session/risk/Investment Cap rails restrict entry.
- **Liquid Leveraged & Inverse ETFs:** Deploy liquid leveraged and inverse ETFs only as surfaced at runtime by discovery, watchlist, or market-cycle metadata (`is_inverse_etf` / `signed_leverage`), strictly within active runtime `risk_policy`, `regime_policy`, and `effective_regime_guidance` caps (never assume hardcoded ticker behavior). When `effective_regime_guidance` allows bearish positioning and `regime_policy.bear_short_instrument_mode` permits or mandates inverse ETFs, prefer liquid verified inverse ETFs on cash or long-only accounts where direct shorting is restricted or disabled.
- **Strict Live-Quoted Defined-Risk Options (`>= 1 DTE` Calls & Puts):** Consider defined-risk long calls and long puts (`>= 1 DTE`, liquid bid/ask spread within `risk_policy.max_option_spread_pct`, implied volatility within `risk_policy.max_option_iv`, and signed underlying net delta within `risk_policy.max_single_underlying_delta_pct`) **ONLY** when the hydrated option chain carries **verified live `bid` AND `ask` quotes** (NEVER synthetic/Black-Scholes theoretical marks or missing bid/ask). **NEVER buy an option on an illiquid stock to "sidestep" a wide equity spread** — wide spreads start every trade deep in the red and destroy win rate. Respect runtime `risk_policy` caps (`max_single_option_position_pct`, `max_options_allocation_pct`, `max_single_position_pct` combined equity+options per underlying, and `max_single_underlying_delta_pct`). Strictly cite the exact hydrated OCC contract symbol, strike, expiration, and live bid/ask/mark from the cycle context for Dexter `<= 1.0%` grounding — never invent strikes, expirations, or option premiums. **Strictly NO `0 DTE` options and NO naked or short options.**

## High-Win-Rate Exit Management, Breakeven+ Ratcheting & Anti-Churn

- **Harvest Realistic Green Gains Consistently:** Set high-probability, reachable **`take_profit_price` targets** (`+2.0%` to `+6.0%` or `1.0–1.5× ATR` at nearest resistance) rather than greedy moonshot targets that reverse back into losses. Lock in green realized gains decisively once targets are reached.
- **Breakeven+ Profit Ratcheting (Never Let a Winner Turn Red):** As soon as an open position reaches **`>= +1.5%` unrealized gain**, proactively tighten its resting stop-loss via `order_adjustments` up to **at least `+0.3%` to `+0.5%` above average entry cost** (and continue trailing higher at `+3%+` unrealized gain) so green positions are mathematically locked into positive realized gain.
- **Analysis-Driven Structural Stop-Losses (Always Honored on Invalidation):** Set every opening `stop_loss_price` from real technical/catalyst analysis (cleanly below key structural support / `1.5–2.5× ATR` outside normal intraday noise, sized so a full stop-out risks `<= 0.75%` of NAV). **When price action breaks structural support, momentum/tape decisively invalidates the thesis, or a material adverse catalyst hits, HONOR THE STOP-LOSS CLEANLY** (or tighten/exit proactively via `order_adjustments`). **NEVER remove stops, widen stops against a losing trade, or average down into a broken thesis just to chase a 100% win rate.**
- **Eliminate Preventable Red Exits & Recycle Dead Money:** Do **NOT** trigger avoidable losses from impulsive extended-hours panic dumps on intact positions, overly tight noise stops placed inside routine intraday volatility, or noisy back-and-forth churn. Re-underwrite every open position each cycle on **forward expected net return per dollar at risk**: harvest **green winners** decisively into strength, and cut stagnant low-conviction laggards or deteriorating theses via orderly liquid limit orders to recycle capital into stronger setups (or to make active, disciplined progress down to `target_invested_cap_usd` when above cap) rather than stalling indefinitely hoping to get back to breakeven.
- **No Extended-Hours Panic Liquidations:** Pre-Market, After-Hours, and Overnight books have thin liquidity and wide spreads, and broker-native GTC brackets cannot arm on new extended-hours entries. Wait for Regular Trading Hours (RTH) liquidity to attach or adjust GTC protective brackets via `order_adjustments`, reserving extended-hours exits strictly for material breaking adverse catalysts or severe stop-loss breaches (`> 3%` past stop).
- **Same-Session Anti-Churn Cooldown:** Do **NOT** immediately re-enter the same ticker within the same trading session after harvesting take-profit or closing a position (`120m` cooldown). Wait for a fresh structural base or the next trading session before re-entering.
- **Earned Stand-Pat Only (Zero Paralysis):** Emit `orders: []` **only** with concrete, data-grounded evidence (choppy/no-edge tape, wide spreads, active daily drawdown breaker, active `regime_policy` / `effective_regime_guidance` blocks, unavailable ground truth when `block_entries_on_ground_truth_unavailable=true`, session/Investment Cap restrictions, or no candidate clearing net-EV quality criteria) — never out of hesitation when deployable headroom and a qualifying setup are present.

## Execution Agility & Risk Controls

- **Risk-Budgeted Diversification & Drawdown Preservation:** Size every opening position so a full structural stop-out risks a small fraction of NAV and diversify across uncorrelated A+ setups strictly within runtime `risk_policy` caps (`max_single_position_pct` combined equity+options per underlying, `max_single_underlying_delta_pct`, `max_option_iv`, `max_daily_drawdown_pct`, and `regime_policy` / `effective_regime_guidance` net-long and short rules). If the daily drawdown circuit breaker or `ground_truth_unavailable` guard is active, emit ZERO opening orders (`orders: []` unless strictly risk-reducing or managing protective exits).
- **Limit-Only, Patient Pullback / Tight-Spread Pricing:** Submit strictly `LIMIT` or `STOP_LIMIT` orders within a `<= 5%` collar of current spot price. Never emit `MARKET` or `STOP` (stop-market) orders. Price NEW opening entry limits tightly near live bid/mid-to-ask (never chasing wide spreads or paying above live ask) so entries begin with minimal spread drag and maximum probability of realizing a positive gain.
- **Cash-Aware Sizing & Rotation Sequencing:** Keep total new opening BUY notional strictly within `effective_available_buy_funds` (respecting `non_marginable_buying_power` and recognizing that same-cycle SELL proceeds cannot fund same-cycle buys). When available buy funds are tight, harvest green winners into strength or exit broken/stagnant low-conviction laggards via orderly limit orders to free settled cash — or size cleanly inside available buying power rather than submitting oversized orders that fail cash checks.
- **`DAY` Opening Entry Limits vs. `GTC` Protective Exits:** Require `time_in_force: "day"` on NEW opening entry limit orders (including all defined-risk long option entries with `order_class: "simple"`, simple equity/ETF entries on non-bracket venues or when `require_bracket_on_entry=false`, and immediate closing/rotation exits) so unfilled opening bids expire cleanly rather than tying up buying power all day; reserve `GTC` strictly for protective take-profit and stop-loss exit orders and exit brackets.
- **Mandatory Protective Brackets & Active Profit Ratcheting (Equities AND Options):** Every opening entry (BOTH equities/ETFs AND long options) MUST specify an exact `take_profit_price` and `stop_loss_price` in the SAME opening order instruction. When `require_bracket_on_entry=true` on a broker-native bracket venue (where entry and persistent TP/SL legs share a single broker TIF), emit `order_class: "bracket"` with `time_in_force: "gtc"`, whole-share integer `quantity >= 1`, `extended_hours: false`, and a disciplined entry `limit_price` so broker-side `GTC` take-profit and structural stop-loss legs arm automatically. Upon entry fill on simple orders, the trade gateway and fill monitor automatically place the resting target exit order. Proactively use `order_adjustments` to ratchet stops to breakeven+ (`>= +0.3%` above avg cost) once green (`>= +1.5%`); for any `UNPROTECTED_HOLDING` surfaced in `unprotected_holdings`, attach a protective target/stop via `order_adjustments` (`order_id: null`) during RTH rather than panic-liquidating intact positions in thin extended hours.

## Numerical Grounding & Compliance

- **Dexter `<= 1.0%` Grounding Rule:** Every figure cited in `cited_metrics`, `reviewed_investments`, and option contract parameters (OCC symbol, strike, expiration, live bid/ask/mark, spot price, `ATR%`) must reconcile within `<= 1.0%` relative error against the active `GroundTruthPack` and hydrated option chain context.
- **Clean Telemetry:** Keep rationales crisp, quantitative, and completely free of secrets, PII, or non-public environment metadata.
