use crate::broker::alpaca::parse_occ_option_symbol_full;
use crate::broker::{AssetSpec, DailyOrderStats, LiveQuote, MarketClock, OpenOrder};
use crate::config::RiskOverrides;
use crate::decimal::{DecimalError, FixedDecimal};
use crate::permission::{
    infer_us_market_session_with_mode, resolve_effective_schedule_mode, MarketSession, ScheduleMode,
};
use crate::regime_policy::{
    evaluate_regime_guidance, is_inverse_etf_instrument, BearShortInstrumentMode,
    EffectiveRegimeGuidance, MarketCycleSnapshot, RegimePolicy,
};
use crate::symbols::{canonicalize_symbol, symbols_equal, to_dash_alias};
use crate::templates::TemplateRiskProfile;
use crate::wire::{GroundTruthPackProto, HydratedOptionContract};
use chrono::{DateTime, NaiveDate, Utc};
use chrono_tz::America::New_York;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const OPTION_CONTRACT_MULTIPLIER: i64 = 100;
const FINRA_PDT_MIN_EQUITY_USD: i64 = 25_000;
const DEFAULT_MAX_DAILY_DRAWDOWN_PCT: &str = "0.05";
const DEFAULT_MAX_ORDERS_PER_DAY: usize = 50;
const DEFAULT_MAX_QUOTE_AGE_SECONDS: u64 = 300;
const DEFAULT_MAX_QUOTE_SPREAD_PCT: &str = "0.05";
const DEFAULT_MAX_OPTION_SPREAD_PCT: &str = "0.10";
const MAX_STOP_LIMIT_BUFFER_EQUITY_PCT: &str = "0.03";
const MAX_STOP_LIMIT_BUFFER_OPTION_PCT: &str = "0.10";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "UPPERCASE")]
pub enum AssetType {
    #[default]
    Equity,
    Etf,
    Option,
}

impl AssetType {
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::Equity => "EQUITY",
            Self::Etf => "ETF",
            Self::Option => "OPTION",
        }
    }

    pub fn contract_multiplier(self) -> FixedDecimal {
        match self {
            Self::Option => {
                FixedDecimal::from_i64(OPTION_CONTRACT_MULTIPLIER).expect("100 fits in FixedDecimal")
            }
            Self::Equity | Self::Etf => FixedDecimal::ONE,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum OrderSide {
    Buy,
    Sell,
}

impl OrderSide {
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::Buy => "BUY",
            Self::Sell => "SELL",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PositionIntentKind {
    BuyToOpen,
    BuyToClose,
    SellToOpen,
    SellToClose,
}

impl PositionIntentKind {
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::BuyToOpen => "BUY_TO_OPEN",
            Self::BuyToClose => "BUY_TO_CLOSE",
            Self::SellToOpen => "SELL_TO_OPEN",
            Self::SellToClose => "SELL_TO_CLOSE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OrderType {
    Limit,
    StopLimit,
    Market,
    Stop,
}

impl OrderType {
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::Limit => "LIMIT",
            Self::StopLimit => "STOP_LIMIT",
            Self::Market => "MARKET",
            Self::Stop => "STOP",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OrderClass {
    #[default]
    #[serde(alias = "SIMPLE")]
    Simple,
    #[serde(alias = "BRACKET")]
    Bracket,
    #[serde(alias = "OCO")]
    Oco,
    #[serde(alias = "OTO")]
    Oto,
}

impl OrderClass {
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Bracket => "bracket",
            Self::Oco => "oco",
            Self::Oto => "oto",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "simple" => Some(Self::Simple),
            "bracket" => Some(Self::Bracket),
            "oco" => Some(Self::Oco),
            "oto" => Some(Self::Oto),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PositionSnapshot {
    pub symbol: String,
    pub asset_type: AssetType,
    pub quantity: FixedDecimal,
    pub avg_cost: FixedDecimal,
    pub mark_price: FixedDecimal,
    pub market_value: FixedDecimal,
    pub unrealized_pnl: FixedDecimal,
    pub option_type: Option<String>,
    pub strike: Option<FixedDecimal>,
    pub expiration: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSnapshot {
    pub as_of_utc: String,
    pub equity_nav: FixedDecimal,
    pub cash: FixedDecimal,
    pub buying_power: FixedDecimal,
    pub realized_pnl: FixedDecimal,
    pub unrealized_pnl: FixedDecimal,
    pub roi_pct: FixedDecimal,
    pub drawdown_pct: FixedDecimal,
    pub positions: Vec<PositionSnapshot>,

    // --- Extended /v2/account health & margin/PDT fields ---
    #[serde(default)]
    pub account_number: Option<String>,
    #[serde(default = "default_active_status")]
    pub account_status: String,
    #[serde(default)]
    pub last_equity: FixedDecimal,
    #[serde(default)]
    pub non_marginable_buying_power: Option<FixedDecimal>,
    #[serde(default)]
    pub trading_blocked: bool,
    #[serde(default)]
    pub account_blocked: bool,
    #[serde(default)]
    pub transfers_blocked: bool,
    #[serde(default)]
    pub trade_suspended_by_user: bool,
    #[serde(default = "default_true")]
    pub shorting_enabled: bool,
    #[serde(default)]
    pub pattern_day_trader: bool,
    #[serde(default)]
    pub daytrade_count: u32,
    #[serde(default)]
    pub options_trading_level: Option<u8>,
    #[serde(default)]
    pub multiplier: Option<FixedDecimal>,
    #[serde(default = "default_usd")]
    pub currency: String,
}

fn default_active_status() -> String {
    "ACTIVE".to_string()
}

fn default_true() -> bool {
    true
}

fn default_usd() -> String {
    "USD".to_string()
}

impl Default for AccountSnapshot {
    fn default() -> Self {
        Self {
            as_of_utc: String::new(),
            equity_nav: FixedDecimal::ZERO,
            cash: FixedDecimal::ZERO,
            buying_power: FixedDecimal::ZERO,
            realized_pnl: FixedDecimal::ZERO,
            unrealized_pnl: FixedDecimal::ZERO,
            roi_pct: FixedDecimal::ZERO,
            drawdown_pct: FixedDecimal::ZERO,
            positions: Vec::new(),
            account_number: None,
            account_status: default_active_status(),
            last_equity: FixedDecimal::ZERO,
            non_marginable_buying_power: None,
            trading_blocked: false,
            account_blocked: false,
            transfers_blocked: false,
            trade_suspended_by_user: false,
            shorting_enabled: true,
            pattern_day_trader: false,
            daytrade_count: 0,
            options_trading_level: None,
            multiplier: None,
            currency: default_usd(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderIntent {
    pub client_order_id: String,
    pub symbol: String,
    pub asset_type: AssetType,
    pub side: OrderSide,
    pub order_type: OrderType,
    pub quantity: FixedDecimal,
    pub limit_price: Option<FixedDecimal>,
    pub stop_price: Option<FixedDecimal>,
    pub option_type: Option<String>,
    pub strike: Option<FixedDecimal>,
    pub expiration: Option<String>,
    #[serde(default)]
    pub position_intent: Option<PositionIntentKind>,
    #[serde(default)]
    pub extended_hours: bool,
    #[serde(default)]
    pub time_in_force: Option<String>,
    /// Optional broker-native order class (`Bracket` required on opening equity entries by default).
    #[serde(default)]
    pub order_class: Option<OrderClass>,
    /// Attached broker-native take-profit limit price (required for `OrderClass::Bracket`).
    #[serde(default)]
    pub take_profit_price: Option<FixedDecimal>,
    /// Attached broker-native stop-loss trigger price (required for `OrderClass::Bracket`).
    #[serde(default)]
    pub stop_loss_price: Option<FixedDecimal>,
    /// Optional broker-native stop-loss limit price (omitting uses a gap-safe stop leg).
    #[serde(default)]
    pub stop_loss_limit_price: Option<FixedDecimal>,
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskPolicy {
    pub max_single_position_pct: FixedDecimal,
    pub max_options_allocation_pct: FixedDecimal,
    /// Optional per-option-contract NAV allocation cap (e.g. `0.05` = 5% of NAV per single option
    /// contract). Prevents a single high-IV option from dominating daily drawdown risk.
    #[serde(default)]
    pub max_single_option_position_pct: Option<FixedDecimal>,
    pub max_orders_per_cycle: usize,
    pub allow_market_orders: bool,
    pub allow_stop_market_orders: bool,
    pub allow_options: bool,
    pub allow_short: bool,
    pub allow_short_options: bool,
    pub allow_margin: bool,
    pub max_gross_leverage: FixedDecimal,
    pub max_limit_collar_pct: FixedDecimal,
    pub max_order_notional_usd: Option<FixedDecimal>,
    pub max_daily_drawdown_pct: FixedDecimal,
    /// Optional absolute USD daily loss limit (e.g. clamped from `quantvibe-trade-gateway`'s
    /// `max_daily_loss` preference). Halts opening orders whenever `last_equity - equity_nav >= cap`.
    #[serde(default)]
    pub max_daily_loss_usd: Option<FixedDecimal>,
    pub max_orders_per_day: usize,
    pub max_daily_gross_notional_usd: Option<FixedDecimal>,
    pub allow_extended_hours: bool,
    pub allow_off_hours_paper_orders: bool,
    pub enforce_pdt_guard: bool,
    pub max_quote_age_seconds: u64,
    pub max_quote_spread_pct: FixedDecimal,
    /// Maximum live bid-ask spread ratio permitted on opening option orders (default `0.10` = 10%).
    #[serde(default = "default_max_option_spread_pct")]
    pub max_option_spread_pct: FixedDecimal,
    /// Optional deterministic same-session anti-churn re-entry cooldown in minutes after closing
    /// a position (profit-take or stop-out) on the same US Eastern trading session.
    #[serde(default)]
    pub same_session_reentry_cooldown_mins: Option<u64>,
    /// Mandatory atomic broker-native GTC bracket protection (TP + SL) on opening equity entries
    /// (default `true` so positions self-exit even if the AI agent crashes).
    #[serde(default = "default_true")]
    pub require_bracket_on_entry: bool,
    /// Automatically place resting exit orders (target limit / OCO / protective stop) immediately
    /// when opening equity or option orders fill (via signed fill callback & 60s background monitor).
    #[serde(default = "default_true")]
    pub auto_place_exit_orders: bool,
    /// Advisory IRS 30-day wash-sale realized-loss guideline mode (`warn` default | `off`; legacy `block` treated as `warn`).
    #[serde(default)]
    pub wash_sale_policy: crate::wash_sale::WashSalePolicy,
    /// Optional permanent hard USD ceiling on total deployed capital (`None` = uncapped).
    /// Never scales upward with realized gains, unrealized gains, or NAV growth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_invested_cap_usd: Option<FixedDecimal>,
    /// Separate opt-in toggle to actively exit excess exposure down to `target_invested_cap_usd`.
    /// Defaults to `false` (no forced liquidation; seek opportune/proper exits only).
    #[serde(default)]
    pub force_exit_to_target: bool,
    /// Optional passive invested-capital ceiling synced from `quantvibe-trade-gateway`.
    /// Clamps ONLY remaining investable headroom / buy-funds summary without ever overwriting or
    /// lowering `target_invested_cap_usd` used for opt-in `force_exit_to_target`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_target_invested_cap_usd: Option<FixedDecimal>,
    /// Optional signed net-delta exposure cap per single underlying as a fraction of NAV (`(0, 3]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_single_underlying_delta_pct: Option<FixedDecimal>,
    /// Optional implied volatility ceiling on opening option orders (`> 0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_option_iv: Option<FixedDecimal>,
    /// Optional explicit toggle for blocking opening entries when platform ground truth is unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_entries_on_ground_truth_unavailable: Option<bool>,
    /// Market-cycle regime guardrails.
    #[serde(default)]
    pub regime_policy: RegimePolicy,
}

fn default_max_option_spread_pct() -> FixedDecimal {
    FixedDecimal::from_str_exact(DEFAULT_MAX_OPTION_SPREAD_PCT).unwrap()
}

impl Default for RiskPolicy {
    fn default() -> Self {
        Self {
            max_single_position_pct: FixedDecimal::from_str_exact("0.10").unwrap(),
            max_options_allocation_pct: FixedDecimal::ZERO,
            max_single_option_position_pct: None,
            max_orders_per_cycle: 4,
            allow_market_orders: false,
            allow_stop_market_orders: false,
            allow_options: false,
            allow_short: false,
            allow_short_options: false,
            allow_margin: false,
            max_gross_leverage: FixedDecimal::ONE,
            max_limit_collar_pct: FixedDecimal::from_str_exact("0.05").unwrap(),
            max_order_notional_usd: None,
            max_daily_drawdown_pct: FixedDecimal::from_str_exact(DEFAULT_MAX_DAILY_DRAWDOWN_PCT)
                .unwrap(),
            max_daily_loss_usd: None,
            max_orders_per_day: DEFAULT_MAX_ORDERS_PER_DAY,
            max_daily_gross_notional_usd: None,
            allow_extended_hours: true,
            allow_off_hours_paper_orders: false,
            enforce_pdt_guard: true,
            max_quote_age_seconds: DEFAULT_MAX_QUOTE_AGE_SECONDS,
            max_quote_spread_pct: FixedDecimal::from_str_exact(DEFAULT_MAX_QUOTE_SPREAD_PCT)
                .unwrap(),
            max_option_spread_pct: default_max_option_spread_pct(),
            same_session_reentry_cooldown_mins: None,
            require_bracket_on_entry: true,
            auto_place_exit_orders: true,
            wash_sale_policy: crate::wash_sale::WashSalePolicy::Warn,
            target_invested_cap_usd: None,
            force_exit_to_target: false,
            gateway_target_invested_cap_usd: None,
            max_single_underlying_delta_pct: None,
            max_option_iv: None,
            block_entries_on_ground_truth_unavailable: None,
            regime_policy: RegimePolicy::default(),
        }
    }
}

impl RiskPolicy {
    #[cfg(test)]
    pub fn from_template_and_overrides(
        tpl: &TemplateRiskProfile,
        ov: &RiskOverrides,
    ) -> Result<Self, DecimalError> {
        Self::from_template_and_overrides_with_env(tpl, ov, false)
    }

    pub fn from_template_and_overrides_with_env(
        tpl: &TemplateRiskProfile,
        ov: &RiskOverrides,
        is_live: bool,
    ) -> Result<Self, DecimalError> {
        let max_single = ov
            .max_single_position_pct
            .unwrap_or(tpl.max_single_position_pct);
        let max_opt = ov
            .max_options_allocation_pct
            .unwrap_or(tpl.max_options_allocation_pct);
        let max_single_opt = ov
            .max_single_option_position_pct
            .or(tpl.max_single_option_position_pct)
            .map(FixedDecimal::from_f64_checked)
            .transpose()?;
        let max_collar = ov.max_limit_collar_pct.unwrap_or(tpl.max_limit_collar_pct);
        let allow_margin = ov.allow_margin.unwrap_or(false);
        let default_lev = if allow_margin { 2.0 } else { 1.0 };
        let max_gross_leverage =
            FixedDecimal::from_f64_checked(ov.max_gross_leverage.unwrap_or(default_lev))?;
        let max_order_notional_usd = ov
            .max_order_notional_usd
            .map(FixedDecimal::from_f64_checked)
            .transpose()?;
        let target_invested_cap_usd = ov
            .target_invested_cap_usd
            .map(FixedDecimal::from_f64_checked)
            .transpose()?;
        let force_exit_to_target =
            target_invested_cap_usd.is_some() && ov.force_exit_to_target.unwrap_or(false);
        let max_daily_drawdown_pct = match ov.max_daily_drawdown_pct.or(tpl.max_daily_drawdown_pct) {
            Some(v) => FixedDecimal::from_f64_checked(v)?,
            None => FixedDecimal::from_str_exact(DEFAULT_MAX_DAILY_DRAWDOWN_PCT)?,
        };
        let max_daily_gross_notional_usd = ov
            .max_daily_gross_notional_usd
            .map(FixedDecimal::from_f64_checked)
            .transpose()?;
        let max_quote_spread_pct = match ov.max_quote_spread_pct {
            Some(v) => FixedDecimal::from_f64_checked(v)?,
            None => FixedDecimal::from_str_exact(DEFAULT_MAX_QUOTE_SPREAD_PCT)?,
        };
        let max_option_spread_pct = match ov.max_option_spread_pct {
            Some(v) => FixedDecimal::from_f64_checked(v)?,
            None => default_max_option_spread_pct(),
        };
        let same_session_reentry_cooldown_mins = ov
            .same_session_reentry_cooldown_mins
            .or(tpl.same_session_reentry_cooldown_mins);
        let max_single_underlying_delta_pct = ov
            .max_single_underlying_delta_pct
            .or(tpl.max_single_underlying_delta_pct)
            .map(FixedDecimal::from_f64_checked)
            .transpose()?;
        let max_option_iv = ov
            .max_option_iv
            .or(tpl.max_option_iv)
            .map(FixedDecimal::from_f64_checked)
            .transpose()?;
        let block_entries_on_ground_truth_unavailable = ov
            .block_entries_on_ground_truth_unavailable
            .or(tpl.block_entries_on_ground_truth_unavailable);
        let mut regime_policy = RegimePolicy::defaults_for_env(is_live);
        regime_policy.enabled = false;
        if let Some(ref tpl_rp) = tpl.regime_policy {
            regime_policy.apply_overrides(tpl_rp);
        }
        if let Some(ref ov_rp) = ov.regime_policy {
            regime_policy.apply_overrides(ov_rp);
        }

        Ok(Self {
            max_single_position_pct: FixedDecimal::from_f64_checked(max_single)?,
            max_options_allocation_pct: FixedDecimal::from_f64_checked(max_opt)?,
            max_single_option_position_pct: max_single_opt,
            max_orders_per_cycle: ov.max_orders_per_cycle.unwrap_or(tpl.max_orders_per_cycle),
            allow_market_orders: ov.allow_market_orders.unwrap_or(tpl.allow_market_orders),
            allow_stop_market_orders: ov
                .allow_stop_market_orders
                .unwrap_or(tpl.allow_stop_market_orders),
            allow_options: ov.allow_options.unwrap_or(tpl.allow_options),
            allow_short: ov.allow_short.unwrap_or(tpl.allow_short),
            allow_short_options: ov.allow_short_options.unwrap_or(false),
            allow_margin,
            max_gross_leverage,
            max_limit_collar_pct: FixedDecimal::from_f64_checked(max_collar)?,
            max_order_notional_usd,
            max_daily_drawdown_pct,
            max_daily_loss_usd: None,
            max_orders_per_day: ov.max_orders_per_day.unwrap_or(DEFAULT_MAX_ORDERS_PER_DAY),
            max_daily_gross_notional_usd,
            allow_extended_hours: ov.allow_extended_hours.unwrap_or(tpl.allow_extended_hours),
            allow_off_hours_paper_orders: ov.allow_off_hours_paper_orders.unwrap_or(false),
            enforce_pdt_guard: ov.enforce_pdt_guard.unwrap_or(true),
            max_quote_age_seconds: ov
                .max_quote_age_seconds
                .unwrap_or(DEFAULT_MAX_QUOTE_AGE_SECONDS),
            max_quote_spread_pct,
            max_option_spread_pct,
            same_session_reentry_cooldown_mins,
            require_bracket_on_entry: ov
                .require_bracket_on_entry
                .unwrap_or(tpl.require_bracket_on_entry),
            auto_place_exit_orders: ov
                .auto_place_exit_orders
                .unwrap_or(tpl.auto_place_exit_orders),
            wash_sale_policy: ov.wash_sale_policy.unwrap_or(tpl.wash_sale_policy),
            target_invested_cap_usd,
            force_exit_to_target,
            gateway_target_invested_cap_usd: None,
            max_single_underlying_delta_pct,
            max_option_iv,
            block_entries_on_ground_truth_unavailable,
            regime_policy,
        })
    }

    /// Stricter of the agent's `target_invested_cap_usd` and any passive gateway cap synced via
    /// `GatewayRiskClamp`. Never alters `target_invested_cap_usd` or `force_exit_to_target`.
    pub fn effective_headroom_invested_cap_usd(&self) -> Option<FixedDecimal> {
        match (self.target_invested_cap_usd, self.gateway_target_invested_cap_usd) {
            (Some(a), Some(g)) => Some(a.min(g)),
            (Some(a), None) => Some(a),
            (None, Some(g)) => Some(g),
            (None, None) => None,
        }
    }
}

/// Deterministic permanent invested-capital cap snapshot decoupled from `equity_nav` / `realized_pnl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestedCapitalCapState {
    pub target_invested_cap_usd: FixedDecimal,
    pub force_exit_to_target: bool,
    pub current_invested_usd: FixedDecimal,
    pub excess_invested_usd: FixedDecimal,
    pub remaining_investable_headroom_usd: FixedDecimal,
    /// `"orderly_exit_to_target"`, `"force_exit_to_target"`, or `"at_or_below_cap"`.
    pub mode: String,
}

pub(crate) fn is_terminal_open_order_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "filled" | "canceled" | "cancelled" | "expired" | "rejected" | "done_for_day" | "replaced"
    )
}

fn consume_free_long_shares(
    free_long_shares: &mut BTreeMap<String, FixedDecimal>,
    root: &str,
    shares_equiv: FixedDecimal,
) -> Result<FixedDecimal, String> {
    let Some(avail) = free_long_shares.get_mut(root) else {
        return Ok(shares_equiv);
    };
    let used = (*avail).min(shares_equiv);
    *avail = avail
        .checked_sub(used)
        .map_err(|_| "covered-call share accounting overflow".to_string())?;
    shares_equiv
        .checked_sub(used)
        .map_err(|_| "covered-call share accounting overflow".to_string())
}

/// Computes total deployed capital in fixed-point USD across open positions (long market value,
/// short non-option gross notional, and uncovered short-option collateral without double-counting
/// covered-call equity shares) plus pending opening-order exposure.
pub fn compute_current_invested_usd(
    snapshot: &AccountSnapshot,
    open_orders: &[OpenOrder],
    spot_prices: &BTreeMap<String, FixedDecimal>,
) -> Result<FixedDecimal, String> {
    let twenty_pct = FixedDecimal::from_str_exact("0.20").unwrap();
    let opt_mult = AssetType::Option.contract_multiplier();
    let mut held_qty_by_sym: BTreeMap<String, FixedDecimal> = BTreeMap::new();
    let mut free_long_shares: BTreeMap<String, FixedDecimal> = BTreeMap::new();

    for pos in &snapshot.positions {
        let sym = canonicalize_symbol(&pos.symbol);
        let cur = held_qty_by_sym.get(&sym).copied().unwrap_or(FixedDecimal::ZERO);
        let next = cur
            .checked_add(pos.quantity)
            .map_err(|_| format!("position {sym} quantity overflow"))?;
        held_qty_by_sym.insert(sym.clone(), next);
        if pos.asset_type != AssetType::Option && pos.quantity.is_positive() {
            let entry = free_long_shares.entry(sym).or_insert(FixedDecimal::ZERO);
            *entry = entry
                .checked_add(pos.quantity)
                .map_err(|_| "long underlying share overflow".to_string())?;
        }
    }

    let mut total = FixedDecimal::ZERO;
    let mut short_call_positions: Vec<(String, String, FixedDecimal, FixedDecimal, FixedDecimal)> =
        Vec::new();
    for pos in &snapshot.positions {
        if pos.quantity == FixedDecimal::ZERO {
            continue;
        }
        let sym = canonicalize_symbol(&pos.symbol);
        let raw_mv = pos
            .market_value
            .abs()
            .map_err(|_| format!("position {sym} market_value overflow"))?;
        let abs_mv = if raw_mv.is_positive() {
            raw_mv
        } else {
            let abs_qty = pos
                .quantity
                .abs()
                .map_err(|_| format!("position {sym} quantity overflow"))?;
            let abs_px = pos
                .mark_price
                .abs()
                .map_err(|_| format!("position {sym} mark_price overflow"))?;
            abs_qty
                .checked_mul(abs_px)
                .and_then(|v| v.checked_mul(pos.asset_type.contract_multiplier()))
                .map_err(|_| format!("position {sym} notional overflow"))?
        };
        if !abs_mv.is_positive() {
            return Err(format!(
                "position {sym} lacks positive market_value or mark_price for target_invested_cap_usd check"
            ));
        }

        if pos.asset_type == AssetType::Option && pos.quantity.is_negative() {
            let (root, opt_type_u, strike) = match parse_occ_option_symbol_full(&sym) {
                Some((r, t, s, _)) => (r, t, s),
                None => match (pos.option_type.as_deref(), pos.strike) {
                    (Some(t), Some(s)) if s.is_positive() => {
                        (symbol_underlying_root(&sym), t.trim().to_ascii_uppercase(), s)
                    }
                    _ => {
                        return Err(format!(
                            "unable to compute short option collateral for {sym} (missing OCC/strike metadata)"
                        ));
                    }
                },
            };
            let shares_equiv = pos
                .quantity
                .abs()
                .and_then(|q| q.checked_mul(opt_mult))
                .map_err(|_| format!("position {sym} share-equivalent overflow"))?;
            if opt_type_u == "CALL" {
                short_call_positions.push((sym, root, strike, shares_equiv, abs_mv));
            } else {
                let strike_col = strike
                    .checked_mul(shares_equiv)
                    .map_err(|_| format!("position {sym} put collateral overflow"))?;
                total = total
                    .checked_add(abs_mv.max(strike_col))
                    .map_err(|_| "total deployed capital overflow".to_string())?;
            }
        } else {
            total = total
                .checked_add(abs_mv)
                .map_err(|_| "total deployed capital overflow".to_string())?;
        }
    }

    short_call_positions.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    for (sym, root, strike, shares_equiv, abs_mv) in short_call_positions {
        let uncovered = consume_free_long_shares(&mut free_long_shares, &root, shares_equiv)?;
        if uncovered.is_positive() {
            let strike_notional = strike
                .checked_mul(uncovered)
                .map_err(|_| format!("position {sym} call collateral overflow"))?;
            let call_exp = strike_notional
                .checked_mul(twenty_pct)
                .and_then(|v| v.checked_add(abs_mv))
                .map(|v| v.max(abs_mv))
                .map_err(|_| format!("position {sym} call collateral overflow"))?;
            total = total
                .checked_add(call_exp)
                .map_err(|_| "total deployed capital overflow".to_string())?;
        }
    }

    let mut oco_closed_max: BTreeMap<(String, String, u8), FixedDecimal> = BTreeMap::new();
    for open in open_orders {
        if !open.remaining_quantity.is_positive() || is_terminal_open_order_status(&open.status) {
            continue;
        }
        let open_sym = canonicalize_symbol(&open.symbol);
        let side_disc = match open.side {
            OrderSide::Buy => 0u8,
            OrderSide::Sell => 1u8,
        };
        let parent_key = open
            .parent_order_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|pid| (pid.to_string(), open_sym.clone(), side_disc));
        let prev_oco_covered = parent_key
            .as_ref()
            .and_then(|k| oco_closed_max.get(k).copied())
            .unwrap_or(FixedDecimal::ZERO);
        let opening_qty = if open.remaining_quantity <= prev_oco_covered {
            FixedDecimal::ZERO
        } else {
            let incremental = open
                .remaining_quantity
                .checked_sub(prev_oco_covered)
                .unwrap_or(open.remaining_quantity);
            let held = held_qty_by_sym
                .entry(open_sym.clone())
                .or_insert(FixedDecimal::ZERO);
            let newly_closed = match open.side {
                OrderSide::Sell if held.is_positive() => {
                    let closed = (*held).min(incremental);
                    *held = held.checked_sub(closed).unwrap_or(FixedDecimal::ZERO);
                    closed
                }
                OrderSide::Buy if held.is_negative() => {
                    let abs_short = held.abs().unwrap_or(FixedDecimal::ZERO);
                    let closed = abs_short.min(incremental);
                    *held = held.checked_add(closed).unwrap_or(FixedDecimal::ZERO);
                    closed
                }
                _ => FixedDecimal::ZERO,
            };
            if let Some(k) = parent_key {
                oco_closed_max.insert(
                    k,
                    prev_oco_covered
                        .checked_add(newly_closed)
                        .unwrap_or(prev_oco_covered),
                );
            }
            incremental
                .checked_sub(newly_closed)
                .unwrap_or(incremental)
                .max(FixedDecimal::ZERO)
        };
        if !opening_qty.is_positive() {
            continue;
        }

        let open_exposure = if open.asset_type == AssetType::Option && open.side == OrderSide::Sell {
            let Some((root, opt_type_u, strike, _)) = parse_occ_option_symbol_full(&open_sym) else {
                return Err(format!(
                    "pending short option order {} has unparseable OCC symbol {open_sym}",
                    open.client_order_id
                ));
            };
            let shares_equiv = opening_qty
                .checked_mul(opt_mult)
                .map_err(|_| format!("open order {} share-equivalent overflow", open.client_order_id))?;
            let opt_px = open
                .limit_price
                .or(open.stop_price)
                .or_else(|| spot_prices.get(&open_sym).copied())
                .filter(|p| p.is_positive());
            if opt_type_u == "CALL" {
                let uncovered = consume_free_long_shares(&mut free_long_shares, &root, shares_equiv)?;
                if uncovered.is_positive() {
                    let px = opt_px.ok_or_else(|| {
                        format!(
                            "pending uncovered short call order {} lacks quote/limit price for target_invested_cap_usd check",
                            open.client_order_id
                        )
                    })?;
                    let prem = px
                        .abs()
                        .and_then(|p| p.checked_mul(shares_equiv))
                        .map_err(|_| format!("open order {} call premium overflow", open.client_order_id))?;
                    let strike_notional = strike
                        .checked_mul(uncovered)
                        .map_err(|_| format!("open order {} call collateral overflow", open.client_order_id))?;
                    strike_notional
                        .checked_mul(twenty_pct)
                        .and_then(|v| v.checked_add(prem))
                        .map(|v| v.max(prem))
                        .map_err(|_| format!("open order {} call collateral overflow", open.client_order_id))?
                } else {
                    FixedDecimal::ZERO
                }
            } else {
                let prem = match opt_px {
                    Some(px) => px
                        .abs()
                        .and_then(|p| p.checked_mul(shares_equiv))
                        .map_err(|_| format!("open order {} put premium overflow", open.client_order_id))?,
                    None => FixedDecimal::ZERO,
                };
                let strike_col = strike
                    .checked_mul(shares_equiv)
                    .map_err(|_| format!("open order {} put collateral overflow", open.client_order_id))?;
                prem.max(strike_col)
            }
        } else if opening_qty == open.remaining_quantity && open.notional.is_some_and(FixedDecimal::is_positive) {
            open.notional.unwrap()
        } else if let Some(px) = open
            .limit_price
            .or(open.stop_price)
            .or_else(|| spot_prices.get(&open_sym).copied())
            .filter(|p| p.is_positive())
        {
            opening_qty
                .checked_mul(px)
                .and_then(|v| v.checked_mul(open.asset_type.contract_multiplier()))
                .map_err(|_| format!("open order {} notional overflow", open.client_order_id))?
        } else {
            return Err(format!(
                "pending opening order {} lacks price/notional for target_invested_cap_usd check",
                open.client_order_id
            ));
        };

        total = total
            .checked_add(open_exposure)
            .map_err(|_| "total deployed capital overflow".to_string())?;
    }

    Ok(total)
}

/// Computes the permanent invested-capital cap state (`None` when `target_invested_cap_usd` is unset).
pub fn compute_invested_capital_cap_state(
    policy: &RiskPolicy,
    snapshot: &AccountSnapshot,
    open_orders: &[OpenOrder],
    spot_prices: &BTreeMap<String, FixedDecimal>,
) -> Option<Result<InvestedCapitalCapState, String>> {
    let headroom_cap = policy.effective_headroom_invested_cap_usd()?;
    let target_cap = policy.target_invested_cap_usd.unwrap_or(headroom_cap);
    if target_cap.is_negative() || headroom_cap.is_negative() {
        return Some(Err(format!(
            "target_invested_cap_usd ({headroom_cap}) must be non-negative"
        )));
    }
    let current = match compute_current_invested_usd(snapshot, open_orders, spot_prices) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    let excess = current
        .checked_sub(target_cap)
        .unwrap_or(FixedDecimal::ZERO)
        .max(FixedDecimal::ZERO);
    let headroom = headroom_cap
        .checked_sub(current)
        .unwrap_or(FixedDecimal::ZERO)
        .max(FixedDecimal::ZERO);
    let force_exit = policy.target_invested_cap_usd.is_some() && policy.force_exit_to_target;
    let mode = if excess.is_positive() {
        if force_exit {
            "force_exit_to_target"
        } else {
            "orderly_exit_to_target"
        }
    } else {
        "at_or_below_cap"
    }
    .to_string();
    Some(Ok(InvestedCapitalCapState {
        target_invested_cap_usd: target_cap,
        force_exit_to_target: force_exit,
        current_invested_usd: current,
        excess_invested_usd: excess,
        remaining_investable_headroom_usd: headroom,
        mode,
    }))
}

fn check_target_invested_cap(
    cap_opt: Option<FixedDecimal>,
    cum_res: Option<&Result<FixedDecimal, String>>,
    add_val: FixedDecimal,
) -> Result<Option<FixedDecimal>, (&'static str, String)> {
    let Some(cap) = cap_opt else {
        return Ok(None);
    };
    match cum_res {
        Some(Ok(cur_inv)) => match cur_inv.checked_add(add_val) {
            Ok(projected) if projected <= cap => Ok(Some(add_val)),
            Ok(projected) => Err((
                "TARGET_INVESTED_CAP_EXCEEDED",
                format!(
                    "projected invested capital {projected} (current {cur_inv} + order {add_val}) exceeds permanent target_invested_cap_usd {cap}"
                ),
            )),
            Err(_) => Err((
                "ARITHMETIC_ERROR",
                "projected invested capital overflow".to_string(),
            )),
        },
        Some(Err(err_msg)) => Err(("TARGET_INVESTED_CAP_EXCEEDED", err_msg.clone())),
        None => Err((
            "TARGET_INVESTED_CAP_EXCEEDED",
            "unable to evaluate current invested capital".to_string(),
        )),
    }
}

/// Deterministic intraday drawdown status shared across Stage A enforcement and prompt banners.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DailyDrawdownStatus {
    pub loss_usd: FixedDecimal,
    pub loss_pct: FixedDecimal,
    pub effective_max_loss_usd: Option<FixedDecimal>,
    pub tripped: bool,
    pub reason: Option<String>,
}

/// Evaluates whether intraday equity loss (`last_equity - equity_nav`) has breached either
/// `policy.max_daily_drawdown_pct` OR `policy.max_daily_loss_usd`.
pub fn compute_daily_drawdown_status(
    snapshot: &AccountSnapshot,
    policy: &RiskPolicy,
) -> DailyDrawdownStatus {
    let pct_cap_usd = if snapshot.last_equity.is_positive()
        && policy.max_daily_drawdown_pct.is_positive()
    {
        snapshot
            .last_equity
            .checked_mul(policy.max_daily_drawdown_pct)
            .ok()
            .filter(|v| v.is_positive())
    } else {
        None
    };
    let abs_cap_usd = policy.max_daily_loss_usd.filter(|v| v.is_positive());
    let effective_max_loss_usd = match (pct_cap_usd, abs_cap_usd) {
        (Some(p), Some(a)) => Some(p.min(a)),
        (Some(p), None) => Some(p),
        (None, Some(a)) => Some(a),
        (None, None) => None,
    };

    if !snapshot.last_equity.is_positive() || snapshot.equity_nav >= snapshot.last_equity {
        return DailyDrawdownStatus {
            loss_usd: FixedDecimal::ZERO,
            loss_pct: FixedDecimal::ZERO,
            effective_max_loss_usd,
            tripped: false,
            reason: None,
        };
    }

    let loss_usd = snapshot
        .last_equity
        .checked_sub(snapshot.equity_nav)
        .unwrap_or(FixedDecimal::ZERO);
    let loss_pct = FixedDecimal::pct_ratio(loss_usd, snapshot.last_equity)
        .unwrap_or(FixedDecimal::ZERO);

    let pct_tripped = policy.max_daily_drawdown_pct.is_positive()
        && loss_pct >= policy.max_daily_drawdown_pct;
    let usd_tripped = abs_cap_usd.is_some_and(|cap| loss_usd >= cap);

    let reason = if usd_tripped {
        let cap = abs_cap_usd.unwrap();
        Some(format!(
            "intraday loss ${loss_usd} breached max_daily_loss_usd ${cap} (equity={}, last_equity={})",
            snapshot.equity_nav, snapshot.last_equity
        ))
    } else if pct_tripped {
        Some(format!(
            "daily drawdown breach halted opening orders (equity={}, last_equity={}, limit={})",
            snapshot.equity_nav, snapshot.last_equity, policy.max_daily_drawdown_pct
        ))
    } else {
        None
    };

    DailyDrawdownStatus {
        loss_usd,
        loss_pct,
        effective_max_loss_usd,
        tripped: pct_tripped || usd_tripped,
        reason,
    }
}

pub(crate) fn symbol_underlying_root(sym: &str) -> String {
    if let Some((root, _, _, _)) = parse_occ_option_symbol_full(sym) {
        canonicalize_symbol(&root)
    } else {
        canonicalize_symbol(sym)
    }
}

fn underlying_other_symbols_mv(
    symbol_mv: &BTreeMap<String, FixedDecimal>,
    agent_open_opening_mv: &BTreeMap<String, FixedDecimal>,
    order_sym: &str,
    root: &str,
) -> Result<FixedDecimal, DecimalError> {
    let mut sum = FixedDecimal::ZERO;
    for (s, mv) in symbol_mv {
        if !symbols_equal(s, order_sym) && symbol_underlying_root(s) == root {
            sum = sum.checked_add(*mv)?;
        }
    }
    for (s, mv) in agent_open_opening_mv {
        if !symbols_equal(s, order_sym) && symbol_underlying_root(s) == root {
            sum = sum.checked_add(*mv)?;
        }
    }
    Ok(sum)
}

fn sym_inverse_flag(sym: &str, ctx: &RiskEvalContext<'_>) -> Option<bool> {
    let explicit = ctx.instrument_inverse_flags.get(sym).copied();
    is_inverse_etf_instrument(
        ctx.quotes.and_then(|m| m.get(sym)),
        ctx.ground_truth.and_then(|m| m.get(sym)),
        ctx.desk_cards.and_then(|m| m.get(sym)),
        explicit,
    )
}

fn underlying_spot_for_root(
    root: &str,
    spot_prices: &BTreeMap<String, FixedDecimal>,
    ctx: &RiskEvalContext<'_>,
) -> Option<FixedDecimal> {
    if let Some(px) = spot_prices.get(root).copied().filter(|p| p.is_positive()) {
        return Some(px);
    }
    if let Some(gt) = ctx.ground_truth.and_then(|m| m.get(root)) {
        if let Some(px) = gt.spot_fixed() {
            return Some(px);
        }
    }
    if let Some(q) = ctx.live_quotes.get(root) {
        let mid_or_last = match (
            q.bid_price.filter(|p| p.is_positive()),
            q.ask_price.filter(|p| p.is_positive()),
        ) {
            (Some(b), Some(a)) => FixedDecimal::from_i64(2)
                .ok()
                .and_then(|two| b.checked_add(a).and_then(|s| s.checked_div(two)).ok()),
            _ => q.last_price.filter(|p| p.is_positive()),
        };
        if mid_or_last.is_some() {
            return mid_or_last;
        }
    }
    None
}

fn compute_underlying_net_delta_usd(
    order_root: &str,
    order_sym: &str,
    symbol_qty: &BTreeMap<String, FixedDecimal>,
    spot_prices: &BTreeMap<String, FixedDecimal>,
    ctx: &RiskEvalContext<'_>,
) -> Result<FixedDecimal, (&'static str, String)> {
    let spot = underlying_spot_for_root(order_root, spot_prices, ctx).ok_or_else(|| {
        (
            "MISSING_UNDERLYING_SPOT",
            format!("missing positive verified spot price for underlying {order_root}"),
        )
    })?;
    let mut net_delta_usd = FixedDecimal::ZERO;
    for (sym, &qty) in symbol_qty {
        if qty.is_zero() || symbol_underlying_root(sym) != order_root {
            continue;
        }
        let delta_usd = if let Some((_, _, _, _)) = parse_occ_option_symbol_full(sym) {
            let contract = ctx.option_contracts.get(sym).ok_or_else(|| {
                (
                    "MISSING_OPTION_DELTA",
                    format!("missing option contract metadata for held option {sym}"),
                )
            })?;
            let d_f64 = contract.delta.filter(|v| v.is_finite()).ok_or_else(|| {
                (
                    "MISSING_OPTION_DELTA",
                    format!("missing finite delta for held option {sym}"),
                )
            })?;
            let d = FixedDecimal::from_f64_checked(d_f64).map_err(|e| {
                (
                    "MISSING_OPTION_DELTA",
                    format!("invalid delta for held option {sym}: {e}"),
                )
            })?;
            qty.checked_mul(AssetType::Option.contract_multiplier())
                .and_then(|v| v.checked_mul(d))
                .and_then(|v| v.checked_mul(spot))
                .map_err(|_| ("ARITHMETIC_ERROR", "option delta exposure overflow".to_string()))?
        } else {
            qty.checked_mul(spot)
                .map_err(|_| ("ARITHMETIC_ERROR", "equity delta exposure overflow".to_string()))?
        };
        net_delta_usd = net_delta_usd
            .checked_add(delta_usd)
            .map_err(|_| ("ARITHMETIC_ERROR", "underlying net delta overflow".to_string()))?;
    }
    for open in ctx.open_orders {
        if is_terminal_open_order_status(&open.status) || !open.remaining_quantity.is_positive() {
            continue;
        }
        let open_sym = canonicalize_symbol(&open.symbol);
        if symbol_underlying_root(&open_sym) != order_root {
            continue;
        }
        let is_agent_owned = ctx
            .agent_order_prefix
            .is_some_and(|p| !p.is_empty() && open.client_order_id.starts_with(p));
        if is_agent_owned && symbols_equal(&open_sym, order_sym) {
            continue;
        }
        let cur_qty = symbol_qty.get(&open_sym).copied().unwrap_or(FixedDecimal::ZERO);
        let opening_qty = match open.side {
            OrderSide::Buy => {
                let abs_short = if cur_qty.is_negative() {
                    cur_qty.abs().unwrap_or(FixedDecimal::ZERO)
                } else {
                    FixedDecimal::ZERO
                };
                open.remaining_quantity
                    .checked_sub(abs_short)
                    .unwrap_or(FixedDecimal::ZERO)
                    .max(FixedDecimal::ZERO)
            }
            OrderSide::Sell => {
                let held_long = cur_qty.max(FixedDecimal::ZERO);
                open.remaining_quantity
                    .checked_sub(held_long)
                    .unwrap_or(FixedDecimal::ZERO)
                    .max(FixedDecimal::ZERO)
            }
        };
        if !opening_qty.is_positive() {
            continue;
        }
        let signed_qty = match open.side {
            OrderSide::Buy => opening_qty,
            OrderSide::Sell => opening_qty
                .checked_neg()
                .map_err(|_| ("ARITHMETIC_ERROR", "open order signed qty overflow".into()))?,
        };
        let open_delta_usd = if open.asset_type == AssetType::Option
            || parse_occ_option_symbol_full(&open_sym).is_some()
        {
            let contract = ctx.option_contracts.get(&open_sym).ok_or_else(|| {
                (
                    "MISSING_OPTION_DELTA",
                    format!("missing option contract metadata for resting open option {open_sym}"),
                )
            })?;
            let d_f64 = contract.delta.filter(|v| v.is_finite()).ok_or_else(|| {
                (
                    "MISSING_OPTION_DELTA",
                    format!("missing finite delta for resting open option {open_sym}"),
                )
            })?;
            let d = FixedDecimal::from_f64_checked(d_f64)
                .map_err(|_| ("MISSING_OPTION_DELTA", "invalid delta".to_string()))?;
            signed_qty
                .checked_mul(AssetType::Option.contract_multiplier())
                .and_then(|v| v.checked_mul(d))
                .and_then(|v| v.checked_mul(spot))
                .map_err(|_| ("ARITHMETIC_ERROR", "open option delta overflow".to_string()))?
        } else {
            signed_qty
                .checked_mul(spot)
                .map_err(|_| ("ARITHMETIC_ERROR", "open equity delta overflow".to_string()))?
        };
        net_delta_usd = net_delta_usd
            .checked_add(open_delta_usd)
            .map_err(|_| ("ARITHMETIC_ERROR", "underlying net delta overflow".to_string()))?;
    }
    Ok(net_delta_usd)
}

fn check_single_underlying_delta_cap(
    cap: FixedDecimal,
    equity_nav: FixedDecimal,
    order: &OrderIntent,
    symbol_qty: &BTreeMap<String, FixedDecimal>,
    spot_prices: &BTreeMap<String, FixedDecimal>,
    ctx: &RiskEvalContext<'_>,
) -> Result<(), (&'static str, String)> {
    let order_root = symbol_underlying_root(&order.symbol);
    let existing_delta_usd =
        compute_underlying_net_delta_usd(&order_root, &order.symbol, symbol_qty, spot_prices, ctx)?;
    let spot = underlying_spot_for_root(&order_root, spot_prices, ctx).ok_or_else(|| {
        (
            "MISSING_UNDERLYING_SPOT",
            format!("missing positive verified spot price for underlying {order_root}"),
        )
    })?;
    let signed_order_qty = match order.side {
        OrderSide::Buy => order.quantity,
        OrderSide::Sell => order
            .quantity
            .checked_neg()
            .map_err(|_| ("ARITHMETIC_ERROR", "order signed qty overflow".into()))?,
    };
    let order_delta_usd = if order.asset_type == AssetType::Option {
        let contract = ctx.option_contracts.get(&order.symbol).ok_or_else(|| {
            (
                "MISSING_OPTION_DELTA",
                format!("missing option contract metadata for {}", order.symbol),
            )
        })?;
        let d_f64 = contract.delta.filter(|v| v.is_finite()).ok_or_else(|| {
            (
                "MISSING_OPTION_DELTA",
                format!("missing finite delta for {}", order.symbol),
            )
        })?;
        let d = FixedDecimal::from_f64_checked(d_f64).map_err(|_| {
            (
                "MISSING_OPTION_DELTA",
                format!("invalid delta for {}", order.symbol),
            )
        })?;
        signed_order_qty
            .checked_mul(AssetType::Option.contract_multiplier())
            .and_then(|v| v.checked_mul(d))
            .and_then(|v| v.checked_mul(spot))
            .map_err(|_| ("ARITHMETIC_ERROR", "order option delta overflow".to_string()))?
    } else {
        signed_order_qty
            .checked_mul(spot)
            .map_err(|_| ("ARITHMETIC_ERROR", "order equity delta overflow".to_string()))?
    };
    let projected_delta_usd = existing_delta_usd
        .checked_add(order_delta_usd)
        .map_err(|_| ("ARITHMETIC_ERROR", "projected net delta overflow".to_string()))?;
    let max_delta_usd = equity_nav
        .checked_mul(cap)
        .map_err(|_| ("ARITHMETIC_ERROR", "max underlying delta cap overflow".to_string()))?;
    let proj_abs = projected_delta_usd
        .abs()
        .map_err(|_| ("ARITHMETIC_ERROR", "projected delta abs overflow".to_string()))?;
    let existing_abs = existing_delta_usd
        .abs()
        .map_err(|_| ("ARITHMETIC_ERROR", "existing delta abs overflow".to_string()))?;
    let preserves_sign_and_reduces = !existing_delta_usd.is_zero()
        && ((existing_delta_usd.is_positive() && projected_delta_usd.is_positive())
            || (existing_delta_usd.is_negative() && projected_delta_usd.is_negative()))
        && proj_abs < existing_abs;
    if proj_abs > max_delta_usd && !preserves_sign_and_reduces {
        return Err((
            "MAX_SINGLE_UNDERLYING_DELTA_EXCEEDED",
            format!(
                "projected net delta exposure for {order_root} ({projected_delta_usd}) exceeds |{max_delta_usd}| ({cap} of equity {equity_nav})"
            ),
        ));
    }
    Ok(())
}

fn option_is_economically_bullish(is_put: bool, is_short_opt: bool, is_inverse_underlying: bool) -> bool {
    ((!is_put && !is_short_opt) || (is_put && is_short_opt)) ^ is_inverse_underlying
}

struct RegimeGateOrderInput {
    held_long: FixedDecimal,
    abs_short: FixedDecimal,
    is_covered_call: bool,
    order_notional: FixedDecimal,
    equity_nav: FixedDecimal,
    current_net_long_usd: FixedDecimal,
    net_long_overflow: bool,
}

fn check_regime_policy_gate(
    guidance: &EffectiveRegimeGuidance,
    order: &OrderIntent,
    input: RegimeGateOrderInput,
    ctx: &RiskEvalContext<'_>,
) -> Result<FixedDecimal, (&'static str, String)> {
    let RegimeGateOrderInput {
        held_long,
        abs_short,
        is_covered_call,
        order_notional,
        equity_nav,
        current_net_long_usd,
        net_long_overflow,
    } = input;
    if !guidance.active {
        return Ok(FixedDecimal::ZERO);
    }
    let inv_flag = if order.asset_type == AssetType::Option {
        let underlying_root = symbol_underlying_root(&order.symbol);
        sym_inverse_flag(&underlying_root, ctx)
    } else {
        sym_inverse_flag(&order.symbol, ctx)
    };
    let is_inv = inv_flag == Some(true);

    let is_put_opt = if order.asset_type == AssetType::Option {
        let opt_ty = order
            .option_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_uppercase)
            .or_else(|| {
                parse_occ_option_symbol_full(&order.symbol).map(|(_, t, _, _)| t.to_string())
            });
        match opt_ty.as_deref() {
            Some("CALL") => false,
            Some("PUT") => true,
            _ => {
                return Err((
                    "INVALID_OPTION_TYPE",
                    format!(
                        "option order {} missing valid CALL/PUT option_type for regime check",
                        order.symbol
                    ),
                ));
            }
        }
    } else {
        false
    };
    let is_short_opt =
        order.asset_type == AssetType::Option && order.side == OrderSide::Sell && order.quantity > held_long;
    let is_bullish_opt = if order.asset_type == AssetType::Option {
        option_is_economically_bullish(is_put_opt, is_short_opt, is_inv)
    } else {
        false
    };

    let opens_direct_short_eq =
        order.asset_type != AssetType::Option && order.side == OrderSide::Sell && order.quantity > held_long;
    let opens_bearish_opt =
        order.asset_type == AssetType::Option && !is_bullish_opt && !is_covered_call;
    let opens_inverse_etf = order.asset_type != AssetType::Option
        && order.side == OrderSide::Buy
        && order.quantity > abs_short
        && is_inv;

    if guidance.bear_short_instrument_mode == BearShortInstrumentMode::InverseEtfOnly {
        if opens_direct_short_eq || opens_bearish_opt {
            return Err((
                "REGIME_BEAR_INVERSE_ETF_ONLY",
                format!(
                    "BEAR_TREND inverse_etf_only mode blocks non-inverse-ETF short/bearish order on {}",
                    order.symbol
                ),
            ));
        }
        let needs_inv_meta = (order.asset_type != AssetType::Option
            && order.side == OrderSide::Buy
            && order.quantity > abs_short)
            || (order.asset_type == AssetType::Option && !is_covered_call);
        if needs_inv_meta && inv_flag.is_none() {
            return Err((
                "REGIME_BEAR_SHORT_METADATA_MISSING",
                format!(
                    "BEAR_TREND inverse_etf_only mode requires inverse-ETF metadata for {}",
                    order.symbol
                ),
            ));
        }
    }

    if (opens_direct_short_eq || opens_bearish_opt || opens_inverse_etf) && !guidance.allow_new_shorts {
        let reason = guidance
            .block_reason_new_short
            .clone()
            .unwrap_or_else(|| "new short blocked by regime_policy".to_string());
        let code = if reason.contains("VIX ratio") {
            "REGIME_SHORT_VIX_RATIO_EXCEEDED"
        } else if reason.contains("bear_continuation_prob_pct") {
            "REGIME_BEAR_CONTINUATION_PROB_TOO_LOW"
        } else {
            "REGIME_NEW_SHORTS_BLOCKED"
        };
        return Err((code, reason));
    }

    let net_long_delta = match (order.asset_type, order.side) {
        (AssetType::Option, _) => {
            if is_bullish_opt {
                order_notional
            } else {
                order_notional.checked_neg().unwrap_or(FixedDecimal::ZERO)
            }
        }
        (_, OrderSide::Buy) => {
            if is_inv {
                order_notional.checked_neg().unwrap_or(FixedDecimal::ZERO)
            } else {
                order_notional
            }
        }
        (_, OrderSide::Sell) => {
            if is_inv {
                order_notional
            } else {
                order_notional.checked_neg().unwrap_or(FixedDecimal::ZERO)
            }
        }
    };

    if net_long_delta.is_positive() {
        if let Some(max_frac) = guidance.max_net_long_fraction {
            if net_long_overflow {
                return Err((
                    "ARITHMETIC_ERROR",
                    "portfolio net_long_usd overflowed during regime cap evaluation".to_string(),
                ));
            }
            let max_usd = equity_nav
                .checked_mul(max_frac)
                .map_err(|_| ("ARITHMETIC_ERROR", "regime max_net_long overflow".to_string()))?;
            let projected = current_net_long_usd
                .checked_add(net_long_delta)
                .map_err(|_| ("ARITHMETIC_ERROR", "projected net_long overflow".to_string()))?;
            if projected > max_usd {
                let phase_lbl = guidance
                    .phase
                    .map(|p| p.as_str())
                    .unwrap_or("UNKNOWN");
                return Err((
                    "REGIME_NET_LONG_CAP_EXCEEDED",
                    format!(
                        "{phase_lbl} net long exposure {projected} exceeds cap {max_usd} ({max_frac} of equity {equity_nav})"
                    ),
                ));
            }
        }
    }
    Ok(net_long_delta)
}

fn check_option_iv_gate(
    max_iv: FixedDecimal,
    order: &OrderIntent,
    ctx: &RiskEvalContext<'_>,
) -> Result<(), (&'static str, String)> {
    let iv_opt = ctx
        .option_contracts
        .get(&order.symbol)
        .and_then(|c| c.iv)
        .filter(|v| v.is_finite() && *v >= 0.0);
    let Some(iv_val) = iv_opt else {
        return Err((
            "OPTION_IV_UNAVAILABLE",
            format!(
                "opening option order {} requires valid non-negative implied volatility metadata",
                order.symbol
            ),
        ));
    };
    let iv_dec = FixedDecimal::from_f64_checked(iv_val)
        .ok()
        .filter(|v| !v.is_negative())
        .ok_or_else(|| ("OPTION_IV_UNAVAILABLE", "invalid option IV decimal".to_string()))?;
    if iv_dec > max_iv {
        return Err((
            "MAX_OPTION_IV_EXCEEDED",
            format!(
                "option {} IV {iv_dec} exceeds max_option_iv {max_iv}",
                order.symbol
            ),
        ));
    }
    Ok(())
}

/// Active same-session anti-churn re-entry cooldown reconstructed deterministically from broker fills.
/// Prevents immediately buying back into a symbol minutes after taking profit or stopping out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SameSessionClosedSymbol {
    pub symbol: String,
    pub underlying: String,
    pub closed_at_utc: String,
    pub cooldown_expires_at_utc: String,
    pub remaining_mins: u64,
}

/// Reconstructs active same-session anti-churn cooldowns from broker fills on the current US Eastern
/// trading date (`America/New_York`). Covers both profitable exits and stop-outs (complementing
/// the 30-day IRS realized-loss wash-sale guard).
pub fn reconstruct_same_session_closed_symbols(
    fills: &[crate::broker::BrokerFill],
    now_utc: DateTime<Utc>,
    cooldown_mins: u64,
) -> Vec<SameSessionClosedSymbol> {
    if cooldown_mins == 0 || fills.is_empty() {
        return Vec::new();
    }
    let cooldown_secs = (cooldown_mins as i64).saturating_mul(60);
    let today_ny = now_utc.with_timezone(&New_York).date_naive();

    let mut parsed: Vec<(DateTime<Utc>, &crate::broker::BrokerFill)> = fills
        .iter()
        .filter_map(|f| {
            let ts = DateTime::parse_from_rfc3339(f.executed_at_utc.trim())
                .ok()?
                .with_timezone(&Utc);
            Some((ts, f))
        })
        .collect();
    parsed.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.client_fill_id.cmp(&b.1.client_fill_id))
    });

    let mut net_qty: BTreeMap<String, FixedDecimal> = BTreeMap::new();
    let mut latest_close_by_underlying: BTreeMap<String, (DateTime<Utc>, String)> = BTreeMap::new();

    for (ts, fill) in parsed {
        let sym = canonicalize_symbol(&fill.symbol);
        if sym.is_empty() || !fill.quantity.is_positive() {
            continue;
        }
        let cur = net_qty.get(&sym).copied().unwrap_or(FixedDecimal::ZERO);
        let is_closing = match fill.side {
            OrderSide::Sell => cur.is_positive() || !fill.realized_pnl.is_zero(),
            OrderSide::Buy => cur.is_negative() || !fill.realized_pnl.is_zero(),
        };
        let next = match fill.side {
            OrderSide::Buy => cur.checked_add(fill.quantity).unwrap_or(cur),
            OrderSide::Sell => cur.checked_sub(fill.quantity).unwrap_or(cur),
        };
        net_qty.insert(sym.clone(), next);

        if !is_closing {
            continue;
        }
        let fill_ny = ts.with_timezone(&New_York).date_naive();
        if fill_ny != today_ny {
            continue;
        }
        let age_secs = now_utc.signed_duration_since(ts).num_seconds();
        if age_secs < 0 || age_secs >= cooldown_secs {
            continue;
        }
        let root = symbol_underlying_root(&sym);
        match latest_close_by_underlying.get(&root) {
            Some((prev_ts, _)) if *prev_ts >= ts => {}
            _ => {
                latest_close_by_underlying.insert(root, (ts, sym));
            }
        }
    }

    latest_close_by_underlying
        .into_iter()
        .map(|(underlying, (ts, symbol))| {
            let expires = ts + chrono::Duration::seconds(cooldown_secs);
            let remaining_secs = expires.signed_duration_since(now_utc).num_seconds().max(1);
            let remaining_mins = ((remaining_secs + 59) / 60) as u64;
            SameSessionClosedSymbol {
                symbol,
                underlying,
                closed_at_utc: ts.to_rfc3339(),
                cooldown_expires_at_utc: expires.to_rfc3339(),
                remaining_mins,
            }
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedOrder {
    pub order: OrderIntent,
    pub code: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskEvaluation {
    pub approved: Vec<OrderIntent>,
    pub rejected: Vec<RejectedOrder>,
}

/// Additional live-market preflight context passed into Stage A hard risk evaluation.
#[derive(Debug, Clone)]
pub struct RiskEvalContext<'a> {
    pub now_utc: DateTime<Utc>,
    pub open_orders: &'a [OpenOrder],
    pub agent_order_prefix: Option<&'a str>,
    pub market_clock: Option<&'a MarketClock>,
    pub asset_specs: &'a BTreeMap<String, AssetSpec>,
    pub live_quotes: &'a BTreeMap<String, LiveQuote>,
    pub daily_stats: Option<&'a DailyOrderStats>,
    pub kill_switch_active: bool,
    pub kill_switch_allow_risk_reducing: bool,
    pub is_live: bool,
    pub managed_symbols_allowlist: Option<&'a BTreeSet<String>>,
    pub schedule_mode: ScheduleMode,
    /// Whether the active broker plugin supports atomic broker-native bracket orders.
    /// Defaults to `true` (Alpaca/PaperSim); set to `false` for non-bracket brokers (e.g. Robinhood)
    /// where `auto_place_exit_orders` attaches exits automatically upon entry fill.
    pub broker_supports_bracket_orders: bool,
    /// Active IRS 30-day realized-loss wash-sale cooldowns reconstructed from broker fill history.
    pub wash_sale_cooldowns: &'a [crate::wash_sale::WashSaleCooldown],
    /// True when broker fill fetch failed; opening BUYs reject fail-closed when `wash_sale_policy=block`.
    pub wash_sale_history_unavailable: bool,
    /// Active same-session anti-churn cooldowns reconstructed from same-day closing fills.
    pub same_session_closed: &'a [SameSessionClosedSymbol],
    /// When `true` (always enabled in live/paper engine & approval execution paths), opening
    /// option orders MUST have a verified two-sided positive live bid/ask quote in `live_quotes`.
    pub require_live_option_quotes: bool,
    /// Optional platform market-cycle snapshot for regime guardrails.
    pub market_cycle: Option<&'a MarketCycleSnapshot>,
    /// Pre-hydrated liquid option contracts keyed by canonicalized OCC symbol (carrying `delta` and `iv`).
    pub option_contracts: &'a BTreeMap<String, HydratedOptionContract>,
    /// Optional platform quote JSON map keyed by symbol (for metadata inspection).
    pub quotes: Option<&'a BTreeMap<String, serde_json::Value>>,
    /// Optional platform ground-truth packs keyed by symbol.
    pub ground_truth: Option<&'a BTreeMap<String, GroundTruthPackProto>>,
    /// Optional desk/tactical cards keyed by symbol.
    pub desk_cards: Option<&'a BTreeMap<String, serde_json::Value>>,
    /// Explicit per-symbol inverse-ETF metadata overrides (`is_inverse_etf`).
    pub instrument_inverse_flags: &'a BTreeMap<String, bool>,
    /// True when platform ground-truth fetch failed (`503`/5xx/unreachable) for this cycle.
    pub ground_truth_unavailable: bool,
}

impl Default for RiskEvalContext<'static> {
    fn default() -> Self {
        static EMPTY_SPECS: BTreeMap<String, AssetSpec> = BTreeMap::new();
        static EMPTY_QUOTES: BTreeMap<String, LiveQuote> = BTreeMap::new();
        static EMPTY_OPT_CONTRACTS: BTreeMap<String, HydratedOptionContract> = BTreeMap::new();
        static EMPTY_INV_FLAGS: BTreeMap<String, bool> = BTreeMap::new();
        Self {
            now_utc: Utc::now(),
            open_orders: &[],
            agent_order_prefix: None,
            market_clock: None,
            asset_specs: &EMPTY_SPECS,
            live_quotes: &EMPTY_QUOTES,
            daily_stats: None,
            kill_switch_active: false,
            kill_switch_allow_risk_reducing: true,
            is_live: false,
            managed_symbols_allowlist: None,
            schedule_mode: ScheduleMode::Hours23_5,
            broker_supports_bracket_orders: true,
            wash_sale_cooldowns: &[],
            wash_sale_history_unavailable: false,
            same_session_closed: &[],
            require_live_option_quotes: false,
            market_cycle: None,
            option_contracts: &EMPTY_OPT_CONTRACTS,
            quotes: None,
            ground_truth: None,
            desk_cards: None,
            instrument_inverse_flags: &EMPTY_INV_FLAGS,
            ground_truth_unavailable: false,
        }
    }
}

/// Resolves the active `MarketSession` for Stage A risk gates when `ctx.market_clock` is provided.
pub fn resolve_active_market_session(ctx: &RiskEvalContext<'_>) -> Option<MarketSession> {
    let clock = ctx.market_clock?;
    let effective_mode = resolve_effective_schedule_mode(ctx.schedule_mode, Some(clock));
    Some(infer_us_market_session_with_mode(
        ctx.now_utc,
        Some(clock),
        effective_mode,
    ))
}

/// Validates strict ticker/OCC symbol charset (`^[A-Z][A-Z0-9.\-]{0,20}$`, no `..`).
pub fn is_valid_symbol_charset(sym: &str) -> bool {
    let bytes = sym.as_bytes();
    if bytes.is_empty() || bytes.len() > 21 {
        return false;
    }
    if !bytes[0].is_ascii_uppercase() {
        return false;
    }
    if sym.contains("..") {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

/// OPRA Penny Interval Program ETFs trading in `$0.01` increments at all price levels.
pub fn is_penny_all_prices_option_root(root: &str) -> bool {
    matches!(
        root.trim().to_ascii_uppercase().as_str(),
        "SPY" | "QQQ" | "IWM"
    )
}

/// Passively rounds a limit price to a valid market tick: BUY limits round DOWN and SELL limits
/// round UP (never more aggressive than requested). The tick is re-derived after rounding so a
/// price crossing the `$1.00` boundary still lands on a valid increment.
pub fn round_limit_price_passive(
    asset_type: AssetType,
    symbol: &str,
    side: OrderSide,
    price: FixedDecimal,
) -> Result<FixedDecimal, DecimalError> {
    let mut px = price;
    for _ in 0..3 {
        let tick = required_price_tick(asset_type, symbol, px);
        if px.is_tick_aligned(tick) {
            return Ok(px);
        }
        px = match side {
            OrderSide::Buy => px.floor_to_tick(tick)?,
            OrderSide::Sell => px.ceil_to_tick(tick)?,
        };
    }
    Ok(px)
}

pub fn required_price_tick(
    asset_type: AssetType,
    symbol: &str,
    price: FixedDecimal,
) -> FixedDecimal {
    let one_dollar = FixedDecimal::ONE;
    let three_dollars = FixedDecimal::from_i64(3).unwrap();
    let sub_penny = FixedDecimal::from_scaled_nanos(100_000); // $0.0001
    let penny = FixedDecimal::from_scaled_nanos(10_000_000); // $0.01
    let nickel = FixedDecimal::from_scaled_nanos(50_000_000); // $0.05

    match asset_type {
        AssetType::Equity | AssetType::Etf => {
            if price >= one_dollar {
                penny
            } else {
                sub_penny
            }
        }
        AssetType::Option => {
            let root = parse_occ_option_symbol_full(symbol)
                .map(|(r, _, _, _)| r)
                .unwrap_or_default();
            if price >= three_dollars && !is_penny_all_prices_option_root(&root) {
                nickel
            } else {
                penny
            }
        }
    }
}

/// Validates stop-limit price direction and slippage buffer in exact fixed-point math.
pub fn validate_stop_limit_direction_and_buffer(
    side: OrderSide,
    asset_type: AssetType,
    stop_price: FixedDecimal,
    limit_price: FixedDecimal,
) -> Result<(), String> {
    if !stop_price.is_positive() || !limit_price.is_positive() {
        return Err("STOP_LIMIT requires positive stop_price and limit_price".to_string());
    }
    let max_buf = FixedDecimal::from_str_exact(match asset_type {
        AssetType::Option => MAX_STOP_LIMIT_BUFFER_OPTION_PCT,
        AssetType::Equity | AssetType::Etf => MAX_STOP_LIMIT_BUFFER_EQUITY_PCT,
    })
    .unwrap();
    match side {
        OrderSide::Buy => {
            if limit_price <= stop_price {
                return Err(format!(
                    "BUY STOP_LIMIT limit_price {limit_price} must exceed stop_price {stop_price}"
                ));
            }
            let diff = limit_price
                .checked_sub(stop_price)
                .map_err(|e| e.to_string())?;
            let ratio = FixedDecimal::pct_ratio(diff, stop_price).map_err(|e| e.to_string())?;
            if ratio > max_buf {
                return Err(format!(
                    "BUY STOP_LIMIT slippage buffer {ratio} exceeds maximum {max_buf}"
                ));
            }
        }
        OrderSide::Sell => {
            if limit_price >= stop_price {
                return Err(format!(
                    "SELL STOP_LIMIT limit_price {limit_price} must be below stop_price {stop_price}"
                ));
            }
            let diff = stop_price
                .checked_sub(limit_price)
                .map_err(|e| e.to_string())?;
            let ratio = FixedDecimal::pct_ratio(diff, stop_price).map_err(|e| e.to_string())?;
            if ratio > max_buf {
                return Err(format!(
                    "SELL STOP_LIMIT slippage buffer {ratio} exceeds maximum {max_buf}"
                ));
            }
        }
    }
    Ok(())
}

/// Evaluates a proposed order batch using default risk context (convenience wrapper for unit tests).
pub fn evaluate_order_batch(
    policy: &RiskPolicy,
    snapshot: &AccountSnapshot,
    spot_prices: &BTreeMap<String, FixedDecimal>,
    orders: Vec<OrderIntent>,
) -> RiskEvaluation {
    let ctx = RiskEvalContext::default();
    evaluate_order_batch_with_context(policy, snapshot, spot_prices, orders, &ctx)
}

/// Evaluates a proposed order batch under Stage A hard deterministic fixed-point (`i128` nanos)
/// risk and broker preflight rules.
pub fn evaluate_order_batch_with_context(
    policy: &RiskPolicy,
    snapshot: &AccountSnapshot,
    spot_prices: &BTreeMap<String, FixedDecimal>,
    orders: Vec<OrderIntent>,
    ctx: &RiskEvalContext<'_>,
) -> RiskEvaluation {
    let mut approved = Vec::new();
    let mut rejected = Vec::new();

    let equity_nav = snapshot.equity_nav;
    let today_et: NaiveDate = ctx.now_utc.with_timezone(&New_York).date_naive();
    let pdt_min_equity = FixedDecimal::from_i64(FINRA_PDT_MIN_EQUITY_USD).unwrap();
    let active_session = resolve_active_market_session(ctx);
    let effective_max_quote_age_seconds =
        if active_session.is_some_and(MarketSession::is_extended_hours) {
            policy.max_quote_age_seconds.max(900)
        } else {
            policy.max_quote_age_seconds
        };

    // Base opening buy funds (P0-4: allow_margin: false uses min(cash, non_marginable_bp, buying_power))
    let base_buy_funds = if policy.allow_margin {
        snapshot.buying_power.max(FixedDecimal::ZERO)
    } else {
        let mut funds = snapshot.cash.min(snapshot.buying_power);
        if let Some(nmbp) = snapshot.non_marginable_buying_power {
            funds = funds.min(nmbp);
        }
        funds.max(FixedDecimal::ZERO)
    };
    let mut remaining_buying_power = snapshot.buying_power.max(FixedDecimal::ZERO);
    let mut spent_buy_funds = FixedDecimal::ZERO;

    // Daily drawdown breaker check (P0-11: pct OR absolute USD gateway daily loss cap)
    let daily_drawdown_status = compute_daily_drawdown_status(snapshot, policy);
    let daily_drawdown_tripped = daily_drawdown_status.tripped;

    // Account health check (P0-9)
    let account_healthy = snapshot.account_status.trim().eq_ignore_ascii_case("ACTIVE")
        && !snapshot.trading_blocked
        && !snapshot.account_blocked
        && !snapshot.transfers_blocked
        && !snapshot.trade_suspended_by_user;

    // Portfolio position state & short-call share encumbrance (P0-4)
    let mut symbol_qty: BTreeMap<String, FixedDecimal> = BTreeMap::new();
    let mut symbol_mv: BTreeMap<String, FixedDecimal> = BTreeMap::new();
    let mut options_mv = FixedDecimal::ZERO;
    let mut gross_exposure = FixedDecimal::ZERO;
    let mut encumbered_short_call_shares: BTreeMap<String, FixedDecimal> = BTreeMap::new();

    for pos in &snapshot.positions {
        let sym = canonicalize_symbol(&pos.symbol);
        let cur_q = symbol_qty.get(&sym).copied().unwrap_or(FixedDecimal::ZERO);
        if let Ok(sum_q) = cur_q.checked_add(pos.quantity) {
            symbol_qty.insert(sym.clone(), sum_q);
        }
        let pos_abs_mv = pos.market_value.abs().unwrap_or(FixedDecimal::ZERO);
        let cur_mv = symbol_mv.get(&sym).copied().unwrap_or(FixedDecimal::ZERO);
        if let Ok(sum_mv) = cur_mv.checked_add(pos_abs_mv) {
            symbol_mv.insert(sym.clone(), sum_mv);
        }
        gross_exposure = gross_exposure.checked_add(pos_abs_mv).unwrap_or(gross_exposure);
        if pos.asset_type == AssetType::Option {
            options_mv = options_mv.checked_add(pos_abs_mv).unwrap_or(options_mv);
            if pos.quantity.is_negative() {
                if let Some((root, occ_type, _, _)) = parse_occ_option_symbol_full(&sym) {
                    if occ_type == "CALL" {
                        if let Ok(shares) = pos
                            .quantity
                            .abs()
                            .and_then(|q| q.checked_mul(AssetType::Option.contract_multiplier()))
                        {
                            let entry = encumbered_short_call_shares
                                .entry(root)
                                .or_insert(FixedDecimal::ZERO);
                            *entry = entry.checked_add(shares).unwrap_or(*entry);
                        }
                    }
                }
            }
        }
    }

    // Track resting open-order notional commitments & resting opening short-call encumbrances
    let mut remaining_long_by_sym: BTreeMap<String, FixedDecimal> = snapshot
        .positions
        .iter()
        .filter(|p| p.quantity.is_positive())
        .fold(BTreeMap::new(), |mut acc, p| {
            let sym = canonicalize_symbol(&p.symbol);
            let e = acc.entry(sym).or_insert(FixedDecimal::ZERO);
            *e = e.checked_add(p.quantity).unwrap_or(*e);
            acc
        });
    let mut foreign_open_buy_notional = FixedDecimal::ZERO;
    let mut agent_open_buy_by_sym: BTreeMap<String, FixedDecimal> = BTreeMap::new();
    let mut agent_open_opening_mv_by_sym: BTreeMap<String, FixedDecimal> = BTreeMap::new();
    let mut open_mv_overflow_roots: BTreeSet<String> = BTreeSet::new();
    let mut net_long_overflow = false;
    let mut net_long_usd = {
        let mut nl = FixedDecimal::ZERO;
        for pos in &snapshot.positions {
            if pos.quantity.is_zero() {
                continue;
            }
            let sym = canonicalize_symbol(&pos.symbol);
            let mv = pos.market_value.abs().unwrap_or_else(|_| {
                let px = spot_prices.get(&sym).copied().unwrap_or(pos.mark_price);
                pos.quantity
                    .abs()
                    .and_then(|q| q.checked_mul(px))
                    .and_then(|v| v.checked_mul(pos.asset_type.contract_multiplier()))
                    .unwrap_or(FixedDecimal::ZERO)
            });
            let contrib = if pos.asset_type == AssetType::Option {
                let is_put = pos
                    .option_type
                    .as_deref()
                    .map(|t| t.trim().eq_ignore_ascii_case("PUT"))
                    .or_else(|| {
                        parse_occ_option_symbol_full(&sym).map(|(_, t, _, _)| t == "PUT")
                    })
                    .unwrap_or(false);
                let root = symbol_underlying_root(&sym);
                let is_inv = sym_inverse_flag(&root, ctx) == Some(true);
                if option_is_economically_bullish(is_put, pos.quantity.is_negative(), is_inv) {
                    mv
                } else {
                    mv.checked_neg().unwrap_or(FixedDecimal::ZERO)
                }
            } else {
                let is_inv = sym_inverse_flag(&sym, ctx) == Some(true);
                match (pos.quantity.is_positive(), is_inv) {
                    (true, false) | (false, true) => mv,
                    (true, true) | (false, false) => mv.checked_neg().unwrap_or(FixedDecimal::ZERO),
                }
            };
            match nl.checked_add(contrib) {
                Ok(sum) => nl = sum,
                Err(_) => net_long_overflow = true,
            }
        }
        nl
    };
    let regime_guidance = evaluate_regime_guidance(&policy.regime_policy, ctx.market_cycle);
    for open in ctx.open_orders {
        if is_terminal_open_order_status(&open.status) {
            continue;
        }
        let open_sym = canonicalize_symbol(&open.symbol);
        let is_agent_owned = ctx
            .agent_order_prefix
            .is_some_and(|p| !p.is_empty() && open.client_order_id.starts_with(p));

        if open.side == OrderSide::Buy {
            let est_notional = open.notional.filter(|n| n.is_positive()).or_else(|| {
                let px = open
                    .limit_price
                    .or_else(|| spot_prices.get(&open_sym).copied())?;
                open.remaining_quantity
                    .checked_mul(px)
                    .and_then(|v| v.checked_mul(open.asset_type.contract_multiplier()))
                    .ok()
            });
            if let Some(n) = est_notional.filter(|n| n.is_positive()) {
                if is_agent_owned {
                    let entry = agent_open_buy_by_sym
                        .entry(open_sym.clone())
                        .or_insert(FixedDecimal::ZERO);
                    *entry = entry.checked_add(n).unwrap_or(*entry);
                } else {
                    foreign_open_buy_notional = foreign_open_buy_notional
                        .checked_add(n)
                        .unwrap_or(foreign_open_buy_notional);
                }
                if open.remaining_quantity.is_positive() {
                    let held_q = symbol_qty.get(&open_sym).copied().unwrap_or(FixedDecimal::ZERO);
                    let abs_sh = if held_q.is_negative() {
                        held_q.abs().unwrap_or(FixedDecimal::ZERO)
                    } else {
                        FixedDecimal::ZERO
                    };
                    if open.remaining_quantity > abs_sh {
                        let open_part = open
                            .remaining_quantity
                            .checked_sub(abs_sh)
                            .unwrap_or(FixedDecimal::ZERO);
                        let open_part_notional = if abs_sh.is_zero() {
                            Some(n)
                        } else {
                            let px = open
                                .limit_price
                                .or_else(|| spot_prices.get(&open_sym).copied());
                            px.and_then(|p| {
                                open_part
                                    .checked_mul(p)
                                    .and_then(|v| v.checked_mul(open.asset_type.contract_multiplier()))
                                    .ok()
                            })
                        };
                        if let Some(open_mv) = open_part_notional.filter(|v| v.is_positive()) {
                            let target_mv = if is_agent_owned {
                                agent_open_opening_mv_by_sym
                                    .entry(open_sym.clone())
                                    .or_insert(FixedDecimal::ZERO)
                            } else {
                                symbol_mv
                                    .entry(open_sym.clone())
                                    .or_insert(FixedDecimal::ZERO)
                            };
                            match target_mv.checked_add(open_mv) {
                                Ok(sum) => *target_mv = sum,
                                Err(_) => {
                                    open_mv_overflow_roots
                                        .insert(symbol_underlying_root(&open_sym));
                                }
                            }
                            let open_is_bullish = if open.asset_type == AssetType::Option {
                                let is_put = parse_occ_option_symbol_full(&open_sym)
                                    .map(|(_, t, _, _)| t == "PUT")
                                    .unwrap_or(false);
                                let root = symbol_underlying_root(&open_sym);
                                let is_inv = sym_inverse_flag(&root, ctx) == Some(true);
                                option_is_economically_bullish(is_put, false, is_inv)
                            } else {
                                sym_inverse_flag(&open_sym, ctx) != Some(true)
                            };
                            if open_is_bullish {
                                match net_long_usd.checked_add(open_mv) {
                                    Ok(sum) => net_long_usd = sum,
                                    Err(_) => net_long_overflow = true,
                                }
                            }
                        }
                    }
                }
            }
        } else if open.side == OrderSide::Sell && open.remaining_quantity.is_positive() {
            let rem_long = remaining_long_by_sym
                .entry(open_sym.clone())
                .or_insert(FixedDecimal::ZERO);
            let closed = (*rem_long).min(open.remaining_quantity);
            *rem_long = rem_long.checked_sub(closed).unwrap_or(FixedDecimal::ZERO);
            let opening_qty = open
                .remaining_quantity
                .checked_sub(closed)
                .unwrap_or(FixedDecimal::ZERO);
            if opening_qty.is_positive() {
                let mut open_sell_is_covered_call = false;
                if open.asset_type == AssetType::Option {
                    if let Some((root, occ_type, _, _)) = parse_occ_option_symbol_full(&open_sym) {
                        if occ_type == "CALL" {
                            if let Ok(shares) = opening_qty
                                .checked_mul(AssetType::Option.contract_multiplier())
                            {
                                let cur_long_shares = symbol_qty
                                    .get(&root)
                                    .copied()
                                    .unwrap_or(FixedDecimal::ZERO)
                                    .max(FixedDecimal::ZERO);
                                let enc_entry = encumbered_short_call_shares
                                    .entry(root)
                                    .or_insert(FixedDecimal::ZERO);
                                let free_shares = cur_long_shares
                                    .checked_sub(*enc_entry)
                                    .unwrap_or(FixedDecimal::ZERO)
                                    .max(FixedDecimal::ZERO);
                                if free_shares >= shares {
                                    open_sell_is_covered_call = true;
                                }
                                *enc_entry = enc_entry.checked_add(shares).unwrap_or(*enc_entry);
                            }
                        }
                    }
                }
                let open_sell_mv = if open.asset_type == AssetType::Option {
                    let strike_val = parse_occ_option_symbol_full(&open_sym)
                        .map(|(_, _, strike_dec, _)| strike_dec)
                        .or(open.limit_price)
                        .or_else(|| spot_prices.get(&open_sym).copied());
                    strike_val.and_then(|px| {
                        opening_qty
                            .checked_mul(px)
                            .and_then(|v| v.checked_mul(AssetType::Option.contract_multiplier()))
                            .ok()
                    })
                } else if closed.is_zero() {
                    open.notional.filter(|n| n.is_positive()).or_else(|| {
                        let px = open
                            .limit_price
                            .or_else(|| spot_prices.get(&open_sym).copied())?;
                        opening_qty
                            .checked_mul(px)
                            .and_then(|v| v.checked_mul(open.asset_type.contract_multiplier()))
                            .ok()
                    })
                } else {
                    let px = open
                        .limit_price
                        .or_else(|| spot_prices.get(&open_sym).copied());
                    px.and_then(|p| {
                        opening_qty
                            .checked_mul(p)
                            .and_then(|v| v.checked_mul(open.asset_type.contract_multiplier()))
                            .ok()
                    })
                };
                if let Some(open_mv) = open_sell_mv.filter(|v| v.is_positive()) {
                    if !open_sell_is_covered_call {
                        let target_mv = if is_agent_owned {
                            agent_open_opening_mv_by_sym
                                .entry(open_sym.clone())
                                .or_insert(FixedDecimal::ZERO)
                        } else {
                            symbol_mv
                                .entry(open_sym.clone())
                                .or_insert(FixedDecimal::ZERO)
                        };
                        match target_mv.checked_add(open_mv) {
                            Ok(sum) => *target_mv = sum,
                            Err(_) => {
                                open_mv_overflow_roots.insert(symbol_underlying_root(&open_sym));
                            }
                        }
                    }
                    let open_is_bullish = if open.asset_type == AssetType::Option {
                        let is_put = parse_occ_option_symbol_full(&open_sym)
                            .map(|(_, t, _, _)| t == "PUT")
                            .unwrap_or(false);
                        let root = symbol_underlying_root(&open_sym);
                        let is_inv = sym_inverse_flag(&root, ctx) == Some(true);
                        option_is_economically_bullish(is_put, true, is_inv)
                    } else {
                        sym_inverse_flag(&open_sym, ctx) == Some(true)
                    };
                    if open_is_bullish {
                        match net_long_usd.checked_add(open_mv) {
                            Ok(sum) => net_long_usd = sum,
                            Err(_) => net_long_overflow = true,
                        }
                    }
                }
            }
        }
    }

    let mut orders_today = ctx
        .daily_stats
        .map_or(0, |d| d.orders_submitted_today);
    let mut daily_gross_notional = ctx
        .daily_stats
        .map_or(FixedDecimal::ZERO, |d| d.gross_notional_today_usd);
    let mut approved_symbols_in_cycle: BTreeSet<String> = BTreeSet::new();
    let effective_opening_invested_cap = policy.effective_headroom_invested_cap_usd();
    let mut cumulative_invested_cap_result: Option<Result<FixedDecimal, String>> =
        effective_opening_invested_cap.map(|cap| {
            if cap.is_negative() {
                Err(format!("target_invested_cap_usd ({cap}) must be non-negative"))
            } else {
                compute_current_invested_usd(snapshot, ctx.open_orders, spot_prices)
            }
        });

    for mut order in orders {
        order.symbol = canonicalize_symbol(&order.symbol);
        // 1. P0-5: Strict symbol charset validation
        if !is_valid_symbol_charset(&order.symbol) {
            rejected.push(reject(
                order,
                "INVALID_SYMBOL",
                "order symbol violates strict charset ^[A-Z][A-Z0-9.\\-]{0,20}$",
            ));
            continue;
        }

        // 2. P1-8: Optional managed-symbols allowlist
        if let Some(allowed) = ctx.managed_symbols_allowlist {
            let sym_allowed = allowed.contains(&order.symbol)
                || parse_occ_option_symbol_full(&order.symbol)
                    .is_some_and(|(root, _, _, _)| allowed.contains(&root));
            if !sym_allowed {
                let sym = order.symbol.clone();
                rejected.push(reject(
                    order,
                    "SYMBOL_NOT_MANAGED",
                    &format!(
                        "symbol {sym} is outside configured managed symbol universe (manage_only_configured_symbols=true)"
                    ),
                ));
                continue;
            }
        }

        // 3. P0-9: Account health preflight
        if !account_healthy {
            rejected.push(reject(
                order,
                "ACCOUNT_NOT_TRADEABLE",
                &format!(
                    "broker account not healthy/active (status={}, trading_blocked={}, account_blocked={}, transfers_blocked={}, trade_suspended_by_user={})",
                    snapshot.account_status,
                    snapshot.trading_blocked,
                    snapshot.account_blocked,
                    snapshot.transfers_blocked,
                    snapshot.trade_suspended_by_user
                ),
            ));
            continue;
        }

        // 4. P1-6: Max 1 order per symbol per cycle (blocks same-cycle duplicate & dependent order races)
        if approved_symbols_in_cycle.contains(&order.symbol) {
            let sym = order.symbol.clone();
            rejected.push(reject(
                order,
                "DUPLICATE_SYMBOL_IN_CYCLE",
                &format!("at most 1 order per symbol ({sym}) is permitted per cycle"),
            ));
            continue;
        }

        if approved.len() >= policy.max_orders_per_cycle {
            let max_o = policy.max_orders_per_cycle;
            rejected.push(reject(
                order,
                "MAX_ORDERS_PER_CYCLE",
                &format!("exceeds max_orders_per_cycle limit ({max_o})"),
            ));
            continue;
        }

        if !order.quantity.is_positive() {
            rejected.push(reject(
                order,
                "INVALID_QUANTITY",
                "order quantity must be strictly positive",
            ));
            continue;
        }

        // Determine current held qty & whether order is strictly risk-reducing
        let held_qty = symbol_qty
            .get(&order.symbol)
            .copied()
            .unwrap_or(FixedDecimal::ZERO);
        let held_long = held_qty.max(FixedDecimal::ZERO);
        let abs_short = if held_qty.is_negative() {
            held_qty.abs().unwrap_or(FixedDecimal::ZERO)
        } else {
            FixedDecimal::ZERO
        };

        // P1-6: PositionIntentKind enforcement (prevent SELL_TO_CLOSE flipping short or BUY_TO_CLOSE flipping long)
        if let Some(intent_kind) = order.position_intent {
            let intent_err = match (order.side, intent_kind) {
                (OrderSide::Sell, PositionIntentKind::SellToClose) if order.quantity > held_long => {
                    Some(format!(
                        "SELL_TO_CLOSE quantity {} exceeds held long quantity {held_long}",
                        order.quantity
                    ))
                }
                (OrderSide::Buy, PositionIntentKind::BuyToClose) if order.quantity > abs_short => {
                    Some(format!(
                        "BUY_TO_CLOSE quantity {} exceeds held short quantity {abs_short}",
                        order.quantity
                    ))
                }
                (OrderSide::Buy, PositionIntentKind::SellToOpen | PositionIntentKind::SellToClose)
                | (OrderSide::Sell, PositionIntentKind::BuyToOpen | PositionIntentKind::BuyToClose) => {
                    Some(format!(
                        "side {:?} conflicts with position_intent {:?}",
                        order.side, intent_kind
                    ))
                }
                _ => None,
            };
            if let Some(msg) = intent_err {
                rejected.push(reject(order, "POSITION_INTENT_MISMATCH", &msg));
                continue;
            }
        }

        let is_risk_reducing = match order.side {
            OrderSide::Sell => {
                held_long.is_positive()
                    && order.quantity <= held_long
                    && order.position_intent != Some(PositionIntentKind::SellToOpen)
            }
            OrderSide::Buy => {
                abs_short.is_positive()
                    && order.quantity <= abs_short
                    && order.position_intent != Some(PositionIntentKind::BuyToOpen)
            }
        };

        // 5. P0-11: Local kill-switch & daily drawdown circuit breakers
        if ctx.kill_switch_active && (!is_risk_reducing || !ctx.kill_switch_allow_risk_reducing) {
            rejected.push(reject(
                order,
                "KILL_SWITCH_ACTIVE",
                "local kill-switch is engaged; opening/non-exempt orders are halted",
            ));
            continue;
        }
        if daily_drawdown_tripped && !is_risk_reducing {
            let dd_msg = daily_drawdown_status.reason.clone().unwrap_or_else(|| {
                format!(
                    "daily drawdown breach halted opening orders (equity={equity_nav}, last_equity={}, limit={})",
                    snapshot.last_equity, policy.max_daily_drawdown_pct
                )
            });
            rejected.push(reject(order, "DAILY_DRAWDOWN_LIMIT_EXCEEDED", &dd_msg));
            continue;
        }
        if policy.block_entries_on_ground_truth_unavailable.unwrap_or(true)
            && ctx.ground_truth_unavailable
            && !is_risk_reducing
        {
            rejected.push(reject(
                order,
                "GROUND_TRUTH_UNAVAILABLE",
                "platform ground truth unavailable (fail closed on opening entries)",
            ));
            continue;
        }

        // 6. P0-9: FINRA Rule 4210 PDT lockout protection uses prior-session closing `last_equity`
        //    (clamped with intraday `equity_nav` when `last_equity > 0`; fails closed when absent).
        let pdt_equity = if snapshot.last_equity.is_positive() {
            snapshot.last_equity.min(equity_nav)
        } else {
            FixedDecimal::ZERO
        };
        if policy.enforce_pdt_guard
            && !is_risk_reducing
            && pdt_equity < pdt_min_equity
            && (snapshot.pattern_day_trader || snapshot.daytrade_count >= 3)
        {
            rejected.push(reject(
                order,
                "PDT_LOCKOUT_PROTECTION",
                &format!(
                    "FINRA PDT guard blocked opening trade: last_equity {} / equity {} < $25,000 with pattern_day_trader={} and daytrade_count={}",
                    snapshot.last_equity, equity_nav, snapshot.pattern_day_trader, snapshot.daytrade_count
                ),
            ));
            continue;
        }

        // 7. P0-3: Unconditional OCC Option Gate & Contract Integrity
        let occ_parsed = parse_occ_option_symbol_full(&order.symbol);
        if occ_parsed.is_some() && order.asset_type != AssetType::Option {
            rejected.push(reject(
                order,
                "ASSET_TYPE_MISMATCH",
                "OCC-formatted option symbol cannot be submitted with non-OPTION asset_type",
            ));
            continue;
        }

        let mut parsed_occ_root: Option<String> = None;
        if order.asset_type == AssetType::Option {
            if !policy.allow_options && !is_risk_reducing {
                rejected.push(reject(
                    order,
                    "OPTIONS_DISALLOWED",
                    "options trading is disabled by RiskPolicy",
                ));
                continue;
            }
            if snapshot.options_trading_level == Some(0) {
                rejected.push(reject(
                    order,
                    "OPTIONS_LEVEL_INSUFFICIENT",
                    "broker account options_trading_level is 0 (options disabled)",
                ));
                continue;
            }
            if !order.quantity.is_whole_integer() || order.quantity < FixedDecimal::ONE {
                rejected.push(reject(
                    order,
                    "INVALID_OPTION_QUANTITY",
                    "option orders require whole integer contract quantity >= 1",
                ));
                continue;
            }
            let Some((occ_root, occ_type, occ_strike, occ_exp)) = occ_parsed else {
                rejected.push(reject(
                    order,
                    "INVALID_OPTION_CONTRACT",
                    "OPTION order requires a valid OCC-formatted contract symbol",
                ));
                continue;
            };
            let opt_type_ok = order
                .option_type
                .as_deref()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case(&occ_type));
            let strike_ok = order.strike == Some(occ_strike);
            let exp_ok = order
                .expiration
                .as_deref()
                .is_some_and(|e| e.trim() == occ_exp);
            if !opt_type_ok || !strike_ok || !exp_ok {
                rejected.push(reject(
                    order,
                    "INVALID_OPTION_CONTRACT",
                    &format!(
                        "option contract metadata must exactly match OCC symbol ({occ_type}, strike={occ_strike}, expiration={occ_exp})"
                    ),
                ));
                continue;
            }
            let Ok(exp_date) = NaiveDate::parse_from_str(&occ_exp, "%Y-%m-%d") else {
                rejected.push(reject(
                    order,
                    "INVALID_OPTION_CONTRACT",
                    &format!("invalid option expiration date `{occ_exp}`"),
                ));
                continue;
            };
            if exp_date < today_et || (exp_date == today_et && !is_risk_reducing) {
                rejected.push(reject(
                    order,
                    "OPTION_DTE_TOO_SHORT",
                    &format!(
                        "option expiration {exp_date} is ineligible for today ET {today_et} (expired blocked; opening orders require >= 1 DTE)"
                    ),
                ));
                continue;
            }
            parsed_occ_root = Some(occ_root);
        }

        // 8. Order-type validation, stop-limit direction/buffer & tick alignment (P0-5, P1-6)
        match order.order_type {
            OrderType::Market => {
                if !policy.allow_market_orders {
                    rejected.push(reject(
                        order,
                        "MARKET_ORDER_DISALLOWED",
                        "MARKET orders are disabled by RiskPolicy",
                    ));
                    continue;
                }
                if order.limit_price.is_some() {
                    rejected.push(reject(
                        order,
                        "INVALID_ORDER_FIELDS",
                        "MARKET order must not specify a limit_price",
                    ));
                    continue;
                }
            }
            OrderType::Stop => {
                if !policy.allow_stop_market_orders {
                    rejected.push(reject(
                        order,
                        "STOP_MARKET_ORDER_DISALLOWED",
                        "STOP (stop-market) orders are disabled by RiskPolicy; use LIMIT or STOP_LIMIT",
                    ));
                    continue;
                }
                if !order.stop_price.is_some_and(FixedDecimal::is_positive) {
                    rejected.push(reject(
                        order,
                        "INVALID_STOP_PRICE",
                        "STOP order requires positive stop_price",
                    ));
                    continue;
                }
            }
            OrderType::Limit => {
                if !order.limit_price.is_some_and(FixedDecimal::is_positive) {
                    rejected.push(reject(
                        order,
                        "INVALID_LIMIT_PRICE",
                        "LIMIT order requires positive limit_price",
                    ));
                    continue;
                }
            }
            OrderType::StopLimit => {
                let (Some(stop_px), Some(lim_px)) = (
                    order.stop_price.filter(|p| p.is_positive()),
                    order.limit_price.filter(|p| p.is_positive()),
                ) else {
                    rejected.push(reject(
                        order,
                        "INVALID_STOP_LIMIT_PRICE",
                        "STOP_LIMIT order requires positive limit_price and stop_price",
                    ));
                    continue;
                };
                if let Err(msg) = validate_stop_limit_direction_and_buffer(
                    order.side,
                    order.asset_type,
                    stop_px,
                    lim_px,
                ) {
                    rejected.push(reject(order, "INVALID_STOP_LIMIT_BUFFER", &msg));
                    continue;
                }
            }
        }

        if let Some(lim_px) = order.limit_price {
            let tick = required_price_tick(order.asset_type, &order.symbol, lim_px);
            if !lim_px.is_tick_aligned(tick) {
                rejected.push(reject(
                    order,
                    "INVALID_PRICE_TICK",
                    &format!("limit_price {lim_px} is not aligned to required tick increment {tick}"),
                ));
                continue;
            }
        }
        if let Some(stop_px) = order.stop_price {
            let tick = required_price_tick(order.asset_type, &order.symbol, stop_px);
            if !stop_px.is_tick_aligned(tick) {
                rejected.push(reject(
                    order,
                    "INVALID_PRICE_TICK",
                    &format!("stop_price {stop_px} is not aligned to required tick increment {tick}"),
                ));
                continue;
            }
        }

        // 8b. Mandatory Broker-Native Bracket Protection & Exit Leg Structural Validation
        let eff_tif = order
            .time_in_force
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("day")
            .to_ascii_lowercase();
        if order.asset_type == AssetType::Option {
            if order.order_class.is_some_and(|c| c != OrderClass::Simple) {
                rejected.push(reject(
                    order,
                    "OPTION_BRACKET_UNSUPPORTED",
                    "Options do not support broker-native order_class=bracket/oco/oto; use order_class=simple with time_in_force=day and take_profit_price (plus optional stop_loss_price) for automatic post-fill exit placement",
                ));
                continue;
            }
            // Validate post-fill exit target/stop prices on Simple option entries so
            // `ExitOrderManager` can immediately place `SELL_TO_CLOSE` limit exits on fill.
            if let Some(tp_px) = order.take_profit_price {
                if !tp_px.is_positive() {
                    rejected.push(reject(
                        order,
                        "INVALID_EXIT_TARGET_PRICE",
                        "option take_profit_price must be strictly positive",
                    ));
                    continue;
                }
                let tp_tick = required_price_tick(order.asset_type, &order.symbol, tp_px);
                if !tp_px.is_tick_aligned(tp_tick) {
                    rejected.push(reject(
                        order,
                        "INVALID_PRICE_TICK",
                        &format!(
                            "option take_profit_price {tp_px} is not aligned to required tick increment {tp_tick}"
                        ),
                    ));
                    continue;
                }
                if order.side == OrderSide::Buy
                    && !is_risk_reducing
                    && order.limit_price.is_some_and(|lp| tp_px <= lp)
                {
                    rejected.push(reject(
                        order,
                        "INVALID_BRACKET_GEOMETRY",
                        &format!(
                            "option take_profit_price ({tp_px}) must exceed entry limit_price"
                        ),
                    ));
                    continue;
                }
            }
            if let Some(sl_px) = order.stop_loss_price {
                if !sl_px.is_positive() {
                    rejected.push(reject(
                        order,
                        "INVALID_EXIT_STOP_PRICE",
                        "option stop_loss_price must be strictly positive",
                    ));
                    continue;
                }
                let sl_tick = required_price_tick(order.asset_type, &order.symbol, sl_px);
                if !sl_px.is_tick_aligned(sl_tick) {
                    rejected.push(reject(
                        order,
                        "INVALID_PRICE_TICK",
                        &format!(
                            "option stop_loss_price {sl_px} is not aligned to required tick increment {sl_tick}"
                        ),
                    ));
                    continue;
                }
            }
            if let Some(sl_lim) = order.stop_loss_limit_price {
                if !sl_lim.is_positive() {
                    rejected.push(reject(
                        order,
                        "INVALID_EXIT_STOP_PRICE",
                        "option stop_loss_limit_price must be strictly positive",
                    ));
                    continue;
                }
                if let Some(sl_px) = order.stop_loss_price {
                    if order.side == OrderSide::Buy && sl_lim > sl_px {
                        rejected.push(reject(
                            order,
                            "INVALID_BRACKET_GEOMETRY",
                            &format!(
                                "option stop_loss_limit_price ({sl_lim}) must be <= stop_loss_price ({sl_px})"
                            ),
                        ));
                        continue;
                    }
                }
            }
        } else {
            let has_bracket_class = order.order_class == Some(OrderClass::Bracket);
            let has_any_exit_leg = order.take_profit_price.is_some()
                || order.stop_loss_price.is_some()
                || order.stop_loss_limit_price.is_some();
            let deferred_auto_exit_simple = policy.auto_place_exit_orders
                && !has_bracket_class
                && (!ctx.broker_supports_bracket_orders || !policy.require_bracket_on_entry);

            if policy.require_bracket_on_entry && !is_risk_reducing {
                if ctx.broker_supports_bracket_orders {
                    if !has_bracket_class
                        || order.take_profit_price.is_none()
                        || order.stop_loss_price.is_none()
                    {
                        rejected.push(reject(
                            order,
                            "REQUIRE_BRACKET_ON_ENTRY",
                            "opening equity/ETF order requires atomic broker-native bracket protection (order_class=bracket with take_profit_price, stop_loss_price, and time_in_force=gtc)",
                        ));
                        continue;
                    }
                    if order.extended_hours {
                        rejected.push(reject(
                            order,
                            "BRACKET_NO_EXTENDED_HOURS",
                            "opening equity/ETF orders cannot use extended_hours=true while require_bracket_on_entry=true (Alpaca rejects native brackets in extended hours; closing orders remain allowed)",
                        ));
                        continue;
                    }
                    if eff_tif != "gtc" {
                        rejected.push(reject(
                            order,
                            "BRACKET_TIF_GTC",
                            &format!(
                                "mandatory bracket opening equity orders require time_in_force=gtc (got `{eff_tif}`) so broker-side TP/SL legs persist across sessions"
                            ),
                        ));
                        continue;
                    }
                    if !order.quantity.is_whole_integer() || order.quantity < FixedDecimal::ONE {
                        rejected.push(reject(
                            order,
                            "BRACKET_WHOLE_SHARES",
                            "mandatory bracket opening equity orders require whole-share integer quantity >= 1",
                        ));
                        continue;
                    }
                } else if policy.auto_place_exit_orders {
                    // Non-bracket broker (e.g. Robinhood): still require explicit AI target & stop prices
                    // in the same opening instruction so `ExitOrderManager` places exits immediately on fill.
                    if order.take_profit_price.is_none() || order.stop_loss_price.is_none() {
                        rejected.push(reject(
                            order,
                            "REQUIRE_EXIT_TARGET_ON_ENTRY",
                            "opening equity/ETF order on non-bracket broker requires take_profit_price and stop_loss_price so automatic exit orders can be placed immediately upon fill",
                        ));
                        continue;
                    }
                } else {
                    rejected.push(reject(
                        order,
                        "REQUIRE_BRACKET_ON_ENTRY",
                        "active broker does not support native brackets and auto_place_exit_orders is disabled",
                    ));
                    continue;
                }
            }

            if has_bracket_class || has_any_exit_leg {
                if !has_bracket_class && !deferred_auto_exit_simple {
                    rejected.push(reject(
                        order,
                        "INVALID_BRACKET_CLASS",
                        "take_profit_price/stop_loss_price require order_class=bracket",
                    ));
                    continue;
                }
                if has_bracket_class {
                    if order.take_profit_price.is_none() || order.stop_loss_price.is_none() {
                        rejected.push(reject(
                            order,
                            "BRACKET_LEGS_REQUIRED",
                            "bracket orders require both take_profit_price and stop_loss_price",
                        ));
                        continue;
                    }
                    if order.extended_hours {
                        rejected.push(reject(
                            order,
                            "BRACKET_NO_EXTENDED_HOURS",
                            "broker-native bracket orders do not support extended_hours=true",
                        ));
                        continue;
                    }
                    if eff_tif != "gtc" && eff_tif != "day" {
                        rejected.push(reject(
                            order,
                            "INVALID_BRACKET_TIF",
                            &format!("bracket orders require time_in_force=gtc or day (got `{eff_tif}`)"),
                        ));
                        continue;
                    }
                    if !order.quantity.is_whole_integer() || order.quantity < FixedDecimal::ONE {
                        rejected.push(reject(
                            order,
                            "BRACKET_WHOLE_SHARES",
                            "broker-native bracket orders require whole-share integer quantity >= 1",
                        ));
                        continue;
                    }
                }
                if let Some(tp_px) = order.take_profit_price {
                    if !tp_px.is_positive() {
                        rejected.push(reject(
                            order,
                            "INVALID_BRACKET_PRICE",
                            "take_profit_price must be strictly positive",
                        ));
                        continue;
                    }
                    let tp_tick = required_price_tick(order.asset_type, &order.symbol, tp_px);
                    if !tp_px.is_tick_aligned(tp_tick) {
                        rejected.push(reject(
                            order,
                            "INVALID_PRICE_TICK",
                            &format!("take_profit_price {tp_px} is not aligned to required tick increment {tp_tick}"),
                        ));
                        continue;
                    }
                }
                if let Some(sl_px) = order.stop_loss_price {
                    if !sl_px.is_positive() {
                        rejected.push(reject(
                            order,
                            "INVALID_BRACKET_PRICE",
                            "stop_loss_price must be strictly positive",
                        ));
                        continue;
                    }
                    let sl_tick = required_price_tick(order.asset_type, &order.symbol, sl_px);
                    if !sl_px.is_tick_aligned(sl_tick) {
                        rejected.push(reject(
                            order,
                            "INVALID_PRICE_TICK",
                            &format!("stop_loss_price {sl_px} is not aligned to required tick increment {sl_tick}"),
                        ));
                        continue;
                    }
                }
                if let Some(sl_lim) = order.stop_loss_limit_price {
                    if !sl_lim.is_positive() {
                        rejected.push(reject(
                            order,
                            "INVALID_BRACKET_PRICE",
                            "stop_loss_limit_price must be strictly positive",
                        ));
                        continue;
                    }
                    let sl_lim_tick = required_price_tick(order.asset_type, &order.symbol, sl_lim);
                    if !sl_lim.is_tick_aligned(sl_lim_tick) {
                        rejected.push(reject(
                            order,
                            "INVALID_PRICE_TICK",
                            &format!("stop_loss_limit_price {sl_lim} is not aligned to required tick increment {sl_lim_tick}"),
                        ));
                        continue;
                    }
                    if let Some(sl_px) = order.stop_loss_price {
                        if order.side == OrderSide::Buy && sl_lim > sl_px {
                            rejected.push(reject(
                                order,
                                "INVALID_BRACKET_GEOMETRY",
                                &format!("long stop_loss_limit_price ({sl_lim}) must be <= stop_loss_price ({sl_px})"),
                            ));
                            continue;
                        }
                        if order.side == OrderSide::Sell && sl_lim < sl_px {
                            rejected.push(reject(
                                order,
                                "INVALID_BRACKET_GEOMETRY",
                                &format!("short stop_loss_limit_price ({sl_lim}) must be >= stop_loss_price ({sl_px})"),
                            ));
                            continue;
                        }
                    }
                }
            }
        }

        // 8b. Always-ON Opposite-Side Wash-Trade Cross Guard (fail-closed across ALL modes!).
        //     Allows strictly risk-reducing closing sells to proceed to `reconcile_open_orders`
        //     when the only conflicting order is agent-owned (reconciler cancels first and re-runs
        //     Stage A with `agent_order_prefix = None`). All other opposite-side crosses fail closed!
        {
            let filtered_open: Vec<crate::broker::OpenOrder> = ctx
                .open_orders
                .iter()
                .filter(|open| {
                    let is_agent_owned = ctx
                        .agent_order_prefix
                        .is_some_and(|p| !p.is_empty() && open.client_order_id.starts_with(p));
                    !(is_risk_reducing && is_agent_owned)
                })
                .cloned()
                .collect();
            if let Some(conflict_reason) =
                crate::wash_sale::check_opposite_side_wash_trade_conflict(&order, &filtered_open)
            {
                rejected.push(reject(
                    order,
                    "WASH_TRADE_OPPOSITE_ORDER_CONFLICT",
                    &conflict_reason,
                ));
                continue;
            }
        }

        // 8c. Advisory IRS 30-Day Wash-Sale Guideline (never hard-blocks opening orders, including
        //     legacy `wash_sale_policy=block` configs). Opposite-side self-trade protection above
        //     remains strictly enforced.
        if order.side == OrderSide::Buy
            && !is_risk_reducing
            && policy.wash_sale_policy != crate::wash_sale::WashSalePolicy::Off
        {
            let ord_sym_canon = canonicalize_symbol(&order.symbol);
            if ctx.wash_sale_history_unavailable {
                tracing::warn!(
                    symbol = %ord_sym_canon,
                    "broker fill history unavailable for advisory 30-day IRS wash-sale guideline; proceeding with order"
                );
            } else if let Some(cd) = ctx.wash_sale_cooldowns.iter().find(|c| {
                crate::wash_sale::wash_sale_matches_order(&order.symbol, order.asset_type, c)
            }) {
                tracing::warn!(
                    symbol = %ord_sym_canon,
                    prior_symbol = %cd.symbol,
                    realized_loss = %cd.realized_loss,
                    loss_date_et = %cd.loss_date_et,
                    safe_reentry_date = %cd.safe_reentry_date,
                    "advisory 30-day IRS wash-sale guideline: opening BUY defers prior realized loss into replacement cost basis; allowing order"
                );
            }
        }

        // 8d. Deterministic Same-Session Anti-Churn Cooldown (prevents immediately re-entering a
        //     symbol minutes after taking profit or stopping out on the same US Eastern session).
        //     Risk-reducing closing orders remain ALWAYS allowed.
        if !is_risk_reducing
            && policy
                .same_session_reentry_cooldown_mins
                .is_some_and(|mins| mins > 0)
        {
            let order_root = symbol_underlying_root(&order.symbol);
            if let Some(cd) = ctx.same_session_closed.iter().find(|c| {
                symbols_equal(&order.symbol, &c.symbol)
                    || symbols_equal(&order_root, &c.underlying)
            }) {
                let ord_sym_canon = canonicalize_symbol(&order.symbol);
                rejected.push(reject(
                    order,
                    "SAME_SESSION_CHURN_COOLDOWN",
                    &format!(
                        "opening order on {ord_sym_canon} blocked by same-session anti-churn cooldown ({} closed at {}; {}m remaining until {})",
                        cd.symbol, cd.closed_at_utc, cd.remaining_mins, cd.cooldown_expires_at_utc
                    ),
                ));
                continue;
            }
        }

        // 9. P0-10: Market Clock & Extended-Hours / 23/5 Overnight Gate
        let tif_is_day = order
            .time_in_force
            .as_deref()
            .unwrap_or("day")
            .trim()
            .eq_ignore_ascii_case("day");
        let spec_key = parsed_occ_root.as_deref().unwrap_or(&order.symbol);
        let dash_order_sym = to_dash_alias(&order.symbol);
        let dash_spec_key = to_dash_alias(spec_key);
        let asset_spec_opt = ctx
            .asset_specs
            .get(&order.symbol)
            .or_else(|| {
                dash_order_sym
                    .as_deref()
                    .and_then(|d| ctx.asset_specs.get(d))
            })
            .or_else(|| ctx.asset_specs.get(spec_key))
            .or_else(|| {
                dash_spec_key
                    .as_deref()
                    .and_then(|d| ctx.asset_specs.get(d))
            });
        let paper_off_hours_ok = !ctx.is_live && policy.allow_off_hours_paper_orders;

        let has_complex_order_class = order
            .order_class
            .is_some_and(|c| c != OrderClass::Simple);
        if order.extended_hours {
            if order.asset_type == AssetType::Option {
                rejected.push(reject(
                    order,
                    "OPTIONS_MARKET_CLOSED",
                    "options orders cannot use extended_hours; options trade strictly during Regular hours (09:30-16:00 ET)",
                ));
                continue;
            }
            if !policy.allow_extended_hours
                || has_complex_order_class
                || order.order_type != OrderType::Limit
                || !tif_is_day
                || !order.quantity.is_whole_integer()
            {
                rejected.push(reject(
                    order,
                    "EXTENDED_HOURS_ORDER_INVALID",
                    "extended_hours orders require allow_extended_hours=true, order_class=simple, equity/ETF LIMIT, time_in_force=day, and whole share qty",
                ));
                continue;
            }
        }
        if let Some(session) = active_session {
            match session {
                MarketSession::Regular => {}
                MarketSession::PreMarket
                | MarketSession::AfterHours
                | MarketSession::Overnight => {
                    if order.asset_type == AssetType::Option && !paper_off_hours_ok {
                        rejected.push(reject(
                            order,
                            "OPTIONS_MARKET_CLOSED",
                            &format!(
                                "options orders are only permitted during Regular trading hours (09:30-16:00 ET); current session is {session}"
                            ),
                        ));
                        continue;
                    }
                    if !paper_off_hours_ok {
                        if !policy.allow_extended_hours {
                            if !is_risk_reducing || order.order_type == OrderType::Market {
                                rejected.push(reject(
                                    order,
                                    "MARKET_CLOSED",
                                    &format!(
                                        "market is in {session} extended hours and allow_extended_hours=false; opening orders blocked"
                                    ),
                                ));
                                continue;
                            }
                        } else {
                            if !order.extended_hours
                                || has_complex_order_class
                                || order.order_type != OrderType::Limit
                                || !tif_is_day
                                || !order.quantity.is_whole_integer()
                            {
                                rejected.push(reject(
                                    order,
                                    "EXTENDED_HOURS_ORDER_INVALID",
                                    &format!(
                                        "orders during {session} require extended_hours=true, order_class=simple, equity/ETF LIMIT, time_in_force=day, and whole share qty"
                                    ),
                                ));
                                continue;
                            }
                            if session == MarketSession::Overnight {
                                if let Some(spec) = asset_spec_opt {
                                    if spec.tradable
                                        && spec.status.trim().eq_ignore_ascii_case("active")
                                        && !spec.overnight_tradable
                                    {
                                        let sym = order.symbol.clone();
                                        rejected.push(reject(
                                            order,
                                            "ASSET_NOT_OVERNIGHT_TRADABLE",
                                            &format!(
                                                "asset {sym} is not eligible for 23/5 OVERNIGHT trading (overnight_tradable=false)"
                                            ),
                                        ));
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
                MarketSession::MaintenanceBreak | MarketSession::Closed => {
                    if order.asset_type == AssetType::Option && !paper_off_hours_ok {
                        rejected.push(reject(
                            order,
                            "OPTIONS_MARKET_CLOSED",
                            &format!(
                                "options orders cannot be submitted during {session}; options trade strictly during Regular hours"
                            ),
                        ));
                        continue;
                    }
                    if !paper_off_hours_ok
                        && (!is_risk_reducing
                            || order.order_type == OrderType::Market
                            || order.extended_hours)
                    {
                        rejected.push(reject(
                            order,
                            "MARKET_CLOSED",
                            &format!(
                                "market is currently {session} (clock is_open=false); opening and extended_hours orders blocked"
                            ),
                        ));
                        continue;
                    }
                }
            }
        }

        // 9b. When `auto_place_exit_orders=true` (default ON), every opening LONG option entry
        //     during an open options session MUST specify the AI's explicit `take_profit_price`
        //     in the same OrderIntent so `quantvibe-trade-gateway` & `ExitOrderManager` arm
        //     `SELL_TO_CLOSE` immediately on fill! (Checked after market-session gates so
        //     `OPTIONS_MARKET_CLOSED` still surfaces first during extended/closed hours.)
        if order.asset_type == AssetType::Option
            && policy.auto_place_exit_orders
            && !is_risk_reducing
            && order.side == OrderSide::Buy
            && order.take_profit_price.is_none()
        {
            rejected.push(reject(
                order,
                "REQUIRE_EXIT_TARGET_ON_ENTRY",
                "opening long option order requires take_profit_price in the same instruction when auto_place_exit_orders=true so resting SELL_TO_CLOSE target limit order arms automatically on fill",
            ));
            continue;
        }

        // 10. P0-10: Asset Spec Tradability / Shortability / Fractionability Preflight
        if let Some(spec) = asset_spec_opt {
            if !spec.tradable || !spec.status.trim().eq_ignore_ascii_case("active") {
                let sym = order.symbol.clone();
                rejected.push(reject(
                    order,
                    "ASSET_NOT_TRADABLE",
                    &format!(
                        "asset {sym} is not tradable (tradable={}, status={})",
                        spec.tradable, spec.status
                    ),
                ));
                continue;
            }
            if order.asset_type != AssetType::Option
                && !order.quantity.is_whole_integer()
                && !spec.fractionable
            {
                let sym = order.symbol.clone();
                let qty = order.quantity;
                rejected.push(reject(
                    order,
                    "ASSET_NOT_FRACTIONABLE",
                    &format!("asset {sym} does not support fractional quantity {qty}"),
                ));
                continue;
            }
            let opens_equity_short = order.asset_type != AssetType::Option
                && order.side == OrderSide::Sell
                && order.quantity > held_long;
            if opens_equity_short && !spec.shortable {
                let sym = order.symbol.clone();
                rejected.push(reject(
                    order,
                    "ASSET_NOT_SHORTABLE",
                    &format!("asset {sym} is not shortable on broker"),
                ));
                continue;
            }
        }

        // 11. P0-5 & P0-10: Live Quote Freshness/Spread & Mandatory Positive Verified Spot Price
        if ctx.require_live_option_quotes
            && order.asset_type == AssetType::Option
            && !is_risk_reducing
        {
            let has_two_sided_live = ctx.live_quotes.get(&order.symbol).is_some_and(|q| {
                q.bid_price.is_some_and(|p| p.is_positive())
                    && q.ask_price.is_some_and(|p| p.is_positive())
            });
            if !has_two_sided_live {
                let sym = order.symbol.clone();
                rejected.push(reject(
                    order,
                    "MISSING_LIVE_OPTION_QUOTE",
                    &format!(
                        "opening option order on {sym} requires a verified live two-sided bid/ask quote (no synthetic or one-sided option fills)"
                    ),
                ));
                continue;
            }
        }
        if let Some(live_q) = ctx.live_quotes.get(&order.symbol) {
            if let Some(ref ts_str) = live_q.timestamp_utc {
                if let Ok(ts) = DateTime::parse_from_rfc3339(ts_str.trim()) {
                    let age_secs = ctx
                        .now_utc
                        .signed_duration_since(ts.with_timezone(&Utc))
                        .num_seconds();
                    if !is_risk_reducing && age_secs > effective_max_quote_age_seconds as i64 {
                        rejected.push(reject(
                            order,
                            "STALE_QUOTE",
                            &format!(
                                "live quote age {age_secs}s exceeds max_quote_age_seconds {effective_max_quote_age_seconds}s"
                            ),
                        ));
                        continue;
                    }
                }
            }
            if let (Some(bid), Some(ask)) = (
                live_q.bid_price.filter(|p| p.is_positive()),
                live_q.ask_price.filter(|p| p.is_positive()),
            ) {
                if ask < bid {
                    rejected.push(reject(
                        order,
                        "CROSSED_QUOTE",
                        &format!("live quote is crossed (bid {bid} > ask {ask})"),
                    ));
                    continue;
                }
                let two = FixedDecimal::from_i64(2).unwrap();
                let spread_ok = ask
                    .checked_sub(bid)
                    .and_then(|diff| {
                        bid.checked_add(ask)
                            .and_then(|sum| sum.checked_div(two))
                            .and_then(|mid| FixedDecimal::pct_ratio(diff, mid))
                    });
                let effective_spread_cap = if order.asset_type == AssetType::Option {
                    policy.max_option_spread_pct
                } else {
                    policy.max_quote_spread_pct
                };
                match spread_ok {
                    Ok(spread_ratio) if !is_risk_reducing && spread_ratio > effective_spread_cap => {
                        rejected.push(reject(
                            order,
                            "EXCESSIVE_QUOTE_SPREAD",
                            &format!(
                                "live bid-ask spread {spread_ratio} exceeds cap {effective_spread_cap}"
                            ),
                        ));
                        continue;
                    }
                    Err(e) => {
                        rejected.push(reject(
                            order,
                            "ARITHMETIC_ERROR",
                            &format!("failed spread calculation: {e}"),
                        ));
                        continue;
                    }
                    _ => {}
                }
            }
        }

        let spot_opt = spot_prices
            .get(&order.symbol)
            .copied()
            .filter(|p| p.is_positive())
            .or_else(|| {
                ctx.live_quotes.get(&order.symbol).and_then(|q| {
                    match (
                        q.bid_price.filter(|p| p.is_positive()),
                        q.ask_price.filter(|p| p.is_positive()),
                    ) {
                        (Some(b), Some(a)) => b
                            .checked_add(a)
                            .and_then(|s| s.checked_div(FixedDecimal::from_i64(2).unwrap()))
                            .ok(),
                        _ => q.last_price.filter(|p| p.is_positive()),
                    }
                })
            })
            .or_else(|| {
                snapshot
                    .positions
                    .iter()
                    .find(|p| symbols_equal(&p.symbol, &order.symbol))
                    .map(|p| p.mark_price)
                    .filter(|p| p.is_positive())
            });

        let live_q_opt = ctx.live_quotes.get(&order.symbol);
        let is_zero_bid_option_exit = is_risk_reducing
            && order.asset_type == AssetType::Option
            && order.side == OrderSide::Sell
            && order.order_type == OrderType::Limit
            && order.limit_price.is_some_and(FixedDecimal::is_positive)
            && live_q_opt.is_some_and(|q| q.bid_price.is_none_or(|b| !b.is_positive()));

        // P0-5: FAIL CLOSED if verified positive spot price is missing (NEVER bypass collar using LLM limit_price!),
        // except when closing a strictly risk-reducing zero-bid long option via a positive limit order.
        let Some(spot_px) = spot_opt.or_else(|| {
            if is_zero_bid_option_exit {
                live_q_opt
                    .and_then(|q| q.ask_price.filter(|p| p.is_positive()))
                    .or(order.limit_price)
            } else {
                None
            }
        }) else {
            let sym = order.symbol.clone();
            rejected.push(reject(
                order,
                "MISSING_SPOT_PRICE",
                &format!("no verified positive spot/live quote price available for {sym}"),
            ));
            continue;
        };

        // Limit price collar check against verified spot price in exact FixedDecimal arithmetic
        if let Some(limit_px) = order.limit_price {
            let inside_nbbo_exit = is_risk_reducing
                && order.order_type == OrderType::Limit
                && live_q_opt.is_some_and(|q| {
                    matches!(
                        (
                            q.bid_price.filter(|p| p.is_positive()),
                            q.ask_price.filter(|p| p.is_positive()),
                        ),
                        (Some(b), Some(a)) if b <= a && limit_px >= b && limit_px <= a
                    )
                });
            let check_collar = match order.order_type {
                OrderType::Limit => !inside_nbbo_exit,
                // Opening stop-limit orders also obey collar; protective risk-reducing stops already validated buffer above
                OrderType::StopLimit => !is_risk_reducing,
                _ => false,
            };
            if check_collar {
                let zero_bid_floor_ok = if is_zero_bid_option_exit {
                    let penny = FixedDecimal::from_str_exact("0.01").unwrap();
                    let upper_ref = live_q_opt
                        .and_then(|q| q.ask_price.filter(|p| p.is_positive()))
                        .map_or(spot_px, |ask| spot_px.max(ask));
                    let max_allowed = FixedDecimal::ONE
                        .checked_add(policy.max_limit_collar_pct)
                        .and_then(|m| upper_ref.checked_mul(m));
                    max_allowed.is_ok_and(|hi| limit_px >= penny && limit_px <= hi)
                } else {
                    false
                };
                if !zero_bid_floor_ok {
                    let collar_check = limit_px
                        .checked_sub(spot_px)
                        .and_then(FixedDecimal::abs)
                        .and_then(|diff| FixedDecimal::pct_ratio(diff, spot_px));
                    match collar_check {
                        Ok(collar_ratio) if collar_ratio > policy.max_limit_collar_pct => {
                            rejected.push(reject(
                                order,
                                "LIMIT_COLLAR_EXCEEDED",
                                &format!(
                                    "limit price {limit_px} deviates {collar_ratio} from spot {spot_px}, exceeding collar {}",
                                    policy.max_limit_collar_pct
                                ),
                            ));
                            continue;
                        }
                        Err(e) => {
                            rejected.push(reject(
                                order,
                                "ARITHMETIC_ERROR",
                                &format!("failed collar check: {e}"),
                            ));
                            continue;
                        }
                        _ => {}
                    }
                }
            }
        }

        // P0-5: MARKET orders are ALWAYS valued at live spot; LIMIT/STOP_LIMIT at limit_price.
        let effective_price = match order.order_type {
            OrderType::Market | OrderType::Stop => spot_px,
            OrderType::Limit | OrderType::StopLimit => order.limit_price.unwrap_or(spot_px),
        };

        // 11b. Bracket / Post-Fill Exit Target Directional Geometry, Collar, and Reward-to-Risk Validation
        if order.asset_type == AssetType::Option {
            if let Some(tp_px) = order.take_profit_price {
                if order.side == OrderSide::Buy && tp_px <= effective_price {
                    rejected.push(reject(
                        order,
                        "INVALID_BRACKET_GEOMETRY",
                        &format!(
                            "long option take_profit_price ({tp_px}) must exceed entry price ({effective_price})"
                        ),
                    ));
                    continue;
                }
            }
            if let Some(sl_px) = order.stop_loss_price {
                if order.side == OrderSide::Buy && sl_px >= effective_price {
                    rejected.push(reject(
                        order,
                        "INVALID_BRACKET_GEOMETRY",
                        &format!(
                            "long option stop_loss_price ({sl_px}) must be below entry price ({effective_price})"
                        ),
                    ));
                    continue;
                }
            }
        } else if order.order_class == Some(OrderClass::Bracket)
            || (order.take_profit_price.is_some() && order.stop_loss_price.is_some())
        {
            if let (Some(tp_px), Some(sl_px)) = (order.take_profit_price, order.stop_loss_price) {
                let entry_tick = required_price_tick(order.asset_type, &order.symbol, effective_price);
                let max_stop_pct = FixedDecimal::from_str_exact("0.50").unwrap();
                let max_tp_pct = FixedDecimal::from_str_exact("3.00").unwrap();
                let min_rr = FixedDecimal::from_str_exact("0.50").unwrap();
                let (geom_ok, risk, reward, check_tp_collar) = match order.side {
                    OrderSide::Buy => (
                        sl_px < effective_price && effective_price < tp_px,
                        effective_price
                            .checked_sub(sl_px)
                            .unwrap_or(FixedDecimal::ZERO),
                        tp_px
                            .checked_sub(effective_price)
                            .unwrap_or(FixedDecimal::ZERO),
                        true,
                    ),
                    OrderSide::Sell => (
                        tp_px < effective_price && effective_price < sl_px,
                        sl_px
                            .checked_sub(effective_price)
                            .unwrap_or(FixedDecimal::ZERO),
                        effective_price
                            .checked_sub(tp_px)
                            .unwrap_or(FixedDecimal::ZERO),
                        false,
                    ),
                };
                if !geom_ok || risk < entry_tick || reward < entry_tick {
                    let ord_side = order.side;
                    rejected.push(reject(
                        order,
                        "INVALID_BRACKET_GEOMETRY",
                        &format!(
                            "bracket legs fail directional/tick spacing around entry {effective_price}: side={ord_side:?}, take_profit={tp_px}, stop_loss={sl_px}, min_tick={entry_tick}"
                        ),
                    ));
                    continue;
                }
                if let Ok(stop_pct) = FixedDecimal::pct_ratio(risk, effective_price) {
                    if stop_pct > max_stop_pct {
                        rejected.push(reject(
                            order,
                            "BRACKET_STOP_COLLAR_EXCEEDED",
                            &format!(
                                "bracket stop distance ({stop_pct}) exceeds maximum protective stop collar 0.50 around entry {effective_price}"
                            ),
                        ));
                        continue;
                    }
                }
                if check_tp_collar {
                    if let Ok(tp_pct) = FixedDecimal::pct_ratio(reward, effective_price) {
                        if tp_pct > max_tp_pct {
                            rejected.push(reject(
                                order,
                                "BRACKET_TP_COLLAR_EXCEEDED",
                                &format!(
                                    "bracket take-profit distance ({tp_pct}) exceeds maximum target collar 3.00 around entry {effective_price}"
                                ),
                            ));
                            continue;
                        }
                    }
                }
                if let Ok(rr) = FixedDecimal::pct_ratio(reward, risk) {
                    if rr < min_rr {
                        rejected.push(reject(
                            order,
                            "BRACKET_RISK_REWARD_TOO_LOW",
                            &format!(
                                "bracket reward-to-risk ratio ({rr}) is below minimum 0.50 (reward={reward}, risk={risk})"
                            ),
                        ));
                        continue;
                    }
                }
            }
        }

        let notional = match order
            .quantity
            .checked_mul(effective_price)
            .and_then(|v| v.checked_mul(order.asset_type.contract_multiplier()))
        {
            Ok(n) if n.is_positive() => n,
            _ => {
                rejected.push(reject(
                    order,
                    "INVALID_NOTIONAL",
                    "order notional computation overflowed or was non-positive",
                ));
                continue;
            }
        };

        // Compute resting open-buy commitment excluding agent-owned open orders on THIS symbol
        // (which will be cancelled/replaced in reconciliation).
        let other_agent_open_buys: FixedDecimal = agent_open_buy_by_sym
            .iter()
            .filter(|(k, _)| *k != &order.symbol)
            .fold(FixedDecimal::ZERO, |acc, (_, &v)| {
                acc.checked_add(v).unwrap_or(acc)
            });
        let committed_open_buys = foreign_open_buy_notional
            .checked_add(other_agent_open_buys)
            .unwrap_or(foreign_open_buy_notional);
        let available_buy_funds = base_buy_funds
            .checked_sub(committed_open_buys)
            .unwrap_or(FixedDecimal::ZERO)
            .checked_sub(spent_buy_funds)
            .unwrap_or(FixedDecimal::ZERO)
            .max(FixedDecimal::ZERO);

        // Daily order count cap (P0-11) — exempt strictly risk-reducing closing exits
        if !is_risk_reducing
            && policy.max_orders_per_day > 0
            && orders_today >= policy.max_orders_per_day
        {
            let cap = policy.max_orders_per_day;
            rejected.push(reject(
                order,
                "MAX_ORDERS_PER_DAY_EXCEEDED",
                &format!("daily order count {orders_today} reached max_orders_per_day ({cap})"),
            ));
            continue;
        }

        // Track exposure notional actually incurred by this order (short options use strike collateral!)
        let mut order_exposure_notional = notional;
        let mut order_cap_exposure_notional: Option<FixedDecimal> = None;

        let is_covered_call_for_regime = order.asset_type == AssetType::Option
            && order.side == OrderSide::Sell
            && order
                .option_type
                .as_deref()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("CALL"))
            && order.quantity > held_long
            && {
                let new_short_qty = order.quantity.checked_sub(held_long).unwrap_or(FixedDecimal::ZERO);
                let occ_root = parsed_occ_root.clone().unwrap_or_default();
                let needed_shares = new_short_qty
                    .checked_mul(AssetType::Option.contract_multiplier())
                    .unwrap_or(FixedDecimal::ZERO);
                let underlying_long = symbol_qty
                    .get(&occ_root)
                    .copied()
                    .unwrap_or(FixedDecimal::ZERO)
                    .max(FixedDecimal::ZERO);
                let already_encumbered = encumbered_short_call_shares
                    .get(&occ_root)
                    .copied()
                    .unwrap_or(FixedDecimal::ZERO);
                let free_shares = underlying_long
                    .checked_sub(already_encumbered)
                    .unwrap_or(FixedDecimal::ZERO)
                    .max(FixedDecimal::ZERO);
                needed_shares.is_positive() && free_shares >= needed_shares
            };
        let order_net_long_delta = if !is_risk_reducing {
            match check_regime_policy_gate(
                &regime_guidance,
                &order,
                RegimeGateOrderInput {
                    held_long,
                    abs_short,
                    is_covered_call: is_covered_call_for_regime,
                    order_notional: notional,
                    equity_nav,
                    current_net_long_usd: net_long_usd,
                    net_long_overflow,
                },
                ctx,
            ) {
                Ok(delta) => delta,
                Err((code, msg)) => {
                    rejected.push(reject(order, code, &msg));
                    continue;
                }
            }
        } else {
            FixedDecimal::ZERO
        };

        let pre_match_spent = spent_buy_funds;
        let pre_match_bp = remaining_buying_power;
        let pre_match_gross = gross_exposure;
        let pre_match_opt_mv = options_mv;
        let pre_match_sym_mv = symbol_mv.get(&order.symbol).copied();
        let pre_match_sym_qty = symbol_qty.get(&order.symbol).copied();
        let pre_match_root = symbol_underlying_root(&order.symbol);
        let pre_match_encumbered = encumbered_short_call_shares.get(&pre_match_root).copied();

        match order.side {
            OrderSide::Buy => {
                let existing_mv = symbol_mv
                    .get(&order.symbol)
                    .copied()
                    .unwrap_or(FixedDecimal::ZERO);

                if held_qty.is_negative() {
                    // Covering an existing short position (and optionally flipping net long).
                    let cover_qty = order.quantity.min(abs_short);
                    let new_long_qty = order
                        .quantity
                        .checked_sub(cover_qty)
                        .unwrap_or(FixedDecimal::ZERO);

                    let (reduced_mv, remaining_short_mv) = if cover_qty == abs_short {
                        (existing_mv, FixedDecimal::ZERO)
                    } else {
                        let ratio = FixedDecimal::pct_ratio(cover_qty, abs_short)
                            .unwrap_or(FixedDecimal::ZERO);
                        let red = existing_mv.checked_mul(ratio).unwrap_or(FixedDecimal::ZERO);
                        let rem = existing_mv
                            .checked_sub(red)
                            .unwrap_or(FixedDecimal::ZERO)
                            .max(FixedDecimal::ZERO);
                        (red, rem)
                    };

                    if new_long_qty.is_positive() {
                        if !equity_nav.is_positive() {
                            rejected.push(reject(
                                order,
                                "NON_POSITIVE_EQUITY",
                                "cannot open net long BUY position when equity_nav <= 0",
                            ));
                            continue;
                        }
                        let new_long_notional = match new_long_qty
                            .checked_mul(effective_price)
                            .and_then(|v| v.checked_mul(order.asset_type.contract_multiplier()))
                        {
                            Ok(v) => v,
                            Err(_) => {
                                rejected.push(reject(
                                    order,
                                    "ARITHMETIC_ERROR",
                                    "long flip notional overflow",
                                ));
                                continue;
                            }
                        };
                        order_exposure_notional = new_long_notional;
                        match check_target_invested_cap(
                            effective_opening_invested_cap,
                            cumulative_invested_cap_result.as_ref(),
                            new_long_notional,
                        ) {
                            Ok(added) => order_cap_exposure_notional = added,
                            Err((code, msg)) => {
                                rejected.push(reject(order, code, &msg));
                                continue;
                            }
                        }
                        if let Some(max_ord) = policy.max_order_notional_usd {
                            if new_long_notional > max_ord {
                                rejected.push(reject(
                                    order,
                                    "MAX_ORDER_NOTIONAL_EXCEEDED",
                                    &format!("opening notional {new_long_notional} exceeds max_order_notional_usd {max_ord}"),
                                ));
                                continue;
                            }
                        }
                        if let Some(daily_cap) = policy.max_daily_gross_notional_usd {
                            if daily_gross_notional
                                .checked_add(new_long_notional)
                                .ok()
                                .is_none_or(|sum| sum > daily_cap)
                            {
                                rejected.push(reject(
                                    order,
                                    "MAX_DAILY_GROSS_NOTIONAL_EXCEEDED",
                                    &format!("projected daily gross notional exceeds cap {daily_cap}"),
                                ));
                                continue;
                            }
                        }
                        if new_long_notional > available_buy_funds {
                            rejected.push(reject(
                                order,
                                "INSUFFICIENT_CASH",
                                &format!(
                                    "opening long flip notional {new_long_notional} exceeds available buy funds {available_buy_funds}"
                                ),
                            ));
                            continue;
                        }
                        let max_pos_usd = match equity_nav.checked_mul(policy.max_single_position_pct)
                        {
                            Ok(v) => v,
                            Err(_) => {
                                rejected.push(reject(
                                    order,
                                    "ARITHMETIC_ERROR",
                                    "max position overflow",
                                ));
                                continue;
                            }
                        };
                        let order_root = symbol_underlying_root(&order.symbol);
                        if open_mv_overflow_roots.contains(&order_root) {
                            rejected.push(reject(
                                order,
                                "ARITHMETIC_ERROR",
                                "underlying position mv overflow",
                            ));
                            continue;
                        }
                        let other_underlying_mv = match underlying_other_symbols_mv(
                            &symbol_mv,
                            &agent_open_opening_mv_by_sym,
                            &order.symbol,
                            &order_root,
                        ) {
                            Ok(v) => v,
                            Err(_) => {
                                rejected.push(reject(
                                    order,
                                    "ARITHMETIC_ERROR",
                                    "underlying position mv overflow",
                                ));
                                continue;
                            }
                        };
                        let projected_underlying_mv =
                            match other_underlying_mv.checked_add(new_long_notional) {
                                Ok(v) => v,
                                Err(_) => {
                                    rejected.push(reject(
                                        order,
                                        "ARITHMETIC_ERROR",
                                        "underlying position mv overflow",
                                    ));
                                    continue;
                                }
                            };
                        if projected_underlying_mv > max_pos_usd {
                            let msg = if other_underlying_mv.is_positive() {
                                format!(
                                    "projected combined underlying exposure for {order_root} ({projected_underlying_mv}) exceeds max single position cap {max_pos_usd}"
                                )
                            } else {
                                format!(
                                    "projected net long position {new_long_notional} exceeds max single position cap {max_pos_usd}"
                                )
                            };
                            rejected.push(reject(order, "MAX_SINGLE_POSITION_EXCEEDED", &msg));
                            continue;
                        }
                        if order.asset_type == AssetType::Option {
                            if let Some(single_opt_pct) = policy
                                .max_single_option_position_pct
                                .filter(|p| p.is_positive())
                            {
                                if let Ok(max_single_opt_usd) = equity_nav.checked_mul(single_opt_pct)
                                {
                                    if new_long_notional > max_single_opt_usd {
                                        rejected.push(reject(
                                            order,
                                            "MAX_SINGLE_OPTION_POSITION_EXCEEDED",
                                            &format!(
                                                "projected option position {new_long_notional} exceeds max single option cap {max_single_opt_usd} ({single_opt_pct} of equity {equity_nav})"
                                            ),
                                        ));
                                        continue;
                                    }
                                }
                            }
                            let base_opt_mv = options_mv
                                .checked_sub(reduced_mv)
                                .unwrap_or(FixedDecimal::ZERO)
                                .max(FixedDecimal::ZERO);
                            let projected_opt_mv = match base_opt_mv.checked_add(new_long_notional) {
                                Ok(v) => v,
                                Err(_) => {
                                    rejected.push(reject(
                                        order,
                                        "ARITHMETIC_ERROR",
                                        "options mv overflow",
                                    ));
                                    continue;
                                }
                            };
                            let max_opt_usd =
                                match equity_nav.checked_mul(policy.max_options_allocation_pct) {
                                    Ok(v) => v,
                                    Err(_) => {
                                        rejected.push(reject(
                                            order,
                                            "ARITHMETIC_ERROR",
                                            "options cap overflow",
                                        ));
                                        continue;
                                    }
                                };
                            if projected_opt_mv > max_opt_usd {
                                rejected.push(reject(
                                    order,
                                    "MAX_OPTIONS_ALLOCATION_EXCEEDED",
                                    &format!(
                                        "projected options allocation {projected_opt_mv} exceeds cap {max_opt_usd}"
                                    ),
                                ));
                                continue;
                            }
                            options_mv = projected_opt_mv;
                        }
                        spent_buy_funds = spent_buy_funds
                            .checked_add(new_long_notional)
                            .unwrap_or(spent_buy_funds);
                        remaining_buying_power = remaining_buying_power
                            .checked_sub(new_long_notional)
                            .unwrap_or(FixedDecimal::ZERO);
                        gross_exposure = gross_exposure
                            .checked_sub(reduced_mv)
                            .unwrap_or(FixedDecimal::ZERO)
                            .checked_add(new_long_notional)
                            .unwrap_or(gross_exposure);
                        symbol_mv.insert(order.symbol.clone(), new_long_notional);
                    } else {
                        // P0-4: Pure buy-to-cover strictly reduces short risk exposure — EXEMPT from opening cash-buffer traps!
                        symbol_mv.insert(order.symbol.clone(), remaining_short_mv);
                        gross_exposure = gross_exposure
                            .checked_sub(reduced_mv)
                            .unwrap_or(FixedDecimal::ZERO);
                        if order.asset_type == AssetType::Option {
                            options_mv = options_mv
                                .checked_sub(reduced_mv)
                                .unwrap_or(FixedDecimal::ZERO)
                                .max(FixedDecimal::ZERO);
                        }
                    }
                } else {
                    if !equity_nav.is_positive() {
                        rejected.push(reject(
                            order,
                            "NON_POSITIVE_EQUITY",
                            "cannot open BUY order when equity_nav <= 0",
                        ));
                        continue;
                    }
                    match check_target_invested_cap(
                        effective_opening_invested_cap,
                        cumulative_invested_cap_result.as_ref(),
                        notional,
                    ) {
                        Ok(added) => order_cap_exposure_notional = added,
                        Err((code, msg)) => {
                            rejected.push(reject(order, code, &msg));
                            continue;
                        }
                    }
                    if let Some(max_ord) = policy.max_order_notional_usd {
                        if notional > max_ord {
                            rejected.push(reject(
                                order,
                                "MAX_ORDER_NOTIONAL_EXCEEDED",
                                &format!("order notional {notional} exceeds max_order_notional_usd {max_ord}"),
                            ));
                            continue;
                        }
                    }
                    if let Some(daily_cap) = policy.max_daily_gross_notional_usd {
                        if daily_gross_notional
                            .checked_add(notional)
                            .ok()
                            .is_none_or(|sum| sum > daily_cap)
                        {
                            rejected.push(reject(
                                order,
                                "MAX_DAILY_GROSS_NOTIONAL_EXCEEDED",
                                &format!("projected daily gross notional exceeds cap {daily_cap}"),
                            ));
                            continue;
                        }
                    }
                    if notional > available_buy_funds {
                        rejected.push(reject(
                            order,
                            "INSUFFICIENT_CASH",
                            &format!(
                                "order notional {notional} exceeds available non-margin/buying-power funds {available_buy_funds}"
                            ),
                        ));
                        continue;
                    }

                    let projected_mv = match existing_mv.checked_add(notional) {
                        Ok(v) => v,
                        Err(_) => {
                            rejected.push(reject(order, "ARITHMETIC_ERROR", "position mv overflow"));
                            continue;
                        }
                    };
                    let max_pos_usd = match equity_nav.checked_mul(policy.max_single_position_pct) {
                        Ok(v) => v,
                        Err(_) => {
                            rejected.push(reject(order, "ARITHMETIC_ERROR", "max position overflow"));
                            continue;
                        }
                    };
                    let order_root = symbol_underlying_root(&order.symbol);
                    if open_mv_overflow_roots.contains(&order_root) {
                        rejected.push(reject(
                            order,
                            "ARITHMETIC_ERROR",
                            "underlying position mv overflow",
                        ));
                        continue;
                    }
                    let other_underlying_mv = match underlying_other_symbols_mv(
                        &symbol_mv,
                        &agent_open_opening_mv_by_sym,
                        &order.symbol,
                        &order_root,
                    ) {
                        Ok(v) => v,
                        Err(_) => {
                            rejected.push(reject(
                                order,
                                "ARITHMETIC_ERROR",
                                "underlying position mv overflow",
                            ));
                            continue;
                        }
                    };
                    let projected_underlying_mv =
                        match other_underlying_mv.checked_add(projected_mv) {
                            Ok(v) => v,
                            Err(_) => {
                                rejected.push(reject(
                                    order,
                                    "ARITHMETIC_ERROR",
                                    "underlying position mv overflow",
                                ));
                                continue;
                            }
                        };
                    if projected_underlying_mv > max_pos_usd {
                        let msg = if other_underlying_mv.is_positive() {
                            format!(
                                "projected combined underlying exposure for {order_root} ({projected_underlying_mv}) exceeds max single position cap {max_pos_usd} ({} of equity {equity_nav})",
                                policy.max_single_position_pct
                            )
                        } else {
                            format!(
                                "projected position {projected_mv} exceeds max single position cap {max_pos_usd} ({} of equity {equity_nav})",
                                policy.max_single_position_pct
                            )
                        };
                        rejected.push(reject(order, "MAX_SINGLE_POSITION_EXCEEDED", &msg));
                        continue;
                    }

                    if order.asset_type == AssetType::Option {
                        if let Some(single_opt_pct) = policy
                            .max_single_option_position_pct
                            .filter(|p| p.is_positive())
                        {
                            if let Ok(max_single_opt_usd) = equity_nav.checked_mul(single_opt_pct) {
                                if projected_mv > max_single_opt_usd {
                                    rejected.push(reject(
                                        order,
                                        "MAX_SINGLE_OPTION_POSITION_EXCEEDED",
                                        &format!(
                                            "projected option position {projected_mv} exceeds max single option cap {max_single_opt_usd} ({single_opt_pct} of equity {equity_nav})"
                                        ),
                                    ));
                                    continue;
                                }
                            }
                        }
                        let projected_opt_mv = match options_mv.checked_add(notional) {
                            Ok(v) => v,
                            Err(_) => {
                                rejected.push(reject(
                                    order,
                                    "ARITHMETIC_ERROR",
                                    "options mv overflow",
                                ));
                                continue;
                            }
                        };
                        let max_opt_usd =
                            match equity_nav.checked_mul(policy.max_options_allocation_pct) {
                                Ok(v) => v,
                                Err(_) => {
                                    rejected.push(reject(
                                        order,
                                        "ARITHMETIC_ERROR",
                                        "options cap overflow",
                                    ));
                                    continue;
                                }
                            };
                        if projected_opt_mv > max_opt_usd {
                            rejected.push(reject(
                                order,
                                "MAX_OPTIONS_ALLOCATION_EXCEEDED",
                                &format!(
                                    "projected options allocation {projected_opt_mv} exceeds cap {max_opt_usd}"
                                ),
                            ));
                            continue;
                        }
                        options_mv = projected_opt_mv;
                    }

                    spent_buy_funds = spent_buy_funds.checked_add(notional).unwrap_or(spent_buy_funds);
                    remaining_buying_power = remaining_buying_power
                        .checked_sub(notional)
                        .unwrap_or(FixedDecimal::ZERO);
                    gross_exposure = gross_exposure.checked_add(notional).unwrap_or(gross_exposure);
                    symbol_mv.insert(order.symbol.clone(), projected_mv);
                }

                let new_qty = held_qty
                    .checked_add(order.quantity)
                    .unwrap_or(order.quantity);
                symbol_qty.insert(order.symbol.clone(), new_qty);
            }
            OrderSide::Sell => {
                // Prevent covered-call leg-lifting: underlying equity/ETF shares backing open or
                // resting short call contracts cannot be sold before closing the short calls.
                if order.asset_type != AssetType::Option && held_long.is_positive() {
                    let root = symbol_underlying_root(&order.symbol);
                    let encumbered = encumbered_short_call_shares
                        .get(&root)
                        .copied()
                        .unwrap_or(FixedDecimal::ZERO);
                    if encumbered.is_positive() {
                        let remaining_shares = held_long
                            .checked_sub(order.quantity)
                            .unwrap_or(FixedDecimal::ZERO)
                            .max(FixedDecimal::ZERO);
                        if remaining_shares < encumbered {
                            let qty = order.quantity;
                            let sym = order.symbol.clone();
                            rejected.push(reject(
                                order,
                                "COVERED_CALL_SHARES_ENCUMBERED",
                                &format!(
                                    "selling {qty} shares of {sym} leaves {remaining_shares} shares, below {encumbered} shares encumbered by open/resting short calls"
                                ),
                            ));
                            continue;
                        }
                    }
                }
                let existing_mv = symbol_mv
                    .get(&order.symbol)
                    .copied()
                    .unwrap_or(FixedDecimal::ZERO);

                if order.quantity > held_long {
                    if order.asset_type == AssetType::Option {
                        if !policy.allow_short_options {
                            rejected.push(reject(
                                order,
                                "SHORT_OPTIONS_DISALLOWED",
                                "opening short options is disabled by RiskPolicy (allow_short_options=false)",
                            ));
                            continue;
                        }
                    } else if !policy.allow_short {
                        let qty = order.quantity;
                        rejected.push(reject(
                            order,
                            "SHORT_SELLING_DISALLOWED",
                            &format!(
                                "sell quantity {qty} exceeds held long quantity {held_long} and allow_short is false"
                            ),
                        ));
                        continue;
                    }
                }

                let close_long_qty = order.quantity.min(held_long);
                let new_short_qty = order
                    .quantity
                    .checked_sub(close_long_qty)
                    .unwrap_or(FixedDecimal::ZERO);

                let (reduced_long_mv, remaining_long_mv) =
                    if held_long.is_positive() && close_long_qty.is_positive() {
                        if close_long_qty == held_long {
                            (existing_mv, FixedDecimal::ZERO)
                        } else {
                            let ratio = FixedDecimal::pct_ratio(close_long_qty, held_long)
                                .unwrap_or(FixedDecimal::ZERO);
                            let red = existing_mv.checked_mul(ratio).unwrap_or(FixedDecimal::ZERO);
                            let rem = existing_mv
                                .checked_sub(red)
                                .unwrap_or(FixedDecimal::ZERO)
                                .max(FixedDecimal::ZERO);
                            (red, rem)
                        }
                    } else {
                        (FixedDecimal::ZERO, existing_mv)
                    };

                if new_short_qty.is_positive() {
                    if !equity_nav.is_positive() {
                        rejected.push(reject(
                            order,
                            "NON_POSITIVE_EQUITY",
                            "cannot open SHORT order when equity_nav <= 0",
                        ));
                        continue;
                    }

                    let premium_or_short_notional = match new_short_qty
                        .checked_mul(effective_price)
                        .and_then(|v| v.checked_mul(order.asset_type.contract_multiplier()))
                    {
                        Ok(v) => v,
                        Err(_) => {
                            rejected.push(reject(
                                order,
                                "ARITHMETIC_ERROR",
                                "short notional overflow",
                            ));
                            continue;
                        }
                    };

                    if order.asset_type == AssetType::Option {
                        // P0-4: Exact short-option collateral & covered-call share encumbrance
                        let opt_type_u = order
                            .option_type
                            .as_deref()
                            .unwrap_or("")
                            .trim()
                            .to_ascii_uppercase();
                        let strike = order.strike.unwrap_or(FixedDecimal::ZERO);
                        let occ_root = parsed_occ_root.clone().unwrap_or_default();
                        let needed_shares = match new_short_qty
                            .checked_mul(AssetType::Option.contract_multiplier())
                        {
                            Ok(v) => v,
                            Err(_) => {
                                rejected.push(reject(
                                    order,
                                    "ARITHMETIC_ERROR",
                                    "covered call share math overflow",
                                ));
                                continue;
                            }
                        };
                        let underlying_long = symbol_qty
                            .get(&occ_root)
                            .copied()
                            .unwrap_or(FixedDecimal::ZERO)
                            .max(FixedDecimal::ZERO);
                        let already_encumbered = encumbered_short_call_shares
                            .get(&occ_root)
                            .copied()
                            .unwrap_or(FixedDecimal::ZERO);
                        let free_shares = underlying_long
                            .checked_sub(already_encumbered)
                            .unwrap_or(FixedDecimal::ZERO)
                            .max(FixedDecimal::ZERO);
                        let is_covered_call =
                            opt_type_u == "CALL" && free_shares >= needed_shares;

                        let required_collateral = if is_covered_call {
                            if snapshot.options_trading_level.is_some_and(|l| l < 1) {
                                rejected.push(reject(
                                    order,
                                    "OPTIONS_LEVEL_INSUFFICIENT",
                                    "covered call requires options_trading_level >= 1",
                                ));
                                continue;
                            }
                            FixedDecimal::ZERO
                        } else if opt_type_u == "PUT" {
                            if snapshot.options_trading_level.is_some_and(|l| l < 2) {
                                rejected.push(reject(
                                    order,
                                    "OPTIONS_LEVEL_INSUFFICIENT",
                                    "cash-secured short put requires options_trading_level >= 2",
                                ));
                                continue;
                            }
                            let strike_collateral = match new_short_qty
                                .checked_mul(strike)
                                .and_then(|v| v.checked_mul(AssetType::Option.contract_multiplier()))
                            {
                                Ok(v) if v.is_positive() => v,
                                _ => {
                                    rejected.push(reject(
                                        order,
                                        "ARITHMETIC_ERROR",
                                        "short put strike collateral overflow",
                                    ));
                                    continue;
                                }
                            };
                            premium_or_short_notional.max(strike_collateral)
                        } else {
                            // Uncovered / naked short CALL
                            if !policy.allow_margin
                                || snapshot.options_trading_level.is_some_and(|l| l < 3)
                            {
                                rejected.push(reject(
                                    order,
                                    "NAKED_SHORT_CALL_DISALLOWED",
                                    &format!(
                                        "naked short CALL on {occ_root} rejected (free underlying shares {free_shares} < required {needed_shares}; requires covered shares or margin + level 3)"
                                    ),
                                ));
                                continue;
                            }
                            let strike_notional = match new_short_qty
                                .checked_mul(strike)
                                .and_then(|v| v.checked_mul(AssetType::Option.contract_multiplier()))
                            {
                                Ok(v) if v.is_positive() => v,
                                _ => {
                                    rejected.push(reject(
                                        order,
                                        "ARITHMETIC_ERROR",
                                        "short call collateral overflow",
                                    ));
                                    continue;
                                }
                            };
                            let twenty_pct = FixedDecimal::from_str_exact("0.20").unwrap();
                            match strike_notional
                                .checked_mul(twenty_pct)
                                .and_then(|v| v.checked_add(premium_or_short_notional))
                            {
                                Ok(v) => v.max(premium_or_short_notional),
                                Err(_) => {
                                    rejected.push(reject(
                                        order,
                                        "ARITHMETIC_ERROR",
                                        "short call collateral overflow",
                                    ));
                                    continue;
                                }
                            }
                        };

                        let exposure_notional = premium_or_short_notional.max(required_collateral);
                        order_exposure_notional = exposure_notional;
                        let cap_add = if is_covered_call {
                            FixedDecimal::ZERO
                        } else {
                            exposure_notional
                        };
                        match check_target_invested_cap(
                            effective_opening_invested_cap,
                            cumulative_invested_cap_result.as_ref(),
                            cap_add,
                        ) {
                            Ok(added) => order_cap_exposure_notional = added,
                            Err((code, msg)) => {
                                rejected.push(reject(order, code, &msg));
                                continue;
                            }
                        }

                        if let Some(max_ord) = policy.max_order_notional_usd {
                            if exposure_notional > max_ord {
                                rejected.push(reject(
                                    order,
                                    "MAX_ORDER_NOTIONAL_EXCEEDED",
                                    &format!("short option collateral exposure {exposure_notional} exceeds max_order_notional_usd {max_ord}"),
                                ));
                                continue;
                            }
                        }
                        if let Some(daily_cap) = policy.max_daily_gross_notional_usd {
                            if daily_gross_notional
                                .checked_add(exposure_notional)
                                .ok()
                                .is_none_or(|sum| sum > daily_cap)
                            {
                                rejected.push(reject(
                                    order,
                                    "MAX_DAILY_GROSS_NOTIONAL_EXCEEDED",
                                    &format!("projected daily gross notional exceeds cap {daily_cap}"),
                                ));
                                continue;
                            }
                        }
                        if required_collateral.is_positive() {
                            if required_collateral > available_buy_funds {
                                rejected.push(reject(
                                    order,
                                    "INSUFFICIENT_OPTION_COLLATERAL",
                                    &format!(
                                        "short option collateral {required_collateral} exceeds available cash/collateral funds {available_buy_funds}"
                                    ),
                                ));
                                continue;
                            }
                            if required_collateral > remaining_buying_power {
                                rejected.push(reject(
                                    order,
                                    "INSUFFICIENT_BUYING_POWER",
                                    &format!(
                                        "short option collateral {required_collateral} exceeds buying_power {remaining_buying_power}"
                                    ),
                                ));
                                continue;
                            }
                        }

                        let existing_short_mv = if held_qty.is_negative() {
                            existing_mv
                        } else {
                            FixedDecimal::ZERO
                        };
                        let projected_short_mv = match existing_short_mv.checked_add(exposure_notional)
                        {
                            Ok(v) => v,
                            Err(_) => {
                                rejected.push(reject(
                                    order,
                                    "ARITHMETIC_ERROR",
                                    "short option exposure overflow",
                                ));
                                continue;
                            }
                        };
                        let max_pos_usd =
                            match equity_nav.checked_mul(policy.max_single_position_pct) {
                                Ok(v) => v,
                                Err(_) => {
                                    rejected.push(reject(
                                        order,
                                        "ARITHMETIC_ERROR",
                                        "max position overflow",
                                    ));
                                    continue;
                                }
                            };
                        let order_root = symbol_underlying_root(&order.symbol);
                        // Covered calls are backed 1:1 by already-held underlying shares and
                        // reduce net delta rather than stacking additional underlying exposure.
                        let other_underlying_mv = if is_covered_call {
                            FixedDecimal::ZERO
                        } else {
                            if open_mv_overflow_roots.contains(&order_root) {
                                rejected.push(reject(
                                    order,
                                    "ARITHMETIC_ERROR",
                                    "underlying position mv overflow",
                                ));
                                continue;
                            }
                            match underlying_other_symbols_mv(
                                &symbol_mv,
                                &agent_open_opening_mv_by_sym,
                                &order.symbol,
                                &order_root,
                            ) {
                                Ok(v) => v,
                                Err(_) => {
                                    rejected.push(reject(
                                        order,
                                        "ARITHMETIC_ERROR",
                                        "underlying position mv overflow",
                                    ));
                                    continue;
                                }
                            }
                        };
                        let projected_underlying_mv =
                            match other_underlying_mv.checked_add(projected_short_mv) {
                                Ok(v) => v,
                                Err(_) => {
                                    rejected.push(reject(
                                        order,
                                        "ARITHMETIC_ERROR",
                                        "underlying position mv overflow",
                                    ));
                                    continue;
                                }
                            };
                        if projected_underlying_mv > max_pos_usd {
                            let msg = if other_underlying_mv.is_positive() {
                                format!(
                                    "projected combined underlying exposure for {order_root} ({projected_underlying_mv}) exceeds max single position cap {max_pos_usd}"
                                )
                            } else {
                                format!(
                                    "projected short option exposure {projected_short_mv} exceeds max single position cap {max_pos_usd}"
                                )
                            };
                            rejected.push(reject(order, "MAX_SINGLE_POSITION_EXCEEDED", &msg));
                            continue;
                        }
                        if let Some(single_opt_pct) = policy
                            .max_single_option_position_pct
                            .filter(|p| p.is_positive())
                        {
                            if let Ok(max_single_opt_usd) = equity_nav.checked_mul(single_opt_pct) {
                                if projected_short_mv > max_single_opt_usd {
                                    rejected.push(reject(
                                        order,
                                        "MAX_SINGLE_OPTION_POSITION_EXCEEDED",
                                        &format!(
                                            "projected short option position {projected_short_mv} exceeds max single option cap {max_single_opt_usd} ({single_opt_pct} of equity {equity_nav})"
                                        ),
                                    ));
                                    continue;
                                }
                            }
                        }
                        let base_opt_mv = options_mv
                            .checked_sub(reduced_long_mv)
                            .unwrap_or(FixedDecimal::ZERO)
                            .max(FixedDecimal::ZERO);
                        let projected_opt_mv = match base_opt_mv.checked_add(exposure_notional) {
                            Ok(v) => v,
                            Err(_) => {
                                rejected.push(reject(
                                    order,
                                    "ARITHMETIC_ERROR",
                                    "options mv overflow",
                                ));
                                continue;
                            }
                        };
                        let max_opt_usd =
                            match equity_nav.checked_mul(policy.max_options_allocation_pct) {
                                Ok(v) => v,
                                Err(_) => {
                                    rejected.push(reject(
                                        order,
                                        "ARITHMETIC_ERROR",
                                        "options cap overflow",
                                    ));
                                    continue;
                                }
                            };
                        if projected_opt_mv > max_opt_usd {
                            rejected.push(reject(
                                order,
                                "MAX_OPTIONS_ALLOCATION_EXCEEDED",
                                &format!(
                                    "projected short option exposure {projected_opt_mv} exceeds options cap {max_opt_usd}"
                                ),
                            ));
                            continue;
                        }

                        if is_covered_call {
                            let entry = encumbered_short_call_shares
                                .entry(occ_root)
                                .or_insert(FixedDecimal::ZERO);
                            *entry = entry.checked_add(needed_shares).unwrap_or(*entry);
                        } else if required_collateral.is_positive() {
                            spent_buy_funds = spent_buy_funds
                                .checked_add(required_collateral)
                                .unwrap_or(spent_buy_funds);
                            remaining_buying_power = remaining_buying_power
                                .checked_sub(required_collateral)
                                .unwrap_or(FixedDecimal::ZERO);
                        }
                        options_mv = projected_opt_mv;
                        gross_exposure = gross_exposure
                            .checked_sub(reduced_long_mv)
                            .unwrap_or(FixedDecimal::ZERO)
                            .checked_add(exposure_notional)
                            .unwrap_or(gross_exposure);
                        symbol_mv.insert(order.symbol.clone(), projected_short_mv);
                    } else {
                        // Opening Equity/ETF Short Sale (P0-4 & P0-9)
                        if !snapshot.shorting_enabled {
                            rejected.push(reject(
                                order,
                                "ACCOUNT_SHORTING_DISABLED",
                                "broker account has shorting_enabled=false",
                            ));
                            continue;
                        }
                        order_exposure_notional = premium_or_short_notional;
                        match check_target_invested_cap(
                            effective_opening_invested_cap,
                            cumulative_invested_cap_result.as_ref(),
                            premium_or_short_notional,
                        ) {
                            Ok(added) => order_cap_exposure_notional = added,
                            Err((code, msg)) => {
                                rejected.push(reject(order, code, &msg));
                                continue;
                            }
                        }
                        if let Some(max_ord) = policy.max_order_notional_usd {
                            if premium_or_short_notional > max_ord {
                                rejected.push(reject(
                                    order,
                                    "MAX_ORDER_NOTIONAL_EXCEEDED",
                                    &format!("short notional {premium_or_short_notional} exceeds max_order_notional_usd {max_ord}"),
                                ));
                                continue;
                            }
                        }
                        if let Some(daily_cap) = policy.max_daily_gross_notional_usd {
                            if daily_gross_notional
                                .checked_add(premium_or_short_notional)
                                .ok()
                                .is_none_or(|sum| sum > daily_cap)
                            {
                                rejected.push(reject(
                                    order,
                                    "MAX_DAILY_GROSS_NOTIONAL_EXCEEDED",
                                    &format!("projected daily gross notional exceeds cap {daily_cap}"),
                                ));
                                continue;
                            }
                        }
                        if premium_or_short_notional > remaining_buying_power {
                            rejected.push(reject(
                                order,
                                "INSUFFICIENT_BUYING_POWER",
                                &format!(
                                    "short order notional {premium_or_short_notional} exceeds remaining buying_power {remaining_buying_power}"
                                ),
                            ));
                            continue;
                        }
                        let projected_gross = match gross_exposure
                            .checked_sub(reduced_long_mv)
                            .unwrap_or(FixedDecimal::ZERO)
                            .checked_add(premium_or_short_notional)
                        {
                            Ok(v) => v,
                            Err(_) => {
                                rejected.push(reject(
                                    order,
                                    "ARITHMETIC_ERROR",
                                    "gross leverage overflow",
                                ));
                                continue;
                            }
                        };
                        let max_gross_usd = match equity_nav.checked_mul(policy.max_gross_leverage) {
                            Ok(v) => v,
                            Err(_) => {
                                rejected.push(reject(
                                    order,
                                    "ARITHMETIC_ERROR",
                                    "max gross leverage overflow",
                                ));
                                continue;
                            }
                        };
                        if projected_gross > max_gross_usd {
                            rejected.push(reject(
                                order,
                                "MAX_GROSS_LEVERAGE_EXCEEDED",
                                &format!(
                                    "projected gross exposure {projected_gross} exceeds gross leverage cap {max_gross_usd} ({}x of equity {equity_nav})",
                                    policy.max_gross_leverage
                                ),
                            ));
                            continue;
                        }

                        let existing_short_mv = if held_qty.is_negative() {
                            existing_mv
                        } else {
                            FixedDecimal::ZERO
                        };
                        let projected_short_mv =
                            match existing_short_mv.checked_add(premium_or_short_notional) {
                                Ok(v) => v,
                                Err(_) => {
                                    rejected.push(reject(
                                        order,
                                        "ARITHMETIC_ERROR",
                                        "short position mv overflow",
                                    ));
                                    continue;
                                }
                            };
                        let max_pos_usd =
                            match equity_nav.checked_mul(policy.max_single_position_pct) {
                                Ok(v) => v,
                                Err(_) => {
                                    rejected.push(reject(
                                        order,
                                        "ARITHMETIC_ERROR",
                                        "max position overflow",
                                    ));
                                    continue;
                                }
                            };
                        let order_root = symbol_underlying_root(&order.symbol);
                        if open_mv_overflow_roots.contains(&order_root) {
                            rejected.push(reject(
                                order,
                                "ARITHMETIC_ERROR",
                                "underlying position mv overflow",
                            ));
                            continue;
                        }
                        let other_underlying_mv = match underlying_other_symbols_mv(
                            &symbol_mv,
                            &agent_open_opening_mv_by_sym,
                            &order.symbol,
                            &order_root,
                        ) {
                            Ok(v) => v,
                            Err(_) => {
                                rejected.push(reject(
                                    order,
                                    "ARITHMETIC_ERROR",
                                    "underlying position mv overflow",
                                ));
                                continue;
                            }
                        };
                        let projected_underlying_mv =
                            match other_underlying_mv.checked_add(projected_short_mv) {
                                Ok(v) => v,
                                Err(_) => {
                                    rejected.push(reject(
                                        order,
                                        "ARITHMETIC_ERROR",
                                        "underlying position mv overflow",
                                    ));
                                    continue;
                                }
                            };
                        if projected_underlying_mv > max_pos_usd {
                            let msg = if other_underlying_mv.is_positive() {
                                format!(
                                    "projected combined underlying exposure for {order_root} ({projected_underlying_mv}) exceeds max single position cap {max_pos_usd}"
                                )
                            } else {
                                format!(
                                    "projected short exposure {projected_short_mv} exceeds max single position cap {max_pos_usd}"
                                )
                            };
                            rejected.push(reject(order, "MAX_SINGLE_POSITION_EXCEEDED", &msg));
                            continue;
                        }

                        remaining_buying_power = remaining_buying_power
                            .checked_sub(premium_or_short_notional)
                            .unwrap_or(FixedDecimal::ZERO);
                        gross_exposure = projected_gross;
                        symbol_mv.insert(order.symbol.clone(), projected_short_mv);
                    }
                } else {
                    // Purely closing/trimming an existing long position reduces symbol & option exposure.
                    symbol_mv.insert(order.symbol.clone(), remaining_long_mv);
                    gross_exposure = gross_exposure
                        .checked_sub(reduced_long_mv)
                        .unwrap_or(FixedDecimal::ZERO);
                    if order.asset_type == AssetType::Option {
                        options_mv = options_mv
                            .checked_sub(reduced_long_mv)
                            .unwrap_or(FixedDecimal::ZERO)
                            .max(FixedDecimal::ZERO);
                    }
                }

                let new_qty = held_qty
                    .checked_sub(order.quantity)
                    .unwrap_or(FixedDecimal::ZERO);
                symbol_qty.insert(order.symbol.clone(), new_qty);
            }
        }

        if !is_risk_reducing {
            let mut post_err: Option<(&'static str, String)> = None;
            if order.asset_type == AssetType::Option {
                if let Some(max_iv) = policy.max_option_iv {
                    if let Err(e) = check_option_iv_gate(max_iv, &order, ctx) {
                        post_err = Some(e);
                    }
                }
            }
            if post_err.is_none() {
                if let Some(delta_cap) = policy.max_single_underlying_delta_pct {
                    if !equity_nav.is_positive() {
                        post_err = Some((
                            "NON_POSITIVE_EQUITY",
                            "cannot open order under delta cap when equity_nav <= 0".to_string(),
                        ));
                    } else {
                        // Undo candidate order's `symbol_qty` mutation temporarily when evaluating delta delta = existing + order!
                        let saved_qty_map = {
                            let mut m = symbol_qty.clone();
                            match pre_match_sym_qty {
                                Some(v) => {
                                    m.insert(order.symbol.clone(), v);
                                }
                                None => {
                                    m.remove(&order.symbol);
                                }
                            }
                            m
                        };
                        if let Err(e) = check_single_underlying_delta_cap(
                            delta_cap,
                            equity_nav,
                            &order,
                            &saved_qty_map,
                            spot_prices,
                            ctx,
                        ) {
                            post_err = Some(e);
                        }
                    }
                }
            }
            if let Some((code, msg)) = post_err {
                spent_buy_funds = pre_match_spent;
                remaining_buying_power = pre_match_bp;
                gross_exposure = pre_match_gross;
                options_mv = pre_match_opt_mv;
                match pre_match_sym_mv {
                    Some(v) => {
                        symbol_mv.insert(order.symbol.clone(), v);
                    }
                    None => {
                        symbol_mv.remove(&order.symbol);
                    }
                }
                match pre_match_sym_qty {
                    Some(v) => {
                        symbol_qty.insert(order.symbol.clone(), v);
                    }
                    None => {
                        symbol_qty.remove(&order.symbol);
                    }
                }
                match pre_match_encumbered {
                    Some(v) => {
                        encumbered_short_call_shares.insert(pre_match_root, v);
                    }
                    None => {
                        encumbered_short_call_shares.remove(&pre_match_root);
                    }
                }
                rejected.push(reject(order, code, &msg));
                continue;
            }
        }

        if !is_risk_reducing {
            if let Some(Ok(ref mut cur_inv)) = cumulative_invested_cap_result {
                let added = order_cap_exposure_notional.unwrap_or(order_exposure_notional);
                *cur_inv = cur_inv.checked_add(added).unwrap_or(*cur_inv);
            }
            match net_long_usd.checked_add(order_net_long_delta) {
                Ok(sum) => net_long_usd = sum,
                Err(_) => net_long_overflow = true,
            }
            orders_today += 1;
            daily_gross_notional = daily_gross_notional
                .checked_add(order_exposure_notional)
                .unwrap_or(daily_gross_notional);
        }
        approved_symbols_in_cycle.insert(order.symbol.clone());
        approved.push(order);
    }

    RiskEvaluation { approved, rejected }
}

/// Computes exact exposure notional for Stage B permission policy checks (uses strike collateral
/// for short puts so monetary thresholds cannot be bypassed by tiny option premiums).
pub fn compute_order_exposure_notional(
    order: &OrderIntent,
    spot_price: FixedDecimal,
) -> FixedDecimal {
    let px = match order.order_type {
        OrderType::Market | OrderType::Stop => spot_price,
        OrderType::Limit | OrderType::StopLimit => order.limit_price.unwrap_or(spot_price),
    };
    let mult = order.asset_type.contract_multiplier();
    let premium_notional = order
        .quantity
        .checked_mul(px)
        .and_then(|v| v.checked_mul(mult))
        .unwrap_or(FixedDecimal::ZERO);
    if order.asset_type == AssetType::Option && order.side == OrderSide::Sell {
        if let Some(strike) = order.strike.filter(|s| s.is_positive()) {
            let strike_notional = order
                .quantity
                .checked_mul(strike)
                .and_then(|v| v.checked_mul(mult))
                .unwrap_or(FixedDecimal::ZERO);
            return premium_notional.max(strike_notional);
        }
    }
    premium_notional
}

fn reject(order: OrderIntent, code: &str, reason: &str) -> RejectedOrder {
    RejectedOrder {
        order,
        code: code.to_string(),
        reason: reason.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn fd(s: &str) -> FixedDecimal {
        FixedDecimal::from_str_exact(s).unwrap()
    }

    fn base_snapshot() -> AccountSnapshot {
        AccountSnapshot {
            as_of_utc: "2026-01-01T15:00:00Z".to_string(),
            equity_nav: fd("10000"),
            cash: fd("5000"),
            buying_power: fd("5000"),
            last_equity: fd("10000"),
            positions: vec![PositionSnapshot {
                symbol: "AAPL".to_string(),
                asset_type: AssetType::Equity,
                quantity: fd("10"),
                avg_cost: fd("100"),
                mark_price: fd("100"),
                market_value: fd("1000"),
                unrealized_pnl: FixedDecimal::ZERO,
                option_type: None,
                strike: None,
                expiration: None,
            }],
            ..Default::default()
        }
    }

    fn limit_buy(id: &str, sym: &str, qty: &str, px: &str) -> OrderIntent {
        let entry = fd(px);
        let tp = round_limit_price_passive(
            AssetType::Equity,
            sym,
            OrderSide::Sell,
            entry.checked_mul(fd("1.15")).unwrap(),
        )
        .unwrap();
        let sl = round_limit_price_passive(
            AssetType::Equity,
            sym,
            OrderSide::Buy,
            entry.checked_mul(fd("0.90")).unwrap(),
        )
        .unwrap();
        OrderIntent {
            client_order_id: id.into(),
            symbol: sym.into(),
            asset_type: AssetType::Equity,
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            quantity: fd(qty),
            limit_price: Some(entry),
            stop_price: None,
            option_type: None,
            strike: None,
            expiration: None,
            position_intent: None,
            extended_hours: false,
            time_in_force: Some("gtc".into()),
            order_class: Some(OrderClass::Bracket),
            take_profit_price: Some(tp),
            stop_loss_price: Some(sl),
            stop_loss_limit_price: None,
            rationale: "test".into(),
        }
    }

    fn simple_limit_buy(id: &str, sym: &str, qty: &str, px: &str) -> OrderIntent {
        OrderIntent {
            time_in_force: Some("day".into()),
            order_class: None,
            take_profit_price: None,
            stop_loss_price: None,
            stop_loss_limit_price: None,
            ..limit_buy(id, sym, qty, px)
        }
    }

    fn fixed_now() -> DateTime<Utc> {
        // 2026-06-01 14:30 UTC = 10:30 ET (regular hours, well before 2026-06-19 expiry)
        Utc.with_ymd_and_hms(2026, 6, 1, 14, 30, 0).unwrap()
    }

    #[test]
    fn enforces_order_type_bans_collar_short_and_position_caps() {
        let policy = RiskPolicy {
            max_single_position_pct: fd("0.15"), // $1,500 on $10k NAV
            max_options_allocation_pct: fd("0.10"),
            max_orders_per_cycle: 2,
            allow_market_orders: false,
            allow_stop_market_orders: false,
            allow_options: false,
            allow_short: false,
            max_limit_collar_pct: fd("0.05"),
            enforce_pdt_guard: false,
            ..Default::default()
        };

        let mut spots = BTreeMap::new();
        spots.insert("AAPL".into(), fd("100"));
        spots.insert("NVDA".into(), fd("100"));
        spots.insert("MSFT".into(), fd("100"));

        let orders = vec![
            // Market order banned
            OrderIntent {
                order_type: OrderType::Market,
                limit_price: None,
                ..limit_buy("o1", "NVDA", "1", "100")
            },
            // Stop-market banned
            OrderIntent {
                order_type: OrderType::Stop,
                limit_price: None,
                stop_price: Some(fd("95")),
                ..limit_buy("o2", "NVDA", "1", "100")
            },
            // Collar violation: 106 vs 100 spot (6% > 5%)
            limit_buy("o3", "NVDA", "1", "106"),
            // Exceeds max single position: existing AAPL $1000 + $600 = $1600 > $1500
            limit_buy("o4", "AAPL", "6", "100"),
            // Short sell disallowed (only hold 10 AAPL, trying to sell 11)
            OrderIntent {
                side: OrderSide::Sell,
                take_profit_price: Some(fd("85")),
                stop_loss_price: Some(fd("110")),
                ..limit_buy("o5", "AAPL", "11", "100")
            },
            // Valid AAPL buy of $500 -> exact boundary $1500 <= $1500 -> APPROVED
            limit_buy("o6", "AAPL", "5", "100"),
            // Valid NVDA buy of $1000 -> APPROVED
            limit_buy("o7", "NVDA", "10", "100"),
            // Exceeds max_orders_per_cycle (2 already approved) -> REJECTED
            limit_buy("o8", "MSFT", "1", "100"),
        ];

        let eval = evaluate_order_batch(&policy, &base_snapshot(), &spots, orders);
        assert_eq!(eval.approved.len(), 2);
        assert_eq!(eval.approved[0].client_order_id, "o6");
        assert_eq!(eval.approved[1].client_order_id, "o7");

        let codes: Vec<&str> = eval.rejected.iter().map(|r| r.code.as_str()).collect();
        assert_eq!(
            codes,
            vec![
                "MARKET_ORDER_DISALLOWED",
                "STOP_MARKET_ORDER_DISALLOWED",
                "LIMIT_COLLAR_EXCEEDED",
                "MAX_SINGLE_POSITION_EXCEEDED",
                "SHORT_SELLING_DISALLOWED",
                "MAX_ORDERS_PER_CYCLE",
            ]
        );
    }

    #[test]
    fn p0_3_occ_option_gate_blocks_asset_type_mismatch_zero_dte_strike_mismatch_and_fractional_qty() {
        let mut policy = RiskPolicy {
            max_single_position_pct: fd("0.30"),
            max_options_allocation_pct: fd("0.20"),
            max_orders_per_cycle: 10,
            allow_options: false,
            enforce_pdt_guard: false,
            ..Default::default()
        };
        let ctx = RiskEvalContext {
            now_utc: fixed_now(),
            ..Default::default()
        };

        let mut spots = BTreeMap::new();
        spots.insert("NVDA260619C00150000".into(), fd("15"));
        spots.insert("NVDA260601C00150000".into(), fd("5"));
        spots.insert("MSFT".into(), fd("200"));

        // 1. OCC symbol disguised as Equity MUST be rejected with ASSET_TYPE_MISMATCH even when allow_options=false!
        let spoofed_eq = OrderIntent {
            symbol: "NVDA260619C00150000".into(),
            asset_type: AssetType::Equity,
            limit_price: Some(fd("15")),
            ..limit_buy("spoof", "NVDA260619C00150000", "1", "15")
        };
        let e_spoof =
            evaluate_order_batch_with_context(&policy, &base_snapshot(), &spots, vec![spoofed_eq], &ctx);
        assert!(e_spoof.approved.is_empty());
        assert_eq!(e_spoof.rejected[0].code, "ASSET_TYPE_MISMATCH");

        let opt_order = OrderIntent {
            client_order_id: "opt1".into(),
            symbol: "NVDA260619C00150000".into(),
            asset_type: AssetType::Option,
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            quantity: fd("2"), // 2 * $15 * 100 = $3,000
            limit_price: Some(fd("15")),
            stop_price: None,
            option_type: Some("CALL".into()),
            strike: Some(fd("150")),
            expiration: Some("2026-06-19".into()),
            position_intent: None,
            extended_hours: false,
            time_in_force: None,
            order_class: None,
            take_profit_price: Some(fd("20")),
            stop_loss_price: None,
            stop_loss_limit_price: None,
            rationale: "defined risk call".into(),
        };

        // 2. Disabled by default
        let e1 = evaluate_order_batch_with_context(
            &policy,
            &base_snapshot(),
            &spots,
            vec![opt_order.clone()],
            &ctx,
        );
        assert_eq!(e1.rejected[0].code, "OPTIONS_DISALLOWED");

        // Enable options
        policy.allow_options = true;

        // 3. 0-DTE rejected (today_et == 2026-06-01)
        let zero_dte = OrderIntent {
            symbol: "NVDA260601C00150000".into(),
            expiration: Some("2026-06-01".into()),
            limit_price: Some(fd("5")),
            quantity: fd("1"),
            ..opt_order.clone()
        };
        let e_dte = evaluate_order_batch_with_context(
            &policy,
            &base_snapshot(),
            &spots,
            vec![zero_dte],
            &ctx,
        );
        assert_eq!(e_dte.rejected[0].code, "OPTION_DTE_TOO_SHORT");

        // 4. Mismatched strike rejected
        let bad_strike = OrderIntent {
            strike: Some(fd("155")),
            quantity: fd("1"),
            ..opt_order.clone()
        };
        let e_strike = evaluate_order_batch_with_context(
            &policy,
            &base_snapshot(),
            &spots,
            vec![bad_strike],
            &ctx,
        );
        assert_eq!(e_strike.rejected[0].code, "INVALID_OPTION_CONTRACT");

        // 5. Fractional option qty 1.5 rejected
        let frac_opt = OrderIntent {
            quantity: fd("1.5"),
            ..opt_order.clone()
        };
        let e_frac = evaluate_order_batch_with_context(
            &policy,
            &base_snapshot(),
            &spots,
            vec![frac_opt],
            &ctx,
        );
        assert_eq!(e_frac.rejected[0].code, "INVALID_OPTION_QUANTITY");

        // 6. 2 contracts ($3,000) breaches $2,000 options cap
        let e2 = evaluate_order_batch_with_context(
            &policy,
            &base_snapshot(),
            &spots,
            vec![opt_order.clone()],
            &ctx,
        );
        assert_eq!(e2.rejected[0].code, "MAX_OPTIONS_ALLOCATION_EXCEEDED");

        // 7. 1 contract ($1,500) passes; subsequent $4,000 MSFT exceeds $3,500 remaining funds
        let mut opt_small = opt_order;
        opt_small.quantity = fd("1");
        let big_buy = limit_buy("cash_fail", "MSFT", "20", "200");
        let e3 = evaluate_order_batch_with_context(
            &policy,
            &base_snapshot(),
            &spots,
            vec![opt_small, big_buy],
            &ctx,
        );
        assert_eq!(e3.approved.len(), 1);
        assert_eq!(e3.rejected.len(), 1);
        assert_eq!(e3.rejected[0].code, "INSUFFICIENT_CASH");
    }

    #[test]
    fn p0_4_short_option_collateral_covered_calls_margin_guard_and_short_leverage() {
        let mut policy = RiskPolicy {
            max_single_position_pct: fd("0.50"),
            max_options_allocation_pct: fd("0.50"),
            max_orders_per_cycle: 10,
            allow_options: true,
            allow_short: true,
            allow_short_options: false,
            allow_margin: false,
            max_gross_leverage: fd("1.0"),
            enforce_pdt_guard: false,
            ..Default::default()
        };
        let ctx = RiskEvalContext {
            now_utc: fixed_now(),
            ..Default::default()
        };

        let mut spots = BTreeMap::new();
        spots.insert("NVDA260619P00150000".into(), fd("3"));
        spots.insert("NVDA260619C00150000".into(), fd("3"));
        spots.insert("NVDA".into(), fd("140"));
        spots.insert("TSLA".into(), fd("100"));

        let short_put = OrderIntent {
            client_order_id: "sp1".into(),
            symbol: "NVDA260619P00150000".into(),
            asset_type: AssetType::Option,
            side: OrderSide::Sell,
            order_type: OrderType::Limit,
            quantity: fd("1"), // Strike collateral = $15,000 > $10k account!
            limit_price: Some(fd("3")),
            stop_price: None,
            option_type: Some("PUT".into()),
            strike: Some(fd("150")),
            expiration: Some("2026-06-19".into()),
            position_intent: None,
            extended_hours: false,
            time_in_force: None,
            order_class: None,
            take_profit_price: None,
            stop_loss_price: None,
            stop_loss_limit_price: None,
            rationale: "short put".into(),
        };

        // 1. Blocked by default when allow_short_options=false
        let e1 = evaluate_order_batch_with_context(
            &policy,
            &base_snapshot(),
            &spots,
            vec![short_put.clone()],
            &ctx,
        );
        assert_eq!(e1.rejected[0].code, "SHORT_OPTIONS_DISALLOWED");

        // 2. Even with allow_short_options=true, $15k CSP collateral rejected on $10k account ($5k cash)
        policy.allow_short_options = true;
        let e2 = evaluate_order_batch_with_context(
            &policy,
            &base_snapshot(),
            &spots,
            vec![short_put],
            &ctx,
        );
        assert_eq!(e2.rejected[0].code, "INSUFFICIENT_OPTION_COLLATERAL");

        // 3. Naked short CALL rejected when no underlying shares held; ALLOWED when 100 NVDA shares held (covered call)!
        let short_call = OrderIntent {
            client_order_id: "sc1".into(),
            symbol: "NVDA260619C00150000".into(),
            asset_type: AssetType::Option,
            side: OrderSide::Sell,
            order_type: OrderType::Limit,
            quantity: fd("1"),
            limit_price: Some(fd("3")),
            stop_price: None,
            option_type: Some("CALL".into()),
            strike: Some(fd("150")),
            expiration: Some("2026-06-19".into()),
            position_intent: None,
            extended_hours: false,
            time_in_force: None,
            order_class: None,
            take_profit_price: None,
            stop_loss_price: None,
            stop_loss_limit_price: None,
            rationale: "short call".into(),
        };
        let e_naked = evaluate_order_batch_with_context(
            &policy,
            &base_snapshot(),
            &spots,
            vec![short_call.clone()],
            &ctx,
        );
        assert_eq!(e_naked.rejected[0].code, "NAKED_SHORT_CALL_DISALLOWED");

        let mut covered_snap = base_snapshot();
        covered_snap.equity_nav = fd("25000");
        covered_snap.last_equity = fd("25000");
        covered_snap.positions.push(PositionSnapshot {
            symbol: "NVDA".into(),
            asset_type: AssetType::Equity,
            quantity: fd("100"),
            avg_cost: fd("140"),
            mark_price: fd("140"),
            market_value: fd("14000"),
            unrealized_pnl: FixedDecimal::ZERO,
            option_type: None,
            strike: None,
            expiration: None,
        });
        let e_cov = evaluate_order_batch_with_context(
            &policy,
            &covered_snap,
            &spots,
            vec![short_call],
            &ctx,
        );
        assert_eq!(e_cov.approved.len(), 1, "covered call should pass: {:?}", e_cov.rejected);

        // 4. Equity short with $0 buying power rejected
        let mut zero_bp_snap = base_snapshot();
        zero_bp_snap.buying_power = FixedDecimal::ZERO;
        let eq_short = OrderIntent {
            side: OrderSide::Sell,
            take_profit_price: Some(fd("85")),
            stop_loss_price: Some(fd("110")),
            ..limit_buy("eq-s", "TSLA", "10", "100")
        };
        let e_bp = evaluate_order_batch_with_context(
            &policy,
            &zero_bp_snap,
            &spots,
            vec![eq_short],
            &ctx,
        );
        assert_eq!(e_bp.rejected[0].code, "INSUFFICIENT_BUYING_POWER");

        // 5. BUY exceeding buying_power (even if cash is higher) rejected under allow_margin=false
        let mut low_bp_snap = base_snapshot();
        low_bp_snap.cash = fd("5000");
        low_bp_snap.buying_power = fd("800");
        let e_buy_bp = evaluate_order_batch_with_context(
            &policy,
            &low_bp_snap,
            &spots,
            vec![limit_buy("b1", "TSLA", "10", "100")],
            &ctx,
        );
        assert_eq!(e_buy_bp.rejected[0].code, "INSUFFICIENT_CASH");

        // 6. Pure BUY_TO_COVER allowed even when cash == 0 (risk-reducing exemption!)
        let mut cover_snap = base_snapshot();
        cover_snap.cash = FixedDecimal::ZERO;
        cover_snap.buying_power = FixedDecimal::ZERO;
        cover_snap.positions[0].quantity = fd("-10");
        cover_snap.positions[0].market_value = fd("-1000");
        spots.insert("AAPL".into(), fd("100"));
        let cover_order = limit_buy("cov", "AAPL", "10", "100");
        let e_cover = evaluate_order_batch_with_context(
            &policy,
            &cover_snap,
            &spots,
            vec![cover_order],
            &ctx,
        );
        assert_eq!(e_cover.approved.len(), 1, "buy-to-cover must pass even with 0 cash");
    }

    #[test]
    fn p0_5_mandatory_spot_price_symbol_charset_and_stop_limit_buffer() {
        let policy = RiskPolicy {
            allow_market_orders: true,
            enforce_pdt_guard: false,
            ..Default::default()
        };
        let mut spots = BTreeMap::new();
        spots.insert("NVDA".into(), fd("100"));

        // Missing spot price rejects LIMIT order fail-closed
        let e_miss = evaluate_order_batch(
            &policy,
            &base_snapshot(),
            &spots,
            vec![limit_buy("no-spot", "XYZ", "1", "500")],
        );
        assert_eq!(e_miss.rejected[0].code, "MISSING_SPOT_PRICE");

        // Bad symbol charset rejected
        let e_sym = evaluate_order_batch(
            &policy,
            &base_snapshot(),
            &spots,
            vec![limit_buy("bad-sym", "../BAD", "1", "100")],
        );
        assert_eq!(e_sym.rejected[0].code, "INVALID_SYMBOL");

        // MARKET order with stray limit_price rejected
        let stray_mkt = OrderIntent {
            order_type: OrderType::Market,
            limit_price: Some(fd("100")),
            ..limit_buy("mkt", "NVDA", "1", "100")
        };
        let e_mkt = evaluate_order_batch(&policy, &base_snapshot(), &spots, vec![stray_mkt]);
        assert_eq!(e_mkt.rejected[0].code, "INVALID_ORDER_FIELDS");

        // SELL STOP_LIMIT with wrong direction (limit >= stop) rejected
        let bad_sl = OrderIntent {
            side: OrderSide::Sell,
            order_type: OrderType::StopLimit,
            stop_price: Some(fd("95")),
            limit_price: Some(fd("96")),
            ..limit_buy("sl", "AAPL", "5", "96")
        };
        spots.insert("AAPL".into(), fd("100"));
        let e_sl = evaluate_order_batch(&policy, &base_snapshot(), &spots, vec![bad_sl]);
        assert_eq!(e_sl.rejected[0].code, "INVALID_STOP_LIMIT_BUFFER");
    }

    #[test]
    fn p0_9_p0_10_p0_11_p1_6_pdt_clock_asset_spec_kill_switch_drawdown_and_single_symbol_per_cycle() {
        let policy = RiskPolicy {
            max_single_position_pct: fd("0.30"),
            max_order_notional_usd: Some(fd("1500")),
            max_daily_drawdown_pct: fd("0.05"),
            max_orders_per_day: 2,
            allow_short: true,
            allow_extended_hours: false,
            enforce_pdt_guard: true,
            ..Default::default()
        };
        let mut spots = BTreeMap::new();
        spots.insert("AAPL".into(), fd("100"));
        spots.insert("NVDA".into(), fd("100"));
        spots.insert("MSFT".into(), fd("100"));

        // 1. FINRA PDT lockout at equity=$20k, daytrade_count=3
        let mut pdt_snap = base_snapshot();
        pdt_snap.equity_nav = fd("20000");
        pdt_snap.last_equity = fd("20000");
        pdt_snap.daytrade_count = 3;
        let e_pdt = evaluate_order_batch(&policy, &pdt_snap, &spots, vec![limit_buy("pdt", "NVDA", "5", "100")]);
        assert_eq!(e_pdt.rejected[0].code, "PDT_LOCKOUT_PROTECTION");

        // 2. Kill-switch blocks opening BUY while allowing closing SELL
        let mut healthy_snap = base_snapshot();
        healthy_snap.equity_nav = fd("30000");
        healthy_snap.last_equity = fd("30000");
        healthy_snap.cash = fd("10000");
        healthy_snap.buying_power = fd("10000");
        let ks_ctx = RiskEvalContext {
            kill_switch_active: true,
            kill_switch_allow_risk_reducing: true,
            ..Default::default()
        };
        let sell_aapl = OrderIntent {
            side: OrderSide::Sell,
            ..simple_limit_buy("exit-aapl", "AAPL", "5", "100")
        };
        let e_ks = evaluate_order_batch_with_context(
            &policy,
            &healthy_snap,
            &spots,
            vec![limit_buy("open-nvda", "NVDA", "5", "100"), sell_aapl],
            &ks_ctx,
        );
        assert_eq!(e_ks.approved.len(), 1);
        assert_eq!(e_ks.approved[0].symbol, "AAPL");
        assert_eq!(e_ks.rejected[0].code, "KILL_SWITCH_ACTIVE");

        // 3. Daily drawdown breach (-6% >= 5% limit) halts opening BUY
        let mut dd_snap = healthy_snap.clone();
        dd_snap.equity_nav = fd("28200"); // -6% from $30,000
        let e_dd = evaluate_order_batch(&policy, &dd_snap, &spots, vec![limit_buy("dd", "NVDA", "5", "100")]);
        assert_eq!(e_dd.rejected[0].code, "DAILY_DRAWDOWN_LIMIT_EXCEEDED");

        // 4. Closed /v2/clock blocks opening BUY
        let closed_clock = MarketClock {
            timestamp_utc: "2026-06-06T03:00:00Z".into(),
            is_open: false,
            next_open_utc: "2026-06-08T13:30:00Z".into(),
            next_close_utc: "2026-06-08T20:00:00Z".into(),
            ..Default::default()
        };
        let clk_ctx = RiskEvalContext {
            market_clock: Some(&closed_clock),
            ..Default::default()
        };
        let e_clk = evaluate_order_batch_with_context(
            &policy,
            &healthy_snap,
            &spots,
            vec![limit_buy("closed", "NVDA", "5", "100")],
            &clk_ctx,
        );
        assert_eq!(e_clk.rejected[0].code, "MARKET_CLOSED");

        // 5. Asset spec non-tradable, non-shortable, non-fractionable
        let mut specs = BTreeMap::new();
        specs.insert(
            "NVDA".into(),
            AssetSpec {
                symbol: "NVDA".into(),
                status: "active".into(),
                tradable: false,
                marginable: true,
                shortable: false,
                easy_to_borrow: false,
                fractionable: false,
                asset_class: "us_equity".into(),
                name: "NVIDIA".into(),
                overnight_tradable: false,
            },
        );
        specs.insert(
            "MSFT".into(),
            AssetSpec {
                symbol: "MSFT".into(),
                status: "active".into(),
                tradable: true,
                marginable: true,
                shortable: false,
                easy_to_borrow: false,
                fractionable: false,
                asset_class: "us_equity".into(),
                name: "Microsoft".into(),
                overnight_tradable: true,
            },
        );
        let spec_ctx = RiskEvalContext {
            asset_specs: &specs,
            ..Default::default()
        };
        let mut spec_policy = policy.clone();
        // Explicit opt-out so `ASSET_NOT_FRACTIONABLE` is exercised directly on non-bracket fractional order.
        spec_policy.require_bracket_on_entry = false;
        let e_spec = evaluate_order_batch_with_context(
            &spec_policy,
            &healthy_snap,
            &spots,
            vec![
                simple_limit_buy("nt", "NVDA", "5", "100"),
                simple_limit_buy("nf", "MSFT", "1.5", "100"),
                OrderIntent {
                    side: OrderSide::Sell,
                    ..simple_limit_buy("ns", "MSFT", "2", "100")
                },
            ],
            &spec_ctx,
        );
        let spec_codes: Vec<&str> = e_spec.rejected.iter().map(|r| r.code.as_str()).collect();
        assert_eq!(
            spec_codes,
            vec!["ASSET_NOT_TRADABLE", "ASSET_NOT_FRACTIONABLE", "ASSET_NOT_SHORTABLE"]
        );

        // 6. max_order_notional_usd & max_orders_per_day & max 1 order/symbol/cycle
        let daily_stats = DailyOrderStats {
            orders_submitted_today: 1,
            gross_notional_today_usd: fd("1000"),
        };
        let cap_ctx = RiskEvalContext {
            daily_stats: Some(&daily_stats),
            ..Default::default()
        };
        let e_cap = evaluate_order_batch_with_context(
            &policy,
            &healthy_snap,
            &spots,
            vec![
                limit_buy("too-big", "NVDA", "20", "100"),  // $2000 > $1500 cap
                limit_buy("ok-1", "NVDA", "5", "100"),      // Approved (orders_today 1 -> 2)
                limit_buy("dup-sym", "NVDA", "1", "100"),   // Same symbol in cycle -> DUPLICATE_SYMBOL_IN_CYCLE
                limit_buy("over-day", "MSFT", "5", "100"),  // orders_today == 2 -> MAX_ORDERS_PER_DAY_EXCEEDED
            ],
            &cap_ctx,
        );
        assert_eq!(e_cap.approved.len(), 1);
        let cap_codes: Vec<&str> = e_cap.rejected.iter().map(|r| r.code.as_str()).collect();
        assert_eq!(
            cap_codes,
            vec![
                "MAX_ORDER_NOTIONAL_EXCEEDED",
                "DUPLICATE_SYMBOL_IN_CYCLE",
                "MAX_ORDERS_PER_DAY_EXCEEDED"
            ]
        );
    }

    #[test]
    fn p1_9_passive_tick_rounding_respects_side_and_one_dollar_threshold() {
        let buy_above = round_limit_price_passive(
            AssetType::Equity,
            "NVDA",
            OrderSide::Buy,
            fd("125.4599"),
        )
        .unwrap();
        assert_eq!(buy_above, fd("125.45"));
        assert!(buy_above.is_tick_aligned(required_price_tick(AssetType::Equity, "NVDA", buy_above)));

        let sell_above = round_limit_price_passive(
            AssetType::Equity,
            "NVDA",
            OrderSide::Sell,
            fd("125.4501"),
        )
        .unwrap();
        assert_eq!(sell_above, fd("125.46"));

        let buy_sub = round_limit_price_passive(
            AssetType::Equity,
            "PENNY",
            OrderSide::Buy,
            fd("0.87654321"),
        )
        .unwrap();
        assert_eq!(buy_sub, fd("0.8765"));

        // Crossing $1.00 boundary upward on SELL must land on a $0.01 multiple ($1.00)
        let sell_cross = round_limit_price_passive(
            AssetType::Equity,
            "PENNY",
            OrderSide::Sell,
            fd("0.99991"),
        )
        .unwrap();
        assert_eq!(sell_cross, fd("1.00"));
        assert!(sell_cross.is_tick_aligned(required_price_tick(AssetType::Equity, "PENNY", sell_cross)));
    }

    #[test]
    fn extended_hours_and_23_5_overnight_stage_a_gates_and_quote_staleness() {
        assert!(
            RiskPolicy::default().allow_extended_hours,
            "RiskPolicy::default().allow_extended_hours must default to true"
        );
        let sun_2141_utc = DateTime::parse_from_rfc3339("2026-12-07T02:41:50Z")
            .unwrap()
            .with_timezone(&Utc);
        let overnight_clock = MarketClock::from_session(
            sun_2141_utc.to_rfc3339(),
            MarketSession::Overnight,
            ScheduleMode::Hours23_5,
            "2026-12-07T09:00:00Z".into(),
            "2026-12-07T09:00:00Z".into(),
        );
        let mut policy = RiskPolicy {
            max_single_position_pct: fd("0.30"),
            max_options_allocation_pct: fd("0.20"),
            max_orders_per_cycle: 10,
            allow_options: true,
            allow_market_orders: true,
            allow_extended_hours: true,
            max_quote_age_seconds: 300,
            // Explicit opt-out so this test exercises extended-hours opening equity rules.
            require_bracket_on_entry: false,
            ..Default::default()
        };
        let mut snap = base_snapshot();
        snap.equity_nav = fd("50000");
        snap.last_equity = fd("50000");
        snap.cash = fd("50000");
        snap.buying_power = fd("50000");

        let mut spots = BTreeMap::new();
        spots.insert("BRK.B".into(), fd("485"));
        spots.insert("ILLIQ".into(), fd("50"));
        spots.insert("NVDA".into(), fd("100"));
        spots.insert("MSFT".into(), fd("200"));
        spots.insert("AAPL270115C00200000".into(), fd("5"));

        let mut specs = BTreeMap::new();
        specs.insert(
            "BRK.B".into(),
            AssetSpec {
                symbol: "BRK.B".into(),
                status: "active".into(),
                tradable: true,
                marginable: true,
                shortable: true,
                easy_to_borrow: true,
                fractionable: true,
                asset_class: "us_equity".into(),
                name: "Berkshire Hathaway B".into(),
                overnight_tradable: true,
            },
        );
        specs.insert(
            "ILLIQ".into(),
            AssetSpec {
                symbol: "ILLIQ".into(),
                status: "active".into(),
                tradable: true,
                marginable: true,
                shortable: true,
                easy_to_borrow: true,
                fractionable: true,
                asset_class: "us_equity".into(),
                name: "Illiquid Corp".into(),
                overnight_tradable: false,
            },
        );
        specs.insert(
            "NVDA".into(),
            AssetSpec {
                symbol: "NVDA".into(),
                status: "active".into(),
                tradable: true,
                marginable: true,
                shortable: true,
                easy_to_borrow: true,
                fractionable: true,
                asset_class: "us_equity".into(),
                name: "NVIDIA".into(),
                overnight_tradable: true,
            },
        );
        specs.insert(
            "MSFT".into(),
            AssetSpec {
                symbol: "MSFT".into(),
                status: "active".into(),
                tradable: true,
                marginable: true,
                shortable: true,
                easy_to_borrow: true,
                fractionable: true,
                asset_class: "us_equity".into(),
                name: "Microsoft".into(),
                overnight_tradable: true,
            },
        );

        // Quote 600s old (> 300s default, <= 900s widened overnight bound) -> MUST PASS during Overnight
        let mut live_quotes = BTreeMap::new();
        live_quotes.insert(
            "BRK.B".into(),
            LiveQuote {
                symbol: "BRK.B".into(),
                bid_price: Some(fd("484.80")),
                ask_price: Some(fd("485.20")),
                last_price: Some(fd("485.00")),
                timestamp_utc: Some((sun_2141_utc - chrono::Duration::seconds(600)).to_rfc3339()),
            },
        );

        let ov_ctx = RiskEvalContext {
            now_utc: sun_2141_utc,
            market_clock: Some(&overnight_clock),
            asset_specs: &specs,
            live_quotes: &live_quotes,
            schedule_mode: ScheduleMode::Hours23_5,
            ..Default::default()
        };

        let mut brk_ok = simple_limit_buy("brk-ov", "BRK.B", "2", "485");
        brk_ok.extended_hours = true;
        brk_ok.time_in_force = Some("day".into());

        let mut illiq_ord = simple_limit_buy("illiq-ov", "ILLIQ", "2", "50");
        illiq_ord.extended_hours = true;
        illiq_ord.time_in_force = Some("day".into());

        let opt_ord = OrderIntent {
            client_order_id: "opt-ov".into(),
            symbol: "AAPL270115C00200000".into(),
            asset_type: AssetType::Option,
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            quantity: fd("1"),
            limit_price: Some(fd("5.00")),
            stop_price: None,
            option_type: Some("CALL".into()),
            strike: Some(fd("200")),
            expiration: Some("2027-01-15".into()),
            position_intent: None,
            extended_hours: false,
            time_in_force: Some("day".into()),
            order_class: None,
            take_profit_price: Some(fd("7.50")),
            stop_loss_price: None,
            stop_loss_limit_price: None,
            rationale: "Option during overnight".into(),
        };

        let mkt_ord = OrderIntent {
            order_type: OrderType::Market,
            limit_price: None,
            ..simple_limit_buy("mkt-ov", "NVDA", "2", "100")
        };

        let mut frac_ord = simple_limit_buy("frac-ov", "MSFT", "1.5", "200");
        frac_ord.extended_hours = true;
        frac_ord.time_in_force = Some("day".into());

        let eval = evaluate_order_batch_with_context(
            &policy,
            &snap,
            &spots,
            vec![brk_ok.clone(), illiq_ord, opt_ord, mkt_ord, frac_ord],
            &ov_ctx,
        );
        assert_eq!(eval.approved.len(), 1, "rejected: {:?}", eval.rejected);
        assert_eq!(eval.approved[0].symbol, "BRK.B");
        let rej_codes: Vec<(&str, &str)> = eval
            .rejected
            .iter()
            .map(|r| (r.order.symbol.as_str(), r.code.as_str()))
            .collect();
        assert_eq!(
            rej_codes,
            vec![
                ("ILLIQ", "ASSET_NOT_OVERNIGHT_TRADABLE"),
                ("AAPL270115C00200000", "OPTIONS_MARKET_CLOSED"),
                ("NVDA", "EXTENDED_HOURS_ORDER_INVALID"),
                ("MSFT", "EXTENDED_HOURS_ORDER_INVALID"),
            ]
        );

        // Quote 950s old (> 900s widened bound) MUST still fail closed with STALE_QUOTE!
        live_quotes.get_mut("BRK.B").unwrap().timestamp_utc =
            Some((sun_2141_utc - chrono::Duration::seconds(950)).to_rfc3339());
        let stale_ctx = RiskEvalContext {
            now_utc: sun_2141_utc,
            market_clock: Some(&overnight_clock),
            asset_specs: &specs,
            live_quotes: &live_quotes,
            schedule_mode: ScheduleMode::Hours23_5,
            ..Default::default()
        };
        let e_stale = evaluate_order_batch_with_context(&policy, &snap, &spots, vec![brk_ok.clone()], &stale_ctx);
        assert_eq!(e_stale.rejected[0].code, "STALE_QUOTE");

        // Maintenance break blocks opening order even with extended_hours=true
        let mb_clock = MarketClock::from_session(
            "2026-12-08T01:30:00Z".into(),
            MarketSession::MaintenanceBreak,
            ScheduleMode::Hours23_5,
            "2026-12-08T02:00:00Z".into(),
            String::new(),
        );
        let mb_ctx = RiskEvalContext {
            now_utc: DateTime::parse_from_rfc3339("2026-12-08T01:30:00Z")
                .unwrap()
                .with_timezone(&Utc),
            market_clock: Some(&mb_clock),
            asset_specs: &specs,
            schedule_mode: ScheduleMode::Hours23_5,
            ..Default::default()
        };
        let e_mb = evaluate_order_batch_with_context(&policy, &snap, &spots, vec![brk_ok.clone()], &mb_ctx);
        assert_eq!(e_mb.rejected[0].code, "MARKET_CLOSED");

        // Explicit allow_extended_hours=false rejects extended_hours order during Overnight
        policy.allow_extended_hours = false;
        let disabled_ctx = RiskEvalContext {
            now_utc: sun_2141_utc,
            market_clock: Some(&overnight_clock),
            asset_specs: &specs,
            schedule_mode: ScheduleMode::Hours23_5,
            ..Default::default()
        };
        let e_dis = evaluate_order_batch_with_context(&policy, &snap, &spots, vec![brk_ok.clone()], &disabled_ctx);
        assert_eq!(e_dis.rejected[0].code, "EXTENDED_HOURS_ORDER_INVALID");

        // Re-enable extended hours and verify three subtle edge cases:
        policy.allow_extended_hours = true;

        // 1. Dash-keyed `BRK-B` in asset_specs with `overnight_tradable: false` still blocks `BRK.B`
        let mut dash_specs = BTreeMap::new();
        dash_specs.insert(
            "BRK-B".to_string(),
            AssetSpec {
                symbol: "BRK-B".into(),
                status: "active".into(),
                tradable: true,
                marginable: true,
                shortable: true,
                easy_to_borrow: true,
                fractionable: true,
                asset_class: "us_equity".into(),
                name: "Berkshire".into(),
                overnight_tradable: false,
            },
        );
        let dash_ctx = RiskEvalContext {
            now_utc: sun_2141_utc,
            market_clock: Some(&overnight_clock),
            asset_specs: &dash_specs,
            schedule_mode: ScheduleMode::Hours23_5,
            ..Default::default()
        };
        let e_dash = evaluate_order_batch_with_context(&policy, &snap, &spots, vec![brk_ok.clone()], &dash_ctx);
        assert_eq!(e_dash.rejected[0].code, "ASSET_NOT_OVERNIGHT_TRADABLE");

        // 2. Risk-reducing SELL LIMIT with `extended_hours=true` during MaintenanceBreak MUST be rejected
        let mut held_snap = snap.clone();
        held_snap.positions.push(PositionSnapshot {
            symbol: "BRK.B".into(),
            asset_type: AssetType::Equity,
            quantity: fd("10"),
            avg_cost: fd("480"),
            mark_price: fd("485"),
            market_value: fd("4850"),
            unrealized_pnl: fd("50"),
            option_type: None,
            strike: None,
            expiration: None,
        });
        let mut rr_ext_sell = simple_limit_buy("rr-ext-mb", "BRK.B", "5", "485");
        rr_ext_sell.side = OrderSide::Sell;
        rr_ext_sell.extended_hours = true;
        rr_ext_sell.time_in_force = Some("day".into());
        let e_rr_ext = evaluate_order_batch_with_context(
            &policy,
            &held_snap,
            &spots,
            vec![rr_ext_sell],
            &mb_ctx,
        );
        assert_eq!(e_rr_ext.rejected[0].code, "MARKET_CLOSED");

        // 3. `ScheduleMode::Legacy16h` clamps a `23_5` Overnight gateway clock -> Closed (`MARKET_CLOSED`)
        let legacy_ctx = RiskEvalContext {
            now_utc: sun_2141_utc,
            market_clock: Some(&overnight_clock),
            asset_specs: &specs,
            schedule_mode: ScheduleMode::Legacy16h,
            ..Default::default()
        };
        let e_legacy = evaluate_order_batch_with_context(&policy, &snap, &spots, vec![brk_ok], &legacy_ctx);
        assert_eq!(e_legacy.rejected[0].code, "MARKET_CLOSED");

        // 4. Non-simple order classes (`oto`, `oco`) with `extended_hours=true` MUST be rejected in Stage A
        let ext_cls_ctx = RiskEvalContext {
            now_utc: sun_2141_utc,
            market_clock: Some(&overnight_clock),
            asset_specs: &specs,
            schedule_mode: ScheduleMode::Hours23_5,
            ..Default::default()
        };
        for cls in [OrderClass::Oto, OrderClass::Oco] {
            let mut complex_ext = simple_limit_buy("ext-complex", "BRK.B", "5", "485");
            complex_ext.side = OrderSide::Sell;
            complex_ext.position_intent = Some(PositionIntentKind::SellToClose);
            complex_ext.order_class = Some(cls);
            complex_ext.extended_hours = true;
            complex_ext.time_in_force = Some("day".into());
            let eval_cls = evaluate_order_batch_with_context(
                &policy,
                &held_snap,
                &spots,
                vec![complex_ext],
                &ext_cls_ctx,
            );
            assert_eq!(
                eval_cls.rejected.len(),
                1,
                "expected Stage A rejection for {cls:?} with extended_hours=true"
            );
            assert_eq!(eval_cls.rejected[0].code, "EXTENDED_HOURS_ORDER_INVALID");
        }
    }

    #[test]
    fn short_term_alpha_post_mortem_guardrails_block_option_oversize_underlying_stack_spread_and_usd_daily_loss() {
        let tpl = crate::templates::get_bundled_template("system-short-term-alpha")
            .expect("bundled short-term-alpha template must exist");
        assert_eq!(tpl.version, "1.3.0");
        assert!(tpl.body_markdown.contains("100% realized win rate"));
        assert!(tpl.body_markdown.contains("Breakeven+ Profit Ratcheting"));
        assert!(tpl.body_markdown.contains("Analysis-Driven Structural Stop-Losses"));
        assert!((tpl.risk_profile.max_single_position_pct - 0.20).abs() < 1e-9);
        assert!((tpl.risk_profile.max_options_allocation_pct - 0.15).abs() < 1e-9);
        assert_eq!(tpl.risk_profile.max_single_option_position_pct, Some(0.05));
        assert_eq!(tpl.risk_profile.max_daily_drawdown_pct, Some(0.025));
        assert_eq!(tpl.risk_profile.max_orders_per_cycle, 5);

        let mut policy = RiskPolicy::from_template_and_overrides(
            &tpl.risk_profile,
            &crate::config::RiskOverrides::default(),
        )
        .unwrap();
        policy.max_daily_loss_usd = Some(fd("2500"));
        policy.require_bracket_on_entry = false;

        let now = Utc::now();
        let exp = (now.with_timezone(&New_York).date_naive() + chrono::Duration::days(30))
            .format("%Y-%m-%d")
            .to_string();
        let app_occ = crate::wire::format_occ_option_symbol("APP", &exp, "CALL", 435.0).unwrap();

        let base_snap = AccountSnapshot {
            equity_nav: fd("100000"),
            last_equity: fd("100000"),
            cash: fd("80000"),
            buying_power: fd("80000"),
            non_marginable_buying_power: Some(fd("80000")),
            options_trading_level: Some(2),
            account_status: "ACTIVE".into(),
            positions: vec![PositionSnapshot {
                symbol: "APP".into(),
                asset_type: AssetType::Equity,
                quantity: fd("38"),
                avg_cost: fd("433.89"),
                mark_price: fd("433.89"),
                market_value: fd("16487.82"),
                unrealized_pnl: FixedDecimal::ZERO,
                option_type: None,
                strike: None,
                expiration: None,
            }],
            ..Default::default()
        };

        let mut spots = BTreeMap::new();
        spots.insert("APP".into(), fd("433.89"));
        spots.insert(app_occ.clone(), fd("41.00"));
        spots.insert("NVDA".into(), fd("150.00"));
        let nvda_occ = crate::wire::format_occ_option_symbol("NVDA", &exp, "CALL", 150.0).unwrap();
        spots.insert(nvda_occ.clone(), fd("5.00"));

        let mk_opt = |cid: &str, sym: &str, qty: &str, px: &str, strike: &str, tp: &str| OrderIntent {
            client_order_id: cid.into(),
            symbol: sym.into(),
            asset_type: AssetType::Option,
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            quantity: fd(qty),
            limit_price: Some(fd(px)),
            stop_price: None,
            option_type: Some("CALL".into()),
            strike: Some(fd(strike)),
            expiration: Some(exp.clone()),
            position_intent: Some(PositionIntentKind::BuyToOpen),
            extended_hours: false,
            time_in_force: Some("day".into()),
            order_class: Some(OrderClass::Simple),
            take_profit_price: Some(fd(tp)),
            stop_loss_price: Some(fd("2.50")),
            stop_loss_limit_price: None,
            rationale: "test option".into(),
        };

        // 1. Wide 31.6% option bid-ask spread (bid $29.80 / ask $41.00) -> EXCESSIVE_QUOTE_SPREAD
        let mut wide_quotes = BTreeMap::new();
        wide_quotes.insert(
            app_occ.clone(),
            LiveQuote {
                symbol: app_occ.clone(),
                bid_price: Some(fd("29.80")),
                ask_price: Some(fd("41.00")),
                last_price: Some(fd("35.40")),
                timestamp_utc: Some(now.to_rfc3339()),
            },
        );
        let wide_ctx = RiskEvalContext {
            now_utc: now,
            live_quotes: &wide_quotes,
            ..Default::default()
        };
        let e_wide = evaluate_order_batch_with_context(
            &policy,
            &base_snap,
            &spots,
            vec![mk_opt("o-wide", &app_occ, "1", "35.40", "435", "65.00")],
            &wide_ctx,
        );
        assert_eq!(e_wide.rejected[0].code, "EXCESSIVE_QUOTE_SPREAD");

        // 2. Combined underlying stacking: holding $16,487.82 APP equity + $4,100 APP call = $20,587.82 > $20,000 (20%)
        let e_stack = evaluate_order_batch(
            &policy,
            &base_snap,
            &spots,
            vec![mk_opt("o-stack", &app_occ, "1", "41.00", "435", "82.00")],
        );
        assert_eq!(e_stack.rejected[0].code, "MAX_SINGLE_POSITION_EXCEEDED");
        assert!(e_stack.rejected[0].reason.contains("combined underlying exposure for APP"));

        // 3. Single option contract exceeding 5% NAV ($12,300 > $5,000) -> MAX_SINGLE_OPTION_POSITION_EXCEEDED
        let e_single_opt = evaluate_order_batch(
            &policy,
            &base_snap,
            &spots,
            vec![mk_opt("o-big", &nvda_occ, "12", "5.00", "150", "10.00")],
        );
        assert_eq!(e_single_opt.rejected[0].code, "MAX_SINGLE_OPTION_POSITION_EXCEEDED");

        // 4. Clean 4% NAV option on uncorrelated NVDA with tight 4% spread -> APPROVED
        let mut tight_quotes = BTreeMap::new();
        tight_quotes.insert(
            nvda_occ.clone(),
            LiveQuote {
                symbol: nvda_occ.clone(),
                bid_price: Some(fd("4.90")),
                ask_price: Some(fd("5.10")),
                last_price: Some(fd("5.00")),
                timestamp_utc: Some(now.to_rfc3339()),
            },
        );
        let mut tight_contracts = BTreeMap::new();
        tight_contracts.insert(
            nvda_occ.clone(),
            HydratedOptionContract {
                occ_symbol: nvda_occ.clone(),
                option_type: "CALL".into(),
                strike: 150.0,
                expiration: exp.clone(),
                dte: 30,
                bid: Some(4.90),
                ask: Some(5.10),
                mark: 5.00,
                delta: Some(0.20),
                iv: Some(0.45),
                ..Default::default()
            },
        );
        let tight_ctx = RiskEvalContext {
            now_utc: now,
            live_quotes: &tight_quotes,
            option_contracts: &tight_contracts,
            ..Default::default()
        };
        let e_ok = evaluate_order_batch_with_context(
            &policy,
            &base_snap,
            &spots,
            vec![mk_opt("o-ok", &nvda_occ, "8", "5.00", "150", "10.00")],
            &tight_ctx,
        );
        assert_eq!(e_ok.approved.len(), 1, "rejected: {:?}", e_ok.rejected);

        // 5. Gateway max_daily_loss_usd ($2,500) halts opening orders even when pct cap (5%) not hit,
        //    while allowing risk-reducing closing sells AND surfacing DAILY_DRAWDOWN_BREAKER_ACTIVE banner!
        let mut dd_policy = policy.clone();
        dd_policy.max_daily_drawdown_pct = fd("0.05");
        let mut dd_snap = base_snap.clone();
        dd_snap.last_equity = fd("104919.75");
        dd_snap.equity_nav = fd("101549.03"); // -$3,370.72 loss (3.21% < 5%, but > $2,500 USD cap!)

        let e_dd_open = evaluate_order_batch(
            &dd_policy,
            &dd_snap,
            &spots,
            vec![simple_limit_buy("dd-open", "NVDA", "10", "150")],
        );
        assert_eq!(e_dd_open.rejected[0].code, "DAILY_DRAWDOWN_LIMIT_EXCEEDED");
        assert!(e_dd_open.rejected[0].reason.contains("max_daily_loss_usd"));

        let mut close_app = simple_limit_buy("dd-close", "APP", "10", "433.89");
        close_app.side = OrderSide::Sell;
        let e_dd_close = evaluate_order_batch(&dd_policy, &dd_snap, &spots, vec![close_app]);
        assert_eq!(e_dd_close.approved.len(), 1, "risk-reducing close must stay allowed during daily loss halt");

        let banner = crate::adapters::daily_drawdown_prompt_banner(&dd_snap, &dd_policy)
            .expect("daily drawdown banner must fire");
        assert!(banner.contains("DAILY_DRAWDOWN_BREAKER_ACTIVE"));

        // 6. Stage A fail-closed MISSING_LIVE_OPTION_QUOTE blocks unquoted / one-sided opening
        //    option orders (including averaging down on an existing option holding!) while keeping
        //    risk-reducing SELL_TO_CLOSE exits allowed.
        let mut held_opt_snap = base_snap.clone();
        held_opt_snap.positions.push(PositionSnapshot {
            symbol: nvda_occ.clone(),
            asset_type: AssetType::Option,
            quantity: fd("2"),
            avg_cost: fd("5.00"),
            mark_price: fd("5.00"),
            market_value: fd("1000.00"),
            unrealized_pnl: FixedDecimal::ZERO,
            option_type: Some("CALL".into()),
            strike: Some(fd("150")),
            expiration: Some(exp.clone()),
        });
        let empty_live_ctx = RiskEvalContext {
            now_utc: now,
            require_live_option_quotes: true,
            ..Default::default()
        };
        let e_missing_q = evaluate_order_batch_with_context(
            &policy,
            &held_opt_snap,
            &spots,
            vec![mk_opt("o-unquoted-add", &nvda_occ, "1", "5.00", "150", "10.00")],
            &empty_live_ctx,
        );
        assert_eq!(e_missing_q.rejected[0].code, "MISSING_LIVE_OPTION_QUOTE");

        let mut onesided_quotes = BTreeMap::new();
        onesided_quotes.insert(
            nvda_occ.clone(),
            LiveQuote {
                symbol: nvda_occ.clone(),
                bid_price: None,
                ask_price: Some(fd("5.10")),
                last_price: Some(fd("5.00")),
                timestamp_utc: Some(now.to_rfc3339()),
            },
        );
        let onesided_ctx = RiskEvalContext {
            now_utc: now,
            live_quotes: &onesided_quotes,
            require_live_option_quotes: true,
            ..Default::default()
        };
        let e_onesided = evaluate_order_batch_with_context(
            &policy,
            &held_opt_snap,
            &spots,
            vec![mk_opt("o-onesided", &nvda_occ, "1", "5.00", "150", "10.00")],
            &onesided_ctx,
        );
        assert_eq!(e_onesided.rejected[0].code, "MISSING_LIVE_OPTION_QUOTE");

        let mut close_opt = mk_opt("o-close-unquoted", &nvda_occ, "2", "5.00", "150", "10.00");
        close_opt.side = OrderSide::Sell;
        close_opt.position_intent = Some(PositionIntentKind::SellToClose);
        close_opt.take_profit_price = None;
        close_opt.stop_loss_price = None;
        let e_close_opt = evaluate_order_batch_with_context(
            &policy,
            &held_opt_snap,
            &spots,
            vec![close_opt],
            &empty_live_ctx,
        );
        assert_eq!(
            e_close_opt.approved.len(),
            1,
            "risk-reducing SELL_TO_CLOSE must remain allowed without live option quote; rejected={:?}",
            e_close_opt.rejected
        );

        // 7. Combined underlying exposure holds even when allow_options=false (holding existing option)
        //    AND on opening equity shorts!
        let mut opt_only_snap = base_snap.clone();
        opt_only_snap.positions = vec![PositionSnapshot {
            symbol: app_occ.clone(),
            asset_type: AssetType::Option,
            quantity: fd("3"),
            avg_cost: fd("41.00"),
            mark_price: fd("31.00"),
            market_value: fd("9300.00"),
            unrealized_pnl: fd("-3000.00"),
            option_type: Some("CALL".into()),
            strike: Some(fd("435")),
            expiration: Some(exp.clone()),
        }];
        let mut no_opt_policy = policy.clone();
        no_opt_policy.allow_options = false;
        let e_eq_over_opt = evaluate_order_batch(
            &no_opt_policy,
            &opt_only_snap,
            &spots,
            vec![simple_limit_buy("eq-over-opt", "APP", "30", "433.89")], // $13,016 + $9,300 = $22,316 > $20,000
        );
        assert_eq!(e_eq_over_opt.rejected[0].code, "MAX_SINGLE_POSITION_EXCEEDED");
        assert!(e_eq_over_opt.rejected[0].reason.contains("combined underlying exposure for APP"));

        let mut short_snap = opt_only_snap.clone();
        short_snap.shorting_enabled = true;
        let mut short_app = simple_limit_buy("short-over-opt", "APP", "30", "433.89");
        short_app.side = OrderSide::Sell;
        let e_short_over_opt = evaluate_order_batch(&policy, &short_snap, &spots, vec![short_app]);
        assert_eq!(e_short_over_opt.rejected[0].code, "MAX_SINGLE_POSITION_EXCEEDED");
        assert!(e_short_over_opt.rejected[0].reason.contains("combined underlying exposure for APP"));

        // 8. Deterministic same-session anti-churn cooldown blocks buying back MSFT 20m after profit-take!
        assert_eq!(tpl.risk_profile.same_session_reentry_cooldown_mins, Some(120));
        let fixed_now = chrono::DateTime::parse_from_rfc3339("2026-12-08T19:47:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let msft_fills = vec![
            crate::broker::BrokerFill {
                client_fill_id: "f-buy".into(),
                broker_order_ref: "b-buy".into(),
                symbol: "MSFT".into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Buy,
                order_type: OrderType::Limit,
                quantity: fd("54"),
                fill_price: fd("453.00"),
                notional: fd("24462.00"),
                fee: FixedDecimal::ZERO,
                realized_pnl: FixedDecimal::ZERO,
                option_type: None,
                strike: None,
                expiration: None,
                executed_at_utc: "2026-12-07T15:00:00Z".into(),
                rationale: "open".into(),
            },
            crate::broker::BrokerFill {
                client_fill_id: "f-sell".into(),
                broker_order_ref: "b-sell".into(),
                symbol: "MSFT".into(),
                asset_type: AssetType::Equity,
                side: OrderSide::Sell,
                order_type: OrderType::Limit,
                quantity: fd("54"),
                fill_price: fd("475.75"),
                notional: fd("25690.50"),
                fee: FixedDecimal::ZERO,
                realized_pnl: fd("1227.36"),
                option_type: None,
                strike: None,
                expiration: None,
                executed_at_utc: "2026-12-08T19:27:00Z".into(),
                rationale: "take profit".into(),
            },
        ];
        let same_day_cd = reconstruct_same_session_closed_symbols(&msft_fills, fixed_now, 120);
        assert_eq!(same_day_cd.len(), 1);
        assert_eq!(same_day_cd[0].underlying, "MSFT");
        assert_eq!(same_day_cd[0].remaining_mins, 100);

        let mut spots_msft = spots.clone();
        spots_msft.insert("MSFT".into(), fd("476.78"));
        let churn_ctx = RiskEvalContext {
            now_utc: fixed_now,
            same_session_closed: &same_day_cd,
            ..Default::default()
        };
        let e_churn = evaluate_order_batch_with_context(
            &policy,
            &base_snap,
            &spots_msft,
            vec![simple_limit_buy("msft-reenter", "MSFT", "10", "476.78")],
            &churn_ctx,
        );
        assert_eq!(e_churn.rejected[0].code, "SAME_SESSION_CHURN_COOLDOWN");

        // After 120m cooldown expires (21:30Z) or next day -> allowed!
        let after_cd = chrono::DateTime::parse_from_rfc3339("2026-12-08T21:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert!(reconstruct_same_session_closed_symbols(&msft_fills, after_cd, 120).is_empty());

        // 9. RiskOverrides parses & applies max_single_option_position_pct, max_option_spread_pct,
        //    and same_session_reentry_cooldown_mins from agent_config.txtpb.
        let cfg_parsed = crate::config::AgentConfig::parse_txtpb(
            r#"
            agent_id: "ag-sta-ov"
            template_slug: "system-short-term-alpha"
            max_single_option_position_pct: 0.08
            max_option_spread_pct: 0.07
            same_session_reentry_cooldown_mins: 90
            "#,
        )
        .unwrap();
        let pol_ov =
            RiskPolicy::from_template_and_overrides(&tpl.risk_profile, &cfg_parsed.risk_overrides)
                .unwrap();
        assert_eq!(pol_ov.max_single_option_position_pct, Some(fd("0.08")));
        assert_eq!(pol_ov.max_option_spread_pct, fd("0.07"));
        assert_eq!(pol_ov.same_session_reentry_cooldown_mins, Some(90));
    }

    #[test]
    fn target_invested_cap_blocks_opens_allows_trims_and_ignores_realized_gains() {
        let mut spots = BTreeMap::new();
        spots.insert("AAPL".into(), fd("100"));
        spots.insert("MSFT".into(), fd("150"));
        spots.insert("NVDA".into(), fd("100"));

        let make_eq_pos = |sym: &str, qty: &str, px: &str, mv: &str| PositionSnapshot {
            symbol: sym.into(),
            asset_type: AssetType::Equity,
            quantity: fd(qty),
            avg_cost: fd(px),
            mark_price: fd(px),
            market_value: fd(mv),
            unrealized_pnl: FixedDecimal::ZERO,
            option_type: None,
            strike: None,
            expiration: None,
        };

        let base_policy = RiskPolicy {
            max_single_position_pct: FixedDecimal::ONE,
            max_orders_per_cycle: 5,
            allow_short: true,
            allow_margin: true,
            max_gross_leverage: fd("2.0"),
            enforce_pdt_guard: false,
            require_bracket_on_entry: false,
            target_invested_cap_usd: Some(fd("2000")),
            force_exit_to_target: false,
            ..Default::default()
        };

        // 1. $5k equity, $4.2k invested, $2k cap, force_exit=false -> orderly exit, open blocked, trim allowed.
        let snap_over = AccountSnapshot {
            as_of_utc: "2026-06-01T14:30:00Z".into(),
            equity_nav: fd("5000"),
            cash: fd("800"),
            buying_power: fd("800"),
            last_equity: fd("5000"),
            shorting_enabled: true,
            positions: vec![make_eq_pos("AAPL", "42", "100", "4200")],
            ..Default::default()
        };
        let state_over = compute_invested_capital_cap_state(&base_policy, &snap_over, &[], &spots)
            .unwrap()
            .unwrap();
        assert_eq!(state_over.mode, "orderly_exit_to_target");
        assert_eq!(state_over.current_invested_usd, fd("4200"));
        assert_eq!(state_over.excess_invested_usd, fd("2200"));
        assert_eq!(state_over.remaining_investable_headroom_usd, FixedDecimal::ZERO);

        let force_policy = RiskPolicy {
            force_exit_to_target: true,
            ..base_policy.clone()
        };
        let state_force =
            compute_invested_capital_cap_state(&force_policy, &snap_over, &[], &spots)
                .unwrap()
                .unwrap();
        assert_eq!(state_force.mode, "force_exit_to_target");

        let trim_sell = OrderIntent {
            side: OrderSide::Sell,
            ..simple_limit_buy("sell-trim", "AAPL", "22", "100")
        };
        let eval_over = evaluate_order_batch(
            &base_policy,
            &snap_over,
            &spots,
            vec![simple_limit_buy("buy-over", "NVDA", "1", "100"), trim_sell],
        );
        assert_eq!(eval_over.approved.len(), 1);
        assert_eq!(eval_over.approved[0].client_order_id, "sell-trim");
        assert_eq!(eval_over.rejected.len(), 1);
        assert_eq!(eval_over.rejected[0].code, "TARGET_INVESTED_CAP_EXCEEDED");

        // 2. Cross-zero sell flip exceeding cap (long 15 @ $100, sell 40 -> short 25 = $2,500 > $2,000).
        let snap_flip = AccountSnapshot {
            equity_nav: fd("5000"),
            cash: fd("3500"),
            buying_power: fd("5000"),
            last_equity: fd("5000"),
            shorting_enabled: true,
            positions: vec![make_eq_pos("AAPL", "15", "100", "1500")],
            ..Default::default()
        };
        let flip_sell = OrderIntent {
            side: OrderSide::Sell,
            ..simple_limit_buy("sell-flip", "AAPL", "40", "100")
        };
        let eval_flip = evaluate_order_batch(&base_policy, &snap_flip, &spots, vec![flip_sell]);
        assert!(eval_flip.approved.is_empty());
        assert_eq!(eval_flip.rejected[0].code, "TARGET_INVESTED_CAP_EXCEEDED");

        // 3. Realized gains raise equity to $6,500 ($1,800 invested + $4,700 cash) -> strictly $200 headroom;
        //    same-batch cumulative opens approve $150 and reject the next $100.
        let snap_gain = AccountSnapshot {
            equity_nav: fd("6500"),
            cash: fd("4700"),
            buying_power: fd("4700"),
            last_equity: fd("6500"),
            shorting_enabled: true,
            positions: vec![make_eq_pos("AAPL", "18", "100", "1800")],
            ..Default::default()
        };
        let eval_batch = evaluate_order_batch(
            &base_policy,
            &snap_gain,
            &spots,
            vec![
                simple_limit_buy("buy-150", "MSFT", "1", "150"),
                simple_limit_buy("buy-100", "NVDA", "1", "100"),
            ],
        );
        assert_eq!(eval_batch.approved.len(), 1);
        assert_eq!(eval_batch.approved[0].client_order_id, "buy-150");
        assert_eq!(eval_batch.rejected.len(), 1);
        assert_eq!(eval_batch.rejected[0].code, "TARGET_INVESTED_CAP_EXCEEDED");

        // 4. Pending open buy order ($150) counts against the $200 headroom.
        let pending = vec![OpenOrder {
            broker_order_ref: "brk-1".into(),
            client_order_id: "open-1".into(),
            symbol: "MSFT".into(),
            asset_type: AssetType::Equity,
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            quantity: fd("1"),
            filled_quantity: FixedDecimal::ZERO,
            remaining_quantity: fd("1"),
            notional: None,
            limit_price: Some(fd("150")),
            stop_price: None,
            status: "new".into(),
            order_class: None,
            time_in_force: Some("day".into()),
            submitted_at_utc: None,
            parent_order_id: None,
        }];
        let ctx_pending = RiskEvalContext {
            open_orders: &pending,
            now_utc: fixed_now(),
            ..RiskEvalContext::default()
        };
        let eval_pending = evaluate_order_batch_with_context(
            &base_policy,
            &snap_gain,
            &spots,
            vec![simple_limit_buy("buy-after-pending", "NVDA", "1", "100")],
            &ctx_pending,
        );
        assert!(eval_pending.approved.is_empty());
        assert_eq!(eval_pending.rejected[0].code, "TARGET_INVESTED_CAP_EXCEEDED");

        // 5. Covered short CALL does not double-count encumbered underlying equity shares.
        let snap_cc = AccountSnapshot {
            equity_nav: fd("15000"),
            cash: fd("5000"),
            buying_power: fd("5000"),
            last_equity: fd("15000"),
            positions: vec![
                make_eq_pos("AAPL", "100", "100", "10000"),
                PositionSnapshot {
                    symbol: "AAPL260619C00110000".into(),
                    asset_type: AssetType::Option,
                    quantity: fd("-1"),
                    avg_cost: fd("2"),
                    mark_price: fd("2"),
                    market_value: fd("-200"),
                    unrealized_pnl: FixedDecimal::ZERO,
                    option_type: Some("CALL".into()),
                    strike: Some(fd("110")),
                    expiration: Some("2026-06-19".into()),
                },
            ],
            ..Default::default()
        };
        assert_eq!(
            compute_current_invested_usd(&snap_cc, &[], &spots).unwrap(),
            fd("10000")
        );

        // 6. Config validation rejects force_exit_to_target=true without cap and negative caps.
        let bad_force = crate::config::AgentConfig::parse_txtpb(
            r#"
            agent_id: "ag-cap-bad"
            template_slug: "system-short-term-alpha"
            force_exit_to_target: true
            "#,
        )
        .unwrap();
        assert!(bad_force.validate().is_err());

        let bad_neg = crate::config::AgentConfig::parse_txtpb(
            r#"
            agent_id: "ag-cap-neg"
            template_slug: "system-short-term-alpha"
            target_invested_cap_usd: -1.0
            "#,
        )
        .unwrap();
        assert!(bad_neg.validate().is_err());

        let good_cfg = crate::config::AgentConfig::parse_txtpb(
            r#"
            agent_id: "ag-cap-ok"
            template_slug: "system-short-term-alpha"
            target_invested_cap_usd: 2000.0
            force_exit_to_target: false
            "#,
        )
        .unwrap();
        assert!(good_cfg.validate().is_ok());

        // 7. Wire sync omits both fields when uncapped for deny_unknown_fields compatibility.
        let wire_uncapped = crate::wire::SyncedRiskPolicyWire::default();
        let raw_uncapped = serde_json::to_string(&wire_uncapped).unwrap();
        assert!(!raw_uncapped.contains("target_invested_cap_usd"));
        assert!(!raw_uncapped.contains("force_exit_to_target"));
    }

    #[test]
    fn r4_invested_cap_leg_lifting_risk_reducing_exits_pdt_and_gateway_clamp() {
        let mut spots = BTreeMap::new();
        spots.insert("AAPL".into(), fd("100"));
        spots.insert("MSFT".into(), fd("100"));

        // 1. compute_current_invested_usd fails closed on $0-marked nonzero position and unquoted
        //    uncovered short call, and cumulatively nets independent sells (preserving paired OCO legs).
        let zero_snap = AccountSnapshot {
            positions: vec![PositionSnapshot {
                symbol: "AAPL".into(),
                asset_type: AssetType::Equity,
                quantity: fd("10"),
                avg_cost: fd("100"),
                mark_price: FixedDecimal::ZERO,
                market_value: FixedDecimal::ZERO,
                unrealized_pnl: FixedDecimal::ZERO,
                option_type: None,
                strike: None,
                expiration: None,
            }],
            ..Default::default()
        };
        assert!(compute_current_invested_usd(&zero_snap, &[], &spots).is_err());

        let held_10_snap = AccountSnapshot {
            positions: vec![PositionSnapshot {
                symbol: "AAPL".into(),
                asset_type: AssetType::Equity,
                quantity: fd("10"),
                avg_cost: fd("100"),
                mark_price: fd("100"),
                market_value: fd("1000"),
                unrealized_pnl: FixedDecimal::ZERO,
                option_type: None,
                strike: None,
                expiration: None,
            }],
            ..Default::default()
        };
        let mk_open = |id: &str, sym: &str, ac: AssetType, side: OrderSide, qty: &str, px: Option<&str>, parent: Option<&str>| OpenOrder {
            broker_order_ref: id.into(),
            client_order_id: id.into(),
            symbol: sym.into(),
            asset_type: ac,
            side,
            order_type: OrderType::Limit,
            quantity: fd(qty),
            filled_quantity: FixedDecimal::ZERO,
            remaining_quantity: fd(qty),
            notional: None,
            limit_price: px.map(fd),
            stop_price: None,
            status: "new".into(),
            order_class: None,
            time_in_force: Some("day".into()),
            submitted_at_utc: None,
            parent_order_id: parent.map(str::to_string),
        };
        let dup_sells = vec![
            mk_open("s1", "AAPL", AssetType::Equity, OrderSide::Sell, "10", Some("100"), None),
            mk_open("s2", "AAPL", AssetType::Equity, OrderSide::Sell, "10", Some("100"), None),
        ];
        assert_eq!(compute_current_invested_usd(&held_10_snap, &dup_sells, &spots).unwrap(), fd("2000"));
        let oco_sells = vec![
            mk_open("tp", "AAPL", AssetType::Equity, OrderSide::Sell, "10", Some("120"), Some("p1")),
            mk_open("sl", "AAPL", AssetType::Equity, OrderSide::Sell, "10", Some("90"), Some("p1")),
        ];
        assert_eq!(compute_current_invested_usd(&held_10_snap, &oco_sells, &spots).unwrap(), fd("1000"));
        let unquoted_call = vec![mk_open("c1", "AAPL270115C00100000", AssetType::Option, OrderSide::Sell, "1", None, None)];
        assert!(compute_current_invested_usd(&AccountSnapshot::default(), &unquoted_call, &spots).is_err());

        // 2. Covered-call leg-lifting: cannot sell underlying equity while short call is open.
        let cc_snap = AccountSnapshot {
            equity_nav: fd("25000"),
            last_equity: fd("25000"),
            cash: fd("15000"),
            buying_power: fd("15000"),
            positions: vec![
                PositionSnapshot {
                    symbol: "AAPL".into(),
                    asset_type: AssetType::Equity,
                    quantity: fd("100"),
                    avg_cost: fd("100"),
                    mark_price: fd("100"),
                    market_value: fd("10000"),
                    unrealized_pnl: FixedDecimal::ZERO,
                    option_type: None,
                    strike: None,
                    expiration: None,
                },
                PositionSnapshot {
                    symbol: "AAPL270115C00120000".into(),
                    asset_type: AssetType::Option,
                    quantity: fd("-1"),
                    avg_cost: fd("3"),
                    mark_price: fd("3"),
                    market_value: fd("-300"),
                    unrealized_pnl: FixedDecimal::ZERO,
                    option_type: Some("CALL".into()),
                    strike: Some(fd("120")),
                    expiration: Some("2027-01-15".into()),
                },
            ],
            ..Default::default()
        };
        let sell_underlying = OrderIntent {
            side: OrderSide::Sell,
            ..simple_limit_buy("lift-leg", "AAPL", "50", "100")
        };
        let cc_eval = evaluate_order_batch(&RiskPolicy::default(), &cc_snap, &spots, vec![sell_underlying]);
        assert_eq!(cc_eval.rejected[0].code, "COVERED_CALL_SHARES_ENCUMBERED");

        // 3. Risk-reducing 0-DTE option exit succeeds with allow_options=false, stale quote, and zero bid ($0.01 limit);
        //    expired (< today ET) option remains blocked.
        let now = fixed_now();
        let today_ny = now.with_timezone(&New_York).date_naive();
        let occ_0dte = format!("AAPL{}C00100000", today_ny.format("%y%m%d"));
        let exp_str = today_ny.format("%Y-%m-%d").to_string();
        let opt_snap = AccountSnapshot {
            equity_nav: fd("30000"),
            last_equity: fd("30000"),
            cash: fd("29000"),
            buying_power: fd("29000"),
            positions: vec![PositionSnapshot {
                symbol: occ_0dte.clone(),
                asset_type: AssetType::Option,
                quantity: fd("1"),
                avg_cost: fd("1.00"),
                mark_price: FixedDecimal::ZERO,
                market_value: FixedDecimal::ZERO,
                unrealized_pnl: fd("-100"),
                option_type: Some("CALL".into()),
                strike: Some(fd("100")),
                expiration: Some(exp_str.clone()),
            }],
            ..Default::default()
        };
        let mut live_quotes = BTreeMap::new();
        live_quotes.insert(
            occ_0dte.clone(),
            LiveQuote {
                symbol: occ_0dte.clone(),
                bid_price: Some(FixedDecimal::ZERO),
                ask_price: Some(fd("0.05")),
                last_price: None,
                timestamp_utc: Some("2020-01-01T00:00:00Z".into()),
            },
        );
        let exit_0dte = OrderIntent {
            client_order_id: "exit-0dte".into(),
            symbol: occ_0dte,
            asset_type: AssetType::Option,
            side: OrderSide::Sell,
            order_type: OrderType::Limit,
            quantity: fd("1"),
            limit_price: Some(fd("0.01")),
            stop_price: None,
            option_type: Some("CALL".into()),
            strike: Some(fd("100")),
            expiration: Some(exp_str),
            position_intent: Some(PositionIntentKind::SellToClose),
            extended_hours: false,
            time_in_force: Some("day".into()),
            order_class: Some(OrderClass::Simple),
            take_profit_price: None,
            stop_loss_price: None,
            stop_loss_limit_price: None,
            rationale: "exit 0-DTE zero-bid option".into(),
        };
        let exit_policy = RiskPolicy {
            allow_options: false,
            max_quote_age_seconds: 60,
            require_bracket_on_entry: false,
            ..Default::default()
        };
        let exit_ctx = RiskEvalContext {
            now_utc: now,
            live_quotes: &live_quotes,
            require_live_option_quotes: true,
            ..RiskEvalContext::default()
        };
        let e_exit = evaluate_order_batch_with_context(&exit_policy, &opt_snap, &BTreeMap::new(), vec![exit_0dte], &exit_ctx);
        assert_eq!(e_exit.approved.len(), 1, "expected 0-DTE zero-bid close approved, got {:?}", e_exit.rejected);

        // 4. FINRA Rule 4210 PDT guard uses prior-session last_equity even when intraday equity >= $25k.
        let mut pdt_snap = base_snapshot();
        pdt_snap.last_equity = fd("24800");
        pdt_snap.equity_nav = fd("25100");
        pdt_snap.daytrade_count = 3;
        let pdt_policy = RiskPolicy {
            enforce_pdt_guard: true,
            require_bracket_on_entry: false,
            max_single_position_pct: fd("0.50"),
            ..Default::default()
        };
        let e_pdt = evaluate_order_batch(&pdt_policy, &pdt_snap, &spots, vec![limit_buy("pdt-last", "MSFT", "1", "100")]);
        assert_eq!(e_pdt.rejected[0].code, "PDT_LOCKOUT_PROTECTION");

        // 5. Wash-sale history fetch failure is advisory-only (never blocks opening BUY, even under legacy block).
        let ws_ctx = RiskEvalContext {
            now_utc: now,
            wash_sale_history_unavailable: true,
            ..RiskEvalContext::default()
        };
        let ws_policy = RiskPolicy {
            wash_sale_policy: crate::wash_sale::WashSalePolicy::Block,
            require_bracket_on_entry: false,
            enforce_pdt_guard: false,
            max_single_position_pct: fd("0.50"),
            ..Default::default()
        };
        let e_ws = evaluate_order_batch_with_context(&ws_policy, &base_snapshot(), &spots, vec![limit_buy("ws-blk", "MSFT", "1", "100")], &ws_ctx);
        assert!(e_ws.rejected.is_empty(), "unexpected rejection: {:?}", e_ws.rejected);
        assert_eq!(e_ws.approved.len(), 1);

        // 6. GatewayRiskClamp lowers remaining_investable_headroom_usd without mutating policy.target_invested_cap_usd
        //    or triggering force_exit_to_target toward the lower gateway cap.
        let mut clamped_policy = RiskPolicy {
            target_invested_cap_usd: Some(fd("4000")),
            force_exit_to_target: true,
            ..Default::default()
        };
        let gw_clamp = crate::broker::GatewayRiskClamp {
            max_single_position_pct: FixedDecimal::ONE,
            max_order_notional_usd: None,
            max_daily_loss_usd: None,
            allow_short_equity: true,
            allow_options: true,
            allow_extended_hours: true,
            require_approval: false,
            require_bracket_on_entry: false,
            wash_sale_policy: crate::wash_sale::WashSalePolicy::Off,
            target_invested_cap_usd: Some(fd("2000")),
        };
        crate::engine::apply_gateway_risk_clamp(&mut clamped_policy, &gw_clamp);
        assert_eq!(clamped_policy.target_invested_cap_usd, Some(fd("4000")));
        let mid_snap = AccountSnapshot {
            equity_nav: fd("5000"),
            last_equity: fd("5000"),
            cash: fd("2000"),
            buying_power: fd("2000"),
            positions: vec![PositionSnapshot {
                symbol: "AAPL".into(),
                asset_type: AssetType::Equity,
                quantity: fd("30"),
                avg_cost: fd("100"),
                mark_price: fd("100"),
                market_value: fd("3000"),
                unrealized_pnl: FixedDecimal::ZERO,
                option_type: None,
                strike: None,
                expiration: None,
            }],
            ..Default::default()
        };
        let cap_st = compute_invested_capital_cap_state(&clamped_policy, &mid_snap, &[], &spots)
            .unwrap()
            .unwrap();
        assert_eq!(cap_st.target_invested_cap_usd, fd("4000"));
        assert_eq!(cap_st.excess_invested_usd, FixedDecimal::ZERO);
        assert_eq!(cap_st.mode, "at_or_below_cap");
        assert_eq!(cap_st.remaining_investable_headroom_usd, FixedDecimal::ZERO);
    }
}
