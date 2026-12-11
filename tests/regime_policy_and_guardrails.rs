use async_trait::async_trait;
use bytes::Bytes;
use chrono::{TimeZone, Utc};
use chrono_tz::America::New_York;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use quant_agent::adapters::{
    openai::build_openai_system_prompt, regime_policy_prompt_banner, AdapterDecision, AdapterError,
    CycleContext, DecisionAdapter, OrderAdjustment,
};
use quant_agent::approvals::{ApprovalError, ApprovalQueue};
use quant_agent::broker::paper_sim::PaperSimBroker;
use quant_agent::broker::{
    AssetSpec, Broker, BrokerCapabilities, BrokerError, BrokerFill, LiveQuote, MarketClock,
    OpenOrder, OrderStatusSnapshot, OrderSubmission,
};
use quant_agent::config::{AgentConfig, ExecutionEnv, RiskOverrides, UploadPolicy};
use quant_agent::decimal::FixedDecimal;
use quant_agent::engine::{
    build_synced_config_snapshot, clamp_remote_risk_profile, clamp_remote_risk_profile_with_env,
    resolve_approval_risk_policy, resolve_template, run_once_cycle, CycleOptions,
};
use quant_agent::permission::{MarketCyclePhase, MarketSession, ScheduleMode};
use quant_agent::quantvibe_client::QuantVibeClient;
use quant_agent::regime_policy::{
    evaluate_regime_guidance, is_inverse_etf_instrument, BearShortInstrumentMode,
    MarketCycleSnapshot, RegimePolicy, RegimePolicyOverrides,
};
use quant_agent::risk::{
    evaluate_order_batch_with_context, AccountSnapshot, AssetType, OrderClass, OrderIntent,
    OrderSide, OrderType, PositionIntentKind, PositionSnapshot, RiskEvalContext, RiskPolicy,
};
use quant_agent::templates::{
    compute_template_content_sha256, get_bundled_template, parse_template_markdown, TemplateError,
    TemplateRiskProfile,
};
use quant_agent::wire::{
    format_occ_option_symbol, AutoTradeRunAnalysisProto, HydratedOptionContract,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

fn fd(s: &str) -> FixedDecimal {
    FixedDecimal::from_str_exact(s).unwrap()
}

fn rth_utc() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 6, 1, 15, 0, 0).unwrap()
}

fn future_occ(root: &str, opt_type: &str, strike: f64) -> (String, String) {
    let exp = (Utc::now().with_timezone(&New_York).date_naive() + chrono::Duration::days(30))
        .format("%Y-%m-%d")
        .to_string();
    let occ = format_occ_option_symbol(root, &exp, opt_type, strike).unwrap();
    (occ, exp)
}

fn make_eq_buy(cid: &str, sym: &str, qty: &str, px: &str) -> OrderIntent {
    OrderIntent {
        client_order_id: cid.into(),
        symbol: sym.into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        quantity: fd(qty),
        limit_price: Some(fd(px)),
        stop_price: None,
        option_type: None,
        strike: None,
        expiration: None,
        position_intent: None,
        extended_hours: false,
        time_in_force: Some("day".into()),
        order_class: Some(OrderClass::Simple),
        take_profit_price: None,
        stop_loss_price: None,
        stop_loss_limit_price: None,
        rationale: format!("test buy {sym}"),
    }
}

fn make_eq_sell(cid: &str, sym: &str, qty: &str, px: &str, intent: Option<PositionIntentKind>) -> OrderIntent {
    OrderIntent {
        client_order_id: cid.into(),
        symbol: sym.into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Sell,
        order_type: OrderType::Limit,
        quantity: fd(qty),
        limit_price: Some(fd(px)),
        stop_price: None,
        option_type: None,
        strike: None,
        expiration: None,
        position_intent: intent,
        extended_hours: false,
        time_in_force: Some("day".into()),
        order_class: Some(OrderClass::Simple),
        take_profit_price: None,
        stop_loss_price: None,
        stop_loss_limit_price: None,
        rationale: format!("test sell {sym}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_opt_order(
    cid: &str,
    occ: &str,
    opt_type: &str,
    strike: &str,
    exp: &str,
    side: OrderSide,
    qty: &str,
    px: &str,
    intent: Option<PositionIntentKind>,
) -> OrderIntent {
    OrderIntent {
        client_order_id: cid.into(),
        symbol: occ.into(),
        asset_type: AssetType::Option,
        side,
        order_type: OrderType::Limit,
        quantity: fd(qty),
        limit_price: Some(fd(px)),
        stop_price: None,
        option_type: Some(opt_type.into()),
        strike: Some(fd(strike)),
        expiration: Some(exp.into()),
        position_intent: intent,
        extended_hours: false,
        time_in_force: Some("day".into()),
        order_class: Some(OrderClass::Simple),
        take_profit_price: (side == OrderSide::Buy
            && intent != Some(PositionIntentKind::BuyToClose))
        .then(|| fd("50")),
        stop_loss_price: (side == OrderSide::Buy
            && intent != Some(PositionIntentKind::BuyToClose))
        .then(|| fd("0.50")),
        stop_loss_limit_price: None,
        rationale: format!("test option {occ}"),
    }
}

fn base_snap(equity: &str, cash: &str, positions: Vec<PositionSnapshot>) -> AccountSnapshot {
    AccountSnapshot {
        equity_nav: fd(equity),
        last_equity: fd(equity),
        cash: fd(cash),
        buying_power: fd(cash),
        non_marginable_buying_power: Some(fd(cash)),
        options_trading_level: Some(2),
        account_status: "ACTIVE".into(),
        positions,
        ..Default::default()
    }
}

async fn spawn_http_router<F>(handler: F) -> String
where
    F: Fn(&str) -> (u16, Value) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req: Request<Incoming>| {
                            let h = Arc::clone(&h);
                            async move {
                                let pq = req
                                    .uri()
                                    .path_and_query()
                                    .map(|p| p.as_str())
                                    .unwrap_or("/");
                                let (code, body) = h(pq);
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::from_u16(code).unwrap())
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from(body.to_string())))
                                        .unwrap(),
                                )
                            }
                        }),
                    )
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

struct ScriptedTestAdapter {
    decision: AdapterDecision,
    captured: Arc<Mutex<Option<CycleContext>>>,
}

#[async_trait]
impl DecisionAdapter for ScriptedTestAdapter {
    fn name(&self) -> &'static str {
        "scripted_test_adapter"
    }
    async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
        *self.captured.lock().unwrap() = Some(ctx.clone());
        Ok(self.decision.clone())
    }
}

#[test]
fn regime_policy_parsing_bounds_null_vs_zero_and_strict_unknown_key_rejection() {
    // 1. Default RiskPolicy keeps regime_policy disabled.
    let def = RiskPolicy::default();
    assert!(!def.regime_policy.enabled);

    // 2. Presence of `regime_policy:` in YAML without `enabled` auto-enables; `null` disables nullable cap,
    //    `0` sets zero cap; unknown keys fail closed.
    let md = r#"---
slug: test-regime
name: Test Regime
risk_profile:
  allow_options: true
  allow_short: true
  max_single_position_pct: 0.20
  max_single_underlying_delta_pct: 0.25
  max_option_iv: 0.80
  regime_policy:
    correction_watch_max_net_long_fraction: 0
    bear_trend_max_net_long_fraction: null
    max_short_vix_ratio: 1.05
---
Body text.
"#;
    let parsed = parse_template_markdown(md).unwrap();
    let resolved = RiskPolicy::from_template_and_overrides_with_env(
        &parsed.risk_profile,
        &RiskOverrides::default(),
        false,
    )
    .unwrap();
    assert!(resolved.regime_policy.enabled);
    assert_eq!(
        resolved.regime_policy.correction_watch_max_net_long_fraction,
        Some(FixedDecimal::ZERO)
    );
    assert_eq!(resolved.regime_policy.bear_trend_max_net_long_fraction, None);
    assert_eq!(resolved.regime_policy.max_short_vix_ratio, Some(fd("1.05")));

    // Explicit `enabled: false` stays disabled.
    let md_off = "---\nslug: off\nname: Off\nrisk_profile:\n  regime_policy:\n    enabled: false\n---\nBody\n";
    let p_off = parse_template_markdown(md_off).unwrap();
    let r_off = RiskPolicy::from_template_and_overrides_with_env(
        &p_off.risk_profile,
        &Default::default(),
        false,
    )
    .unwrap();
    assert!(!r_off.regime_policy.enabled);

    // Live env defaults apply when not overridden (`0.25` & `InverseEtfOnly`).
    let md_live = "---\nslug: live\nname: Live\nrisk_profile:\n  regime_policy:\n    enabled: true\n---\nBody\n";
    let p_live = parse_template_markdown(md_live).unwrap();
    let r_live =
        RiskPolicy::from_template_and_overrides_with_env(&p_live.risk_profile, &Default::default(), true)
            .unwrap();
    assert_eq!(r_live.regime_policy.bear_trend_max_net_long_fraction, Some(fd("0.25")));
    assert_eq!(
        r_live.regime_policy.bear_short_instrument_mode,
        BearShortInstrumentMode::InverseEtfOnly
    );

    // Unknown key in `regime_policy` rejected both in YAML & JSON.
    let bad_unknown =
        "---\nslug: bad\nname: Bad\nrisk_profile:\n  regime_policy:\n    bogus_key: 1\n---\nBody\n";
    assert!(matches!(
        parse_template_markdown(bad_unknown),
        Err(TemplateError::InvalidField { .. })
    ));
    assert!(RegimePolicyOverrides::from_json_value(&json!({"unknown_field": 1})).is_err());

    // Bounds validation fails out of range.
    for bad_json in [
        json!({"correction_watch_max_net_long_fraction": 3.1}),
        json!({"bear_trend_max_net_long_fraction": -0.1}),
        json!({"bear_continuation_min_prob_pct": 101.0}),
        json!({"capitulation_short_trim_min_fraction": 1.1}),
        json!({"max_short_vix_ratio": 0.0}),
        json!({"max_short_vix_ratio": 5.1}),
    ] {
        assert!(RegimePolicyOverrides::from_json_value(&bad_json).is_err());
    }
    let bad_delta = "---\nslug: b1\nname: B1\nrisk_profile:\n  max_single_underlying_delta_pct: 3.1\n---\nBody\n";
    assert!(parse_template_markdown(bad_delta).is_err());
    let bad_iv = "---\nslug: b2\nname: B2\nrisk_profile:\n  max_option_iv: 0\n---\nBody\n";
    assert!(parse_template_markdown(bad_iv).is_err());
    let over_iv = "---\nslug: b3\nname: B3\nrisk_profile:\n  max_option_iv: 5.1\n---\nBody\n";
    assert!(parse_template_markdown(over_iv).is_err());
    let exact_iv = "---\nslug: ok3\nname: Ok3\nrisk_profile:\n  max_option_iv: 5.0\n---\nBody\n";
    assert_eq!(parse_template_markdown(exact_iv).unwrap().risk_profile.max_option_iv, Some(5.0));

    // Remote template clamp cannot loosen baseline regime_policy or new bounds.
    let baseline = TemplateRiskProfile {
        max_single_underlying_delta_pct: Some(0.25),
        max_option_iv: Some(0.80),
        block_entries_on_ground_truth_unavailable: Some(true),
        regime_policy: Some(RegimePolicyOverrides {
            enabled: Some(true),
            bear_trend_max_net_long_fraction: Some(Some(fd("0.25"))),
            bear_short_instrument_mode: Some(BearShortInstrumentMode::InverseEtfOnly),
            ..Default::default()
        }),
        ..Default::default()
    };
    let loosened = TemplateRiskProfile {
        max_single_underlying_delta_pct: Some(2.5),
        max_option_iv: Some(5.0),
        block_entries_on_ground_truth_unavailable: Some(false),
        regime_policy: Some(RegimePolicyOverrides {
            enabled: Some(false),
            bear_trend_max_net_long_fraction: Some(None),
            bear_short_instrument_mode: Some(BearShortInstrumentMode::AnyPermitted),
            ..Default::default()
        }),
        ..Default::default()
    };
    let clamped = clamp_remote_risk_profile(&loosened, &baseline);
    assert_eq!(clamped.max_single_underlying_delta_pct, Some(0.25));
    assert_eq!(clamped.max_option_iv, Some(0.80));
    assert_eq!(clamped.block_entries_on_ground_truth_unavailable, Some(true));
    let rp_clamped = clamped.regime_policy.unwrap();
    assert_eq!(rp_clamped.enabled, Some(true));
    assert_eq!(rp_clamped.bear_trend_max_net_long_fraction, Some(Some(fd("0.25"))));
    assert_eq!(
        rp_clamped.bear_short_instrument_mode,
        Some(BearShortInstrumentMode::InverseEtfOnly)
    );
}

#[test]
fn regime_policy_full_five_phase_matrix_and_inverse_etf_metadata() {
    let mut base_policy = RiskPolicy {
        allow_short: true,
        allow_options: true,
        max_single_position_pct: fd("0.80"),
        max_gross_leverage: fd("2.0"),
        require_bracket_on_entry: false,
        regime_policy: RegimePolicy {
            enabled: true,
            ..Default::default()
        },
        ..Default::default()
    };

    let mut spots = BTreeMap::new();
    spots.insert("NVDA".into(), fd("100"));
    spots.insert("AAPL".into(), fd("100"));
    spots.insert("SPY".into(), fd("500"));
    spots.insert("SYNTHINV".into(), fd("50")); // Intentionally non-standard inverse ticker!

    let mut quotes = BTreeMap::new();
    quotes.insert("NVDA".into(), json!({"price": 100.0, "is_inverse_etf": false}));
    quotes.insert("AAPL".into(), json!({"price": 100.0, "is_inverse_etf": false}));
    quotes.insert("SYNTHINV".into(), json!({"price": 50.0, "signed_leverage": -3.0}));

    // 1. BullExpansion -> unrestricted up to base RiskPolicy.
    let snap_bull = MarketCycleSnapshot {
        available: true,
        phase: Some(MarketCyclePhase::BullExpansion),
        vix_ratio: Some(fd("0.92")),
        ..Default::default()
    };
    let ctx_bull = RiskEvalContext {
        now_utc: rth_utc(),
        market_cycle: Some(&snap_bull),
        quotes: Some(&quotes),
        ..Default::default()
    };
    let acc_100k = base_snap("100000", "100000", vec![]);
    let ev_bull = evaluate_order_batch_with_context(
        &base_policy,
        &acc_100k,
        &spots,
        vec![make_eq_buy("b-bull", "NVDA", "750", "100")],
        &ctx_bull,
    );
    assert_eq!(ev_bull.approved.len(), 1, "rejected: {:?}", ev_bull.rejected);

    // 2. CorrectionWatch -> capped at 0.60 (`== 0.60` allowed, `0.6001` rejected).
    let snap_corr = MarketCycleSnapshot {
        available: true,
        phase: Some(MarketCyclePhase::CorrectionWatch),
        ..Default::default()
    };
    let ctx_corr = RiskEvalContext {
        now_utc: rth_utc(),
        market_cycle: Some(&snap_corr),
        quotes: Some(&quotes),
        ..Default::default()
    };
    let ev_corr_ok = evaluate_order_batch_with_context(
        &base_policy,
        &acc_100k,
        &spots,
        vec![make_eq_buy("b-c1", "NVDA", "600", "100")],
        &ctx_corr,
    );
    assert_eq!(ev_corr_ok.approved.len(), 1, "exact 0.60 cap must pass");
    let ev_corr_over = evaluate_order_batch_with_context(
        &base_policy,
        &acc_100k,
        &spots,
        vec![make_eq_buy("b-c2", "NVDA", "601", "100")],
        &ctx_corr,
    );
    assert_eq!(ev_corr_over.rejected[0].code, "REGIME_NET_LONG_CAP_EXCEEDED");

    // 3. BearTrend (`AnyPermitted`): prob < 55% or VIX ratio > 1.05 blocks shorts; prob >= 55% allows.
    let snap_bear_low_prob = MarketCycleSnapshot {
        available: true,
        phase: Some(MarketCyclePhase::BearTrend),
        bear_continuation_prob_pct: Some(fd("54.9")),
        vix_ratio: Some(fd("1.00")),
        ..Default::default()
    };
    let ctx_bear_low = RiskEvalContext {
        now_utc: rth_utc(),
        market_cycle: Some(&snap_bear_low_prob),
        quotes: Some(&quotes),
        ..Default::default()
    };
    let ev_low_prob = evaluate_order_batch_with_context(
        &base_policy,
        &acc_100k,
        &spots,
        vec![make_eq_sell("s-low", "NVDA", "100", "100", Some(PositionIntentKind::SellToOpen))],
        &ctx_bear_low,
    );
    assert_eq!(ev_low_prob.rejected[0].code, "REGIME_BEAR_CONTINUATION_PROB_TOO_LOW");

    let snap_bear_hi_vix = MarketCycleSnapshot {
        available: true,
        phase: Some(MarketCyclePhase::BearTrend),
        bear_continuation_prob_pct: Some(fd("70.0")),
        vix_ratio: Some(fd("1.06")),
        ..Default::default()
    };
    let ctx_bear_vix = RiskEvalContext {
        now_utc: rth_utc(),
        market_cycle: Some(&snap_bear_hi_vix),
        quotes: Some(&quotes),
        ..Default::default()
    };
    let ev_hi_vix = evaluate_order_batch_with_context(
        &base_policy,
        &acc_100k,
        &spots,
        vec![make_eq_buy("b-inv-vix", "SYNTHINV", "100", "50")],
        &ctx_bear_vix,
    );
    assert_eq!(ev_hi_vix.rejected[0].code, "REGIME_SHORT_VIX_RATIO_EXCEEDED");

    // 4. BearTrend (`InverseEtfOnly`): direct short equity rejected, missing metadata rejected,
    //    verified inverse ETF via `signed_leverage: -3.0` ALLOWED, non-inverse equity within 25% ALLOWED!
    base_policy.regime_policy.bear_short_instrument_mode = BearShortInstrumentMode::InverseEtfOnly;
    base_policy.regime_policy.bear_trend_max_net_long_fraction = Some(fd("0.25"));
    let snap_bear_ok = MarketCycleSnapshot {
        available: true,
        phase: Some(MarketCyclePhase::BearTrend),
        bear_continuation_prob_pct: Some(fd("62.0")),
        vix_ratio: Some(fd("1.02")),
        ..Default::default()
    };
    spots.insert("UNKNOWNSYM".into(), fd("50"));
    let ctx_bear_ok = RiskEvalContext {
        now_utc: rth_utc(),
        market_cycle: Some(&snap_bear_ok),
        quotes: Some(&quotes),
        ..Default::default()
    };
    let ev_direct_short = evaluate_order_batch_with_context(
        &base_policy,
        &acc_100k,
        &spots,
        vec![make_eq_sell("s-dir", "NVDA", "100", "100", Some(PositionIntentKind::SellToOpen))],
        &ctx_bear_ok,
    );
    assert_eq!(ev_direct_short.rejected[0].code, "REGIME_BEAR_INVERSE_ETF_ONLY");

    let ev_missing_meta = evaluate_order_batch_with_context(
        &base_policy,
        &acc_100k,
        &spots,
        vec![make_eq_buy("b-unk", "UNKNOWNSYM", "100", "50")],
        &ctx_bear_ok,
    );
    assert_eq!(ev_missing_meta.rejected[0].code, "REGIME_BEAR_SHORT_METADATA_MISSING");

    let ev_inv_and_long = evaluate_order_batch_with_context(
        &base_policy,
        &acc_100k,
        &spots,
        vec![
            make_eq_buy("b-inv", "SYNTHINV", "600", "50"), // $30k inverse ETF short proxy
            make_eq_buy("b-long", "AAPL", "250", "100"),   // $25k long <= $25k cap (with -$30k inverse!)
        ],
        &ctx_bear_ok,
    );
    assert_eq!(ev_inv_and_long.approved.len(), 2, "rejected: {:?}", ev_inv_and_long.rejected);

    // 5. CapitulationNearBottom & BottomConfirmation: blocks new shorts + inverse ETFs, allows closes/trims,
    //    and emits recommended_short_trim_fraction = 0.50 in CapitulationNearBottom.
    let snap_cap = MarketCycleSnapshot {
        available: true,
        phase: Some(MarketCyclePhase::CapitulationNearBottom),
        ..Default::default()
    };
    let g_cap = evaluate_regime_guidance(&base_policy.regime_policy, Some(&snap_cap));
    assert_eq!(g_cap.recommended_short_trim_fraction, Some(fd("0.50")));
    assert!(!g_cap.allow_new_shorts);

    let acc_with_short = base_snap(
        "100000",
        "80000",
        vec![
            PositionSnapshot {
                symbol: "SYNTHINV".into(),
                asset_type: AssetType::Equity,
                quantity: fd("200"),
                avg_cost: fd("50"),
                mark_price: fd("50"),
                market_value: fd("10000"),
                unrealized_pnl: FixedDecimal::ZERO,
                option_type: None,
                strike: None,
                expiration: None,
            },
            PositionSnapshot {
                symbol: "NVDA".into(),
                asset_type: AssetType::Equity,
                quantity: fd("-100"),
                avg_cost: fd("100"),
                mark_price: fd("100"),
                market_value: fd("-10000"),
                unrealized_pnl: FixedDecimal::ZERO,
                option_type: None,
                strike: None,
                expiration: None,
            },
        ],
    );
    let ctx_cap = RiskEvalContext {
        now_utc: rth_utc(),
        market_cycle: Some(&snap_cap),
        quotes: Some(&quotes),
        ..Default::default()
    };
    let ev_cap_new_inv = evaluate_order_batch_with_context(
        &base_policy,
        &acc_with_short,
        &spots,
        vec![make_eq_buy("b-cap-inv", "SYNTHINV", "50", "50")],
        &ctx_cap,
    );
    assert_eq!(ev_cap_new_inv.rejected[0].code, "REGIME_NEW_SHORTS_BLOCKED");

    let ev_cap_closes = evaluate_order_batch_with_context(
        &base_policy,
        &acc_with_short,
        &spots,
        vec![
            make_eq_sell("s-trim-inv", "SYNTHINV", "100", "50", Some(PositionIntentKind::SellToClose)),
            make_eq_buy("b-cover-nvda", "NVDA", "100", "100"),
        ],
        &ctx_cap,
    );
    assert_eq!(ev_cap_closes.approved.len(), 2, "closing/trim MUST be exempt: {:?}", ev_cap_closes.rejected);

    // Check BottomConfirmation blocks too and helper returns None cleanly when metadata absent.
    let snap_bot = MarketCycleSnapshot {
        available: true,
        phase: Some(MarketCyclePhase::BottomConfirmation),
        ..Default::default()
    };
    let g_bot = evaluate_regime_guidance(&base_policy.regime_policy, Some(&snap_bot));
    assert!(!g_bot.allow_new_shorts);
    assert_eq!(is_inverse_etf_instrument(None, None, None, None), None);
}

#[test]
fn combined_underlying_resting_open_orders_and_signed_net_delta_cap() {
    let mut policy = RiskPolicy {
        allow_options: true,
        max_single_position_pct: fd("0.20"),
        max_options_allocation_pct: fd("0.50"),
        max_single_underlying_delta_pct: Some(fd("0.25")),
        require_bracket_on_entry: false,
        ..Default::default()
    };

    let (occ_call, exp) = future_occ("NVDA", "CALL", 100.0);
    let (occ_put, _) = future_occ("NVDA", "PUT", 100.0);

    let mut spots = BTreeMap::new();
    spots.insert("NVDA".into(), fd("100"));
    spots.insert(occ_call.clone(), fd("10"));
    spots.insert(occ_put.clone(), fd("10"));

    let mut opt_contracts = BTreeMap::new();
    opt_contracts.insert(
        occ_call.clone(),
        HydratedOptionContract {
            occ_symbol: occ_call.clone(),
            option_type: "CALL".into(),
            strike: 100.0,
            expiration: exp.clone(),
            dte: 30,
            bid: Some(9.90),
            ask: Some(10.10),
            mark: 10.0,
            delta: Some(0.50),
            iv: Some(0.50),
            ..Default::default()
        },
    );
    opt_contracts.insert(
        occ_put.clone(),
        HydratedOptionContract {
            occ_symbol: occ_put.clone(),
            option_type: "PUT".into(),
            strike: 100.0,
            expiration: exp.clone(),
            dte: 30,
            bid: Some(9.90),
            ask: Some(10.10),
            mark: 10.0,
            delta: Some(-0.40),
            iv: Some(0.50),
            ..Default::default()
        },
    );

    let mut live_quotes = BTreeMap::new();
    for sym in [&occ_call, &occ_put] {
        live_quotes.insert(
            sym.clone(),
            LiveQuote {
                symbol: sym.clone(),
                bid_price: Some(fd("9.90")),
                ask_price: Some(fd("10.10")),
                last_price: Some(fd("10.00")),
                timestamp_utc: Some(rth_utc().to_rfc3339()),
            },
        );
    }

    // 1. Resting open BUY on NVDA ($18k) + new NVDA CALL ($3k) => $21k > $20k max_single_position_pct!
    let resting_nvda_buy = OpenOrder {
        broker_order_ref: "ord-rest-1".into(),
        client_order_id: "foreign-rest-1".into(),
        symbol: "NVDA".into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        quantity: fd("180"),
        filled_quantity: FixedDecimal::ZERO,
        remaining_quantity: fd("180"),
        limit_price: Some(fd("100")),
        stop_price: None,
        notional: Some(fd("18000")),
        status: "new".into(),
        order_class: None,
        time_in_force: Some("day".into()),
        submitted_at_utc: None,
        parent_order_id: None,
    };
    let acc_100k = base_snap("100000", "100000", vec![]);
    policy.max_single_underlying_delta_pct = None;
    let ev_rest = evaluate_order_batch_with_context(
        &policy,
        &acc_100k,
        &spots,
        vec![make_opt_order(
            "opt-stack",
            &occ_call,
            "CALL",
            "100",
            &exp,
            OrderSide::Buy,
            "3",
            "10",
            Some(PositionIntentKind::BuyToOpen),
        )],
        &RiskEvalContext {
            now_utc: rth_utc(),
            open_orders: std::slice::from_ref(&resting_nvda_buy),
            live_quotes: &live_quotes,
            option_contracts: &opt_contracts,
            require_live_option_quotes: true,
            ..Default::default()
        },
    );
    assert_eq!(ev_rest.rejected[0].code, "MAX_SINGLE_POSITION_EXCEEDED");

    // 2. Signed net delta cap (`0.25` = $25k):
    //    Hold $19k NVDA (+190 shares = +$19k delta) -> buy 2x NVDA CALL (2 * 100 * 0.50 * $100 = +$10k)
    //    Notional = $19k + $2k = $21k (bump position cap to 0.30 to isolate delta cap!) -> delta $29k > $25k -> REJECTED!
    policy.max_single_position_pct = fd("0.30");
    policy.max_single_underlying_delta_pct = Some(fd("0.25"));
    let acc_19k = base_snap(
        "100000",
        "81000",
        vec![PositionSnapshot {
            symbol: "NVDA".into(),
            asset_type: AssetType::Equity,
            quantity: fd("190"),
            avg_cost: fd("100"),
            mark_price: fd("100"),
            market_value: fd("19000"),
            unrealized_pnl: FixedDecimal::ZERO,
            option_type: None,
            strike: None,
            expiration: None,
        }],
    );
    let ctx_delta = RiskEvalContext {
        now_utc: rth_utc(),
        live_quotes: &live_quotes,
        option_contracts: &opt_contracts,
        require_live_option_quotes: true,
        ..Default::default()
    };
    let ev_delta_over = evaluate_order_batch_with_context(
        &policy,
        &acc_19k,
        &spots,
        vec![make_opt_order(
            "opt-d-over",
            &occ_call,
            "CALL",
            "100",
            &exp,
            OrderSide::Buy,
            "2",
            "10",
            Some(PositionIntentKind::BuyToOpen),
        )],
        &ctx_delta,
    );
    assert_eq!(ev_delta_over.rejected[0].code, "MAX_SINGLE_UNDERLYING_DELTA_EXCEEDED");

    // Buying 1x CALL (+$5k delta => $24k <= $25k) -> APPROVED!
    let ev_delta_ok = evaluate_order_batch_with_context(
        &policy,
        &acc_19k,
        &spots,
        vec![make_opt_order(
            "opt-d-ok",
            &occ_call,
            "CALL",
            "100",
            &exp,
            OrderSide::Buy,
            "1",
            "10",
            Some(PositionIntentKind::BuyToOpen),
        )],
        &ctx_delta,
    );
    assert_eq!(ev_delta_ok.approved.len(), 1, "rejected: {:?}", ev_delta_ok.rejected);

    // Holding $27k NVDA (> $25k delta cap) + hedging Put (-$4k delta -> +$23k) -> APPROVED!
    let acc_27k = base_snap(
        "100000",
        "73000",
        vec![PositionSnapshot {
            symbol: "NVDA".into(),
            asset_type: AssetType::Equity,
            quantity: fd("270"),
            avg_cost: fd("100"),
            mark_price: fd("100"),
            market_value: fd("27000"),
            unrealized_pnl: FixedDecimal::ZERO,
            option_type: None,
            strike: None,
            expiration: None,
        }],
    );
    let ev_hedge = evaluate_order_batch_with_context(
        &policy,
        &acc_27k,
        &spots,
        vec![make_opt_order(
            "opt-hedge-put",
            &occ_put,
            "PUT",
            "100",
            &exp,
            OrderSide::Buy,
            "1",
            "10",
            Some(PositionIntentKind::BuyToOpen),
        )],
        &ctx_delta,
    );
    assert_eq!(ev_hedge.approved.len(), 1, "hedging PUT must be approved: {:?}", ev_hedge.rejected);

    // Missing option delta fails closed!
    let mut no_delta_contracts = opt_contracts.clone();
    no_delta_contracts.get_mut(&occ_call).unwrap().delta = None;
    let ev_missing_d = evaluate_order_batch_with_context(
        &policy,
        &acc_100k,
        &spots,
        vec![make_opt_order(
            "opt-miss-d",
            &occ_call,
            "CALL",
            "100",
            &exp,
            OrderSide::Buy,
            "1",
            "10",
            Some(PositionIntentKind::BuyToOpen),
        )],
        &RiskEvalContext {
            now_utc: rth_utc(),
            live_quotes: &live_quotes,
            option_contracts: &no_delta_contracts,
            require_live_option_quotes: true,
            ..Default::default()
        },
    );
    assert_eq!(ev_missing_d.rejected[0].code, "MISSING_OPTION_DELTA");

    // 4. Sign-flip overshoot: existing +$60k NVDA long (> $25k cap), -$110k bearish order flips to -$50k
    //    (smaller abs than +$60k, but crossed zero into > $25k cap) -> MUST REJECT!
    //    Same-sign reducing -$20k -> +$40k (+$40k < +$60k) -> MUST APPROVE!
    policy.max_single_position_pct = fd("0.90");
    policy.max_single_underlying_delta_pct = Some(fd("0.25"));
    let acc_60k = base_snap(
        "100000",
        "100000",
        vec![PositionSnapshot {
            symbol: "NVDA".into(),
            asset_type: AssetType::Equity,
            quantity: fd("600"),
            avg_cost: fd("100"),
            mark_price: fd("100"),
            market_value: fd("60000"),
            unrealized_pnl: FixedDecimal::ZERO,
            option_type: None,
            strike: None,
            expiration: None,
        }],
    );
    // 28 puts @ delta -0.40 -> -$112k delta -> projected -$52k net short!
    let ev_flip_overshoot = evaluate_order_batch_with_context(
        &policy,
        &acc_60k,
        &spots,
        vec![make_opt_order(
            "opt-flip-overshoot",
            &occ_put,
            "PUT",
            "100",
            &exp,
            OrderSide::Buy,
            "28",
            "10",
            Some(PositionIntentKind::BuyToOpen),
        )],
        &ctx_delta,
    );
    assert_eq!(
        ev_flip_overshoot.rejected.first().map(|r| r.code.as_str()),
        Some("MAX_SINGLE_UNDERLYING_DELTA_EXCEEDED"),
        "crossing zero into -$52k (>|$25k|) must reject; approved={:?}",
        ev_flip_overshoot.approved
    );

    // 5 puts @ delta -0.40 -> -$20k delta -> projected +$40k (preserves + sign, < +$60k) -> APPROVED!
    let ev_same_sign_reduce = evaluate_order_batch_with_context(
        &policy,
        &acc_60k,
        &spots,
        vec![make_opt_order(
            "opt-same-sign-reduce",
            &occ_put,
            "PUT",
            "100",
            &exp,
            OrderSide::Buy,
            "5",
            "10",
            Some(PositionIntentKind::BuyToOpen),
        )],
        &ctx_delta,
    );
    assert_eq!(
        ev_same_sign_reduce.approved.len(),
        1,
        "same-sign delta reduction must approve; rejected={:?}",
        ev_same_sign_reduce.rejected
    );

    // 5. Resting open opening SELL ($18k NVDA short) + new $5k NVDA CALL ($23k > $20k max_single_position_pct)!
    policy.max_single_position_pct = fd("0.20");
    policy.max_single_underlying_delta_pct = None;
    let resting_nvda_short = OpenOrder {
        broker_order_ref: "ord-rest-sell-1".into(),
        client_order_id: "foreign-rest-sell-1".into(),
        symbol: "NVDA".into(),
        asset_type: AssetType::Equity,
        side: OrderSide::Sell,
        order_type: OrderType::Limit,
        quantity: fd("180"),
        filled_quantity: FixedDecimal::ZERO,
        remaining_quantity: fd("180"),
        limit_price: Some(fd("100")),
        stop_price: None,
        notional: Some(fd("18000")),
        status: "new".into(),
        order_class: None,
        time_in_force: Some("day".into()),
        submitted_at_utc: None,
        parent_order_id: None,
    };
    let ev_rest_sell = evaluate_order_batch_with_context(
        &policy,
        &acc_100k,
        &spots,
        vec![make_opt_order(
            "opt-stack-sell",
            &occ_call,
            "CALL",
            "100",
            &exp,
            OrderSide::Buy,
            "5",
            "10",
            Some(PositionIntentKind::BuyToOpen),
        )],
        &RiskEvalContext {
            now_utc: rth_utc(),
            open_orders: std::slice::from_ref(&resting_nvda_short),
            live_quotes: &live_quotes,
            option_contracts: &opt_contracts,
            require_live_option_quotes: true,
            ..Default::default()
        },
    );
    assert_eq!(
        ev_rest_sell.rejected.first().map(|r| r.code.as_str()),
        Some("MAX_SINGLE_POSITION_EXCEEDED"),
        "resting open opening SELL ($18k) + new option ($5k) must exceed $20k cap; approved={:?}",
        ev_rest_sell.approved
    );
}

#[test]
fn option_iv_ceiling_boundaries_missing_metadata_and_closing_exemption() {
    let policy = RiskPolicy {
        allow_options: true,
        max_single_position_pct: fd("0.50"),
        max_options_allocation_pct: fd("0.50"),
        max_option_iv: Some(fd("0.80")),
        require_bracket_on_entry: false,
        ..Default::default()
    };
    let (occ_call, exp) = future_occ("AMD", "CALL", 120.0);
    let mut spots = BTreeMap::new();
    spots.insert("AMD".into(), fd("120"));
    spots.insert(occ_call.clone(), fd("5"));
    let mut live_quotes = BTreeMap::new();
    live_quotes.insert(
        occ_call.clone(),
        LiveQuote {
            symbol: occ_call.clone(),
            bid_price: Some(fd("4.90")),
            ask_price: Some(fd("5.10")),
            last_price: Some(fd("5.00")),
            timestamp_utc: Some(rth_utc().to_rfc3339()),
        },
    );
    let acc = base_snap("100000", "100000", vec![]);

    let make_contracts = |iv_val: Option<f64>| {
        let mut m = BTreeMap::new();
        m.insert(
            occ_call.clone(),
            HydratedOptionContract {
                occ_symbol: occ_call.clone(),
                option_type: "CALL".into(),
                strike: 120.0,
                expiration: exp.clone(),
                dte: 30,
                bid: Some(4.90),
                ask: Some(5.10),
                mark: 5.0,
                delta: Some(0.50),
                iv: iv_val,
                ..Default::default()
            },
        );
        m
    };

    // == 0.80 approved; 0.81 rejected; None / NaN / -0.1 rejected.
    let c_ok = make_contracts(Some(0.80));
    let ev_ok = evaluate_order_batch_with_context(
        &policy,
        &acc,
        &spots,
        vec![make_opt_order("iv-ok", &occ_call, "CALL", "120", &exp, OrderSide::Buy, "1", "5", Some(PositionIntentKind::BuyToOpen))],
        &RiskEvalContext { now_utc: rth_utc(), live_quotes: &live_quotes, option_contracts: &c_ok, ..Default::default() },
    );
    assert_eq!(ev_ok.approved.len(), 1, "exact 0.80 IV must pass");

    let c_hi = make_contracts(Some(0.81));
    let ev_hi = evaluate_order_batch_with_context(
        &policy,
        &acc,
        &spots,
        vec![make_opt_order("iv-hi", &occ_call, "CALL", "120", &exp, OrderSide::Buy, "1", "5", Some(PositionIntentKind::BuyToOpen))],
        &RiskEvalContext { now_utc: rth_utc(), live_quotes: &live_quotes, option_contracts: &c_hi, ..Default::default() },
    );
    assert_eq!(ev_hi.rejected[0].code, "MAX_OPTION_IV_EXCEEDED");

    for bad_iv in [None, Some(f64::NAN), Some(-0.1)] {
        let c_bad = make_contracts(bad_iv);
        let ev_bad = evaluate_order_batch_with_context(
            &policy,
            &acc,
            &spots,
            vec![make_opt_order("iv-bad", &occ_call, "CALL", "120", &exp, OrderSide::Buy, "1", "5", Some(PositionIntentKind::BuyToOpen))],
            &RiskEvalContext { now_utc: rth_utc(), live_quotes: &live_quotes, option_contracts: &c_bad, ..Default::default() },
        );
        assert_eq!(ev_bad.rejected[0].code, "OPTION_IV_UNAVAILABLE");
    }

    // Closing held option is strictly exempt even at 1.50 IV / missing contract!
    let acc_held = base_snap(
        "100000",
        "95000",
        vec![PositionSnapshot {
            symbol: occ_call.clone(),
            asset_type: AssetType::Option,
            quantity: fd("2"),
            avg_cost: fd("5"),
            mark_price: fd("5"),
            market_value: fd("1000"),
            unrealized_pnl: FixedDecimal::ZERO,
            option_type: Some("CALL".into()),
            strike: Some(fd("120")),
            expiration: Some(exp.clone()),
        }],
    );
    let ev_close = evaluate_order_batch_with_context(
        &policy,
        &acc_held,
        &spots,
        vec![make_opt_order("iv-cls", &occ_call, "CALL", "120", &exp, OrderSide::Sell, "2", "5", Some(PositionIntentKind::SellToClose))],
        &RiskEvalContext { now_utc: rth_utc(), live_quotes: &live_quotes, ..Default::default() },
    );
    assert_eq!(ev_close.approved.len(), 1, "closing option must be IV-exempt: {:?}", ev_close.rejected);
}

#[tokio::test]
async fn market_cycle_fetch_ground_truth_503_blocking_and_template_version_pinning() {
    let tmp = tempfile::tempdir().unwrap();
    let now = Utc::now().to_rfc3339();
    let exp = (Utc::now() + chrono::Duration::minutes(30)).to_rfc3339();

    let v120_md = "---\nslug: system-short-term-alpha\nname: Short Alpha\nversion: 1.2.0\nrisk_profile:\n  max_single_position_pct: 0.20\n---\nPinned v1.2.0 body.\n";
    let v130_md = "---\nslug: system-short-term-alpha\nname: Short Alpha\nversion: 1.3.0\nrisk_profile:\n  max_single_position_pct: 0.20\n---\nLatest v1.3.0 body.\n";
    let sha120 = compute_template_content_sha256(v120_md, None, None, None);
    let sha130 = compute_template_content_sha256(v130_md, None, None, None);

    let gt_status = Arc::new(Mutex::new(200u16));
    let gt_status_srv = Arc::clone(&gt_status);

    let api_url = spawn_http_router(move |pq| {
        let path = pq.split('?').next().unwrap_or(pq);
        match path {
            "/api/v1/platform/templates/system-short-term-alpha" => (
                200,
                json!({
                    "template": {
                        "slug": "system-short-term-alpha",
                        "name": "Short Alpha",
                        "latest_version": "1.3.0",
                        "latest_content_sha256": sha130
                    },
                    "versions": [
                        {"version": "1.2.0", "system_prompt_md": v120_md, "content_sha256": sha120, "created_at_utc": "2026-01-01T00:00:00Z"},
                        {"version": "1.3.0", "system_prompt_md": v130_md, "content_sha256": sha130, "created_at_utc": "2026-06-01T00:00:00Z"}
                    ],
                    "latest": {"version": "1.3.0", "system_prompt_md": v130_md, "content_sha256": sha130, "created_at_utc": "2026-06-01T00:00:00Z"}
                }),
            ),
            "/api/v1/market-cycle" => (
                200,
                json!({
                    "available": true,
                    "as_of_date": "2026-06-01",
                    "conclusion": {
                        "phase": "BEAR_TREND",
                        "bear_continuation_prob_pct": 64.5
                    },
                    "pillars": [{
                        "pillar_id": "volatility_panic",
                        "metrics": [{"key": "vix_term_ratio", "value": 1.01}]
                    }]
                }),
            ),
            "/api/v1/platform/quotes" => (
                200,
                json!({"quotes": [
                    {"symbol": "NVDA", "price": 100.0, "bid": 99.95, "ask": 100.05, "as_of_utc": now, "source": "live"},
                    {"symbol": "AAPL", "price": 200.0, "bid": 199.95, "ask": 200.05, "as_of_utc": now, "source": "live"}
                ]}),
            ),
            p if p.starts_with("/api/v1/platform/ground-truth/") => {
                let code = *gt_status_srv.lock().unwrap();
                if code != 200 {
                    return (code, json!({"error": "upstream unavailable"}));
                }
                (
                    200,
                    json!({
                        "snapshot_id": "gt-1",
                        "symbol": "NVDA",
                        "as_of_utc": now,
                        "spot_price": 100.0,
                        "numeric_ground_truth": {"spot_price": 100.0, "is_inverse_etf": 0.0},
                        "expires_at_utc": exp
                    }),
                )
            }
            _ => (404, json!({})),
        }
    })
    .await;

    let client = QuantVibeClient::new_with_policy(
        &api_url,
        Some("qv_test_key_local_12345".into()),
        UploadPolicy::LocalOnly,
        &[],
    )
    .unwrap();

    // 1. `#307` template_version pinning resolves exact "1.2.0" and fails closed on missing "9.9.9".
    let mut pin_cfg = AgentConfig {
        template_slug: "system-short-term-alpha".into(),
        template_version: Some("1.2.0".into()),
        api_base_url: api_url.clone(),
        upload_policy: UploadPolicy::LocalOnly,
        ..Default::default()
    };
    let resolved_120 = resolve_template(&pin_cfg, &client).await.unwrap();
    assert_eq!(resolved_120.version, "1.2.0");
    assert!(resolved_120.body_markdown.contains("Pinned v1.2.0 body."));

    pin_cfg.template_version = Some("9.9.9".into());
    let missing_err = resolve_template(&pin_cfg, &client).await.unwrap_err();
    assert!(matches!(
        missing_err,
        quant_agent::engine::EngineError::Template(TemplateError::NotFound(_))
    ));

    // 2. Market cycle fetched once + prompt injected; then 503 ground truth blocks opening BUY
    //    while allowing closing SELL + order_adjustment!
    struct BrokerWithLiveQuotes {
        inner: PaperSimBroker,
        quotes: BTreeMap<String, LiveQuote>,
    }

    #[async_trait]
    impl Broker for BrokerWithLiveQuotes {
        async fn get_account_snapshot(&self) -> Result<AccountSnapshot, BrokerError> {
            self.inner.get_account_snapshot().await
        }
        async fn list_open_orders(&self) -> Result<Vec<OpenOrder>, BrokerError> {
            self.inner.list_open_orders().await
        }
        async fn cancel_order(&self, broker_order_ref: &str) -> Result<(), BrokerError> {
            self.inner.cancel_order(broker_order_ref).await
        }
        async fn get_order_status(&self, broker_order_ref: &str) -> Result<OrderStatusSnapshot, BrokerError> {
            self.inner.get_order_status(broker_order_ref).await
        }
        async fn get_market_clock(&self) -> Result<MarketClock, BrokerError> {
            let now_s = Utc::now().to_rfc3339();
            Ok(MarketClock::from_session(
                now_s.clone(),
                MarketSession::Regular,
                ScheduleMode::Hours23_5,
                now_s.clone(),
                now_s,
            ))
        }
        async fn get_asset_spec(&self, symbol: &str) -> Result<AssetSpec, BrokerError> {
            self.inner.get_asset_spec(symbol).await
        }
        async fn list_recent_fills(&self, agent_order_prefix: Option<&str>) -> Result<Vec<BrokerFill>, BrokerError> {
            self.inner.list_recent_fills(agent_order_prefix).await
        }
        async fn get_latest_quotes(&self, symbols: &[String]) -> Result<BTreeMap<String, LiveQuote>, BrokerError> {
            let mut out = BTreeMap::new();
            for s in symbols {
                if let Some(q) = self.quotes.get(s) {
                    out.insert(s.clone(), q.clone());
                }
            }
            Ok(out)
        }
        async fn submit_order(&self, order: &OrderIntent, spot_price: Option<FixedDecimal>) -> Result<OrderSubmission, BrokerError> {
            self.inner.submit_order(order, spot_price).await
        }
        async fn update_mark_prices(&self, marks: &BTreeMap<String, FixedDecimal>) {
            self.inner.update_mark_prices(marks).await
        }
        async fn health_check(&self) -> Result<String, BrokerError> {
            self.inner.health_check().await
        }
        fn capabilities(&self) -> BrokerCapabilities {
            self.inner.capabilities()
        }
        fn is_simulated(&self) -> bool {
            true
        }
        fn name(&self) -> &'static str {
            "paper_sim_with_quotes"
        }
    }

    let inner_broker = PaperSimBroker::new(100_000.0, None).unwrap();
    let broker = BrokerWithLiveQuotes {
        inner: inner_broker,
        quotes: BTreeMap::from([
            (
                "NVDA".into(),
                LiveQuote {
                    symbol: "NVDA".into(),
                    bid_price: Some(fd("99.95")),
                    ask_price: Some(fd("100.05")),
                    last_price: Some(fd("100.00")),
                    timestamp_utc: Some(Utc::now().to_rfc3339()),
                },
            ),
            (
                "AAPL".into(),
                LiveQuote {
                    symbol: "AAPL".into(),
                    bid_price: Some(fd("199.95")),
                    ask_price: Some(fd("200.05")),
                    last_price: Some(fd("200.00")),
                    timestamp_utc: Some(Utc::now().to_rfc3339()),
                },
            ),
            (
                "MSFT".into(),
                LiveQuote {
                    symbol: "MSFT".into(),
                    bid_price: Some(fd("299.95")),
                    ask_price: Some(fd("300.05")),
                    last_price: Some(fd("300.00")),
                    timestamp_utc: Some(Utc::now().to_rfc3339()),
                },
            ),
        ]),
    };
    broker
        .update_mark_prices(&BTreeMap::from([
            ("NVDA".into(), fd("100")),
            ("AAPL".into(), fd("200")),
            ("MSFT".into(), fd("300")),
        ]))
        .await;
    // Seed held AAPL (for closing SELL) and MSFT (for order_adjustment) positions:
    for (cid, sym, px) in [("seed-aapl", "AAPL", "200"), ("seed-msft", "MSFT", "300")] {
        let seed_buy = OrderIntent {
            client_order_id: cid.into(),
            symbol: sym.into(),
            asset_type: AssetType::Equity,
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            quantity: fd("10"),
            limit_price: Some(fd(px)),
            stop_price: None,
            option_type: None,
            strike: None,
            expiration: None,
            position_intent: None,
            extended_hours: false,
            time_in_force: Some("day".into()),
            order_class: Some(OrderClass::Simple),
            take_profit_price: None,
            stop_loss_price: None,
            stop_loss_limit_price: None,
            rationale: "seed".into(),
        };
        broker.submit_order(&seed_buy, Some(fd(px))).await.unwrap();
    }

    let mut cfg = AgentConfig {
        agent_id: "ag-r21-e2e".into(),
        template_slug: "system-short-term-alpha".into(),
        api_base_url: api_url.clone(),
        mcp_base_url: api_url,
        upload_policy: UploadPolicy::LocalOnly,
        push_telemetry: false,
        symbols: vec!["NVDA".into()],
        approval_queue_path: Some(tmp.path().join("approvals.json").to_string_lossy().into()),
        velocity_ledger_path: Some(tmp.path().join("velocity.json").to_string_lossy().into()),
        risk_overrides: RiskOverrides {
            require_bracket_on_entry: Some(false),
            auto_place_exit_orders: Some(false),
            ..Default::default()
        },
        ..Default::default()
    };

    // Cycle A: 200 OK -> market_cycle BEAR_TREND + vix_ratio 1.01 surfaced to adapter prompt!
    let captured_ok = Arc::new(Mutex::new(None));
    let adapter_ok = ScriptedTestAdapter {
        decision: AdapterDecision {
            orders: vec![],
            order_adjustments: vec![],
            run_analysis: AutoTradeRunAnalysisProto::default(),
            cited_metrics: BTreeMap::new(),
            ground_truth_snapshot_id: String::new(),
        },
        captured: Arc::clone(&captured_ok),
    };
    run_once_cycle(
        &cfg,
        &client,
        &broker,
        &adapter_ok,
        CycleOptions {
            dry_run: true,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    let seen_ctx = captured_ok.lock().unwrap().clone().unwrap();
    assert_eq!(
        seen_ctx.market_cycle.as_ref().and_then(|m| m.phase),
        Some(MarketCyclePhase::BearTrend)
    );
    assert_eq!(
        seen_ctx.market_cycle.as_ref().and_then(|m| m.vix_ratio),
        Some(fd("1.01"))
    );
    assert!(build_openai_system_prompt(&seen_ctx).contains("REGIME_POLICY_ACTIVE"));

    // Cycle B: Ground truth returns 503 -> opening BUY rejected GROUND_TRUTH_UNAVAILABLE,
    // while closing SELL + order_adjustment succeed!
    *gt_status.lock().unwrap() = 503;
    let captured_503 = Arc::new(Mutex::new(None));
    let adapter_503 = ScriptedTestAdapter {
        decision: AdapterDecision {
            orders: vec![
                make_eq_buy("open-nvda-503", "NVDA", "10", "100"),
                make_eq_sell("close-aapl-503", "AAPL", "5", "200", Some(PositionIntentKind::SellToClose)),
            ],
            order_adjustments: vec![OrderAdjustment {
                order_id: None,
                symbol: "MSFT".into(),
                new_limit_price: Some(fd("320")),
                new_stop_price: Some(fd("285")),
                new_stop_limit_price: Some(fd("284")),
                new_quantity: Some(fd("5")),
                rationale: "attach protective exit even during GT 503".into(),
            }],
            run_analysis: AutoTradeRunAnalysisProto::default(),
            cited_metrics: BTreeMap::from([
                ("NVDA.spot_price".into(), 100.0),
                ("AAPL.spot_price".into(), 200.0),
            ]),
            ground_truth_snapshot_id: String::new(),
        },
        captured: Arc::clone(&captured_503),
    };
    let summary_503 = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &adapter_503,
        CycleOptions {
            dry_run: false,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        summary_503.orders_approved, 1,
        "closing SELL must survive 503; rejected: {:?}",
        summary_503.orders_rejected
    );
    assert_eq!(summary_503.orders_adjusted, 1, "order_adjustments must survive 503");
    assert_eq!(summary_503.orders_rejected.len(), 1);
    assert_eq!(summary_503.orders_rejected[0].code, "GROUND_TRUTH_UNAVAILABLE");

    // Cycle C: Explicit `block_entries_on_ground_truth_unavailable: Some(false)` permits open!
    cfg.risk_overrides.block_entries_on_ground_truth_unavailable = Some(false);
    cfg.risk_overrides.regime_policy = Some(RegimePolicyOverrides {
        enabled: Some(false),
        ..Default::default()
    });
    let adapter_bypass = ScriptedTestAdapter {
        decision: AdapterDecision {
            orders: vec![make_eq_buy("open-nvda-bypass", "NVDA", "5", "100")],
            order_adjustments: vec![],
            run_analysis: AutoTradeRunAnalysisProto::default(),
            cited_metrics: BTreeMap::from([("NVDA.spot_price".into(), 100.0)]),
            ground_truth_snapshot_id: String::new(),
        },
        captured: Arc::new(Mutex::new(None)),
    };
    let summary_bypass = run_once_cycle(
        &cfg,
        &client,
        &broker,
        &adapter_bypass,
        CycleOptions {
            dry_run: true,
            no_telemetry: true,
            allow_live: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(summary_bypass.orders_approved, 1, "explicit false override must allow entry: {:?}", summary_bypass.orders_rejected);
}

#[test]
fn system_short_term_alpha_zero_hardcoding_contract() {
    let tpl = get_bundled_template("system-short-term-alpha").unwrap();
    assert!((tpl.risk_profile.max_single_position_pct - 0.20).abs() < 1e-9);
    assert_eq!(tpl.risk_profile.max_option_iv, Some(0.80));
    assert_eq!(tpl.risk_profile.max_single_underlying_delta_pct, Some(0.25));
    assert_eq!(
        tpl.risk_profile.block_entries_on_ground_truth_unavailable,
        Some(true)
    );
    assert!(tpl.risk_profile.regime_policy.is_some());

    for banned in ["SOXL", "SOXS", "TQQQ", "SQQQ", "NVDL", "MUU"] {
        assert!(
            !tpl.body_markdown.contains(banned),
            "system-short-term-alpha.md body must not hardcode `{banned}`"
        );
    }
    assert!(tpl.body_markdown.contains("regime_policy"));
    assert!(tpl.body_markdown.contains("effective_regime_guidance"));
    assert!(tpl.body_markdown.contains("risk_policy"));

    // Live vs Paper resolution on bundled AND remote-clamped `system-short-term-alpha`:
    // Live MUST preserve `0.25` bear net-long and `InverseEtfOnly`; Paper resolves `0.30` and `AnyPermitted`.
    let live_pol =
        RiskPolicy::from_template_and_overrides_with_env(&tpl.risk_profile, &RiskOverrides::default(), true)
            .unwrap();
    assert_eq!(
        live_pol.regime_policy.bear_trend_max_net_long_fraction,
        Some(fd("0.25"))
    );
    assert_eq!(
        live_pol.regime_policy.bear_short_instrument_mode,
        BearShortInstrumentMode::InverseEtfOnly
    );

    let paper_pol =
        RiskPolicy::from_template_and_overrides_with_env(&tpl.risk_profile, &RiskOverrides::default(), false)
            .unwrap();
    assert_eq!(
        paper_pol.regime_policy.bear_trend_max_net_long_fraction,
        Some(fd("0.30"))
    );
    assert_eq!(
        paper_pol.regime_policy.bear_short_instrument_mode,
        BearShortInstrumentMode::AnyPermitted
    );

    // Remote template omitting or trying to weaken bear bounds in live mode MUST clamp to live `0.25` / `InverseEtfOnly`.
    let remote_omitted = TemplateRiskProfile {
        regime_policy: Some(RegimePolicyOverrides {
            enabled: Some(true),
            ..Default::default()
        }),
        ..tpl.risk_profile.clone()
    };
    let clamped_omitted =
        clamp_remote_risk_profile_with_env(&remote_omitted, &tpl.risk_profile, true);
    let live_clamped_omitted = RiskPolicy::from_template_and_overrides_with_env(
        &clamped_omitted,
        &RiskOverrides::default(),
        true,
    )
    .unwrap();
    assert_eq!(
        live_clamped_omitted.regime_policy.bear_trend_max_net_long_fraction,
        Some(fd("0.25"))
    );
    assert_eq!(
        live_clamped_omitted.regime_policy.bear_short_instrument_mode,
        BearShortInstrumentMode::InverseEtfOnly
    );

    let remote_weaken = TemplateRiskProfile {
        regime_policy: Some(RegimePolicyOverrides {
            enabled: Some(true),
            bear_trend_max_net_long_fraction: Some(Some(fd("0.45"))),
            bear_short_instrument_mode: Some(BearShortInstrumentMode::AnyPermitted),
            ..Default::default()
        }),
        ..tpl.risk_profile.clone()
    };
    let clamped_weaken =
        clamp_remote_risk_profile_with_env(&remote_weaken, &tpl.risk_profile, true);
    let live_clamped_weaken = RiskPolicy::from_template_and_overrides_with_env(
        &clamped_weaken,
        &RiskOverrides::default(),
        true,
    )
    .unwrap();
    assert_eq!(
        live_clamped_weaken.regime_policy.bear_trend_max_net_long_fraction,
        Some(fd("0.25"))
    );
    assert_eq!(
        live_clamped_weaken.regime_policy.bear_short_instrument_mode,
        BearShortInstrumentMode::InverseEtfOnly
    );

    // Inactive-snapshot banner prints accurate regime_policy field labels (not delta/IV labels).
    let inactive_banner = regime_policy_prompt_banner(&live_pol.regime_policy, None).unwrap();
    assert!(
        inactive_banner.contains("correction_watch_max_net_long_fraction=Some(\"0.6\")"),
        "unexpected inactive_banner: {inactive_banner}"
    );
    assert!(
        inactive_banner.contains("bear_trend_max_net_long_fraction=Some(\"0.25\")"),
        "unexpected inactive_banner: {inactive_banner}"
    );
    assert!(!inactive_banner.contains("max_single_underlying_delta_pct="));
}

#[test]
fn inverse_etf_options_xor_directional_gates_and_net_long_caps() {
    let mut policy = RiskPolicy {
        allow_short: true,
        allow_options: true,
        max_single_position_pct: fd("0.80"),
        max_options_allocation_pct: fd("0.80"),
        max_gross_leverage: fd("2.0"),
        require_bracket_on_entry: false,
        regime_policy: RegimePolicy {
            enabled: true,
            correction_watch_max_net_long_fraction: Some(fd("0.20")),
            bear_trend_max_net_long_fraction: Some(fd("0.25")),
            bear_continuation_min_prob_pct: fd("55.0"),
            block_new_shorts_in_capitulation_or_bottom: true,
            bear_short_instrument_mode: BearShortInstrumentMode::AnyPermitted,
            max_short_vix_ratio: Some(fd("1.05")),
            ..Default::default()
        },
        ..Default::default()
    };

    let (inv_call, exp) = future_occ("SINV", "CALL", 50.0);
    let (inv_put, _) = future_occ("SINV", "PUT", 50.0);

    let mut spots = BTreeMap::new();
    spots.insert("SINV".into(), fd("50"));
    spots.insert(inv_call.clone(), fd("10"));
    spots.insert(inv_put.clone(), fd("10"));

    let mut quotes = BTreeMap::new();
    quotes.insert(
        "SINV".into(),
        json!({"price": 50.0, "is_inverse_etf": true, "signed_leverage": -3.0}),
    );

    let acc_100k = base_snap("100000", "100000", vec![]);

    // 1. BUY_TO_OPEN CALL on an inverse ETF (`SINV`) is economically BEARISH:
    //    must be blocked in CAPITULATION_NEAR_BOTTOM, low BEAR_TREND prob, high VIX, & InverseEtfOnly!
    for (label, snap, inv_only, expected_code) in [
        (
            "capitulation",
            MarketCycleSnapshot {
                available: true,
                phase: Some(MarketCyclePhase::CapitulationNearBottom),
                ..Default::default()
            },
            false,
            "REGIME_NEW_SHORTS_BLOCKED",
        ),
        (
            "bear_low_prob",
            MarketCycleSnapshot {
                available: true,
                phase: Some(MarketCyclePhase::BearTrend),
                bear_continuation_prob_pct: Some(fd("54.0")),
                vix_ratio: Some(fd("1.00")),
                ..Default::default()
            },
            false,
            "REGIME_BEAR_CONTINUATION_PROB_TOO_LOW",
        ),
        (
            "bear_hi_vix",
            MarketCycleSnapshot {
                available: true,
                phase: Some(MarketCyclePhase::BearTrend),
                bear_continuation_prob_pct: Some(fd("70.0")),
                vix_ratio: Some(fd("1.06")),
                ..Default::default()
            },
            false,
            "REGIME_SHORT_VIX_RATIO_EXCEEDED",
        ),
        (
            "bear_inverse_etf_only",
            MarketCycleSnapshot {
                available: true,
                phase: Some(MarketCyclePhase::BearTrend),
                bear_continuation_prob_pct: Some(fd("70.0")),
                vix_ratio: Some(fd("1.00")),
                ..Default::default()
            },
            true,
            "REGIME_BEAR_INVERSE_ETF_ONLY",
        ),
    ] {
        policy.regime_policy.bear_short_instrument_mode = if inv_only {
            BearShortInstrumentMode::InverseEtfOnly
        } else {
            BearShortInstrumentMode::AnyPermitted
        };
        let ctx = RiskEvalContext {
            now_utc: rth_utc(),
            market_cycle: Some(&snap),
            quotes: Some(&quotes),
            ..Default::default()
        };
        let ev = evaluate_order_batch_with_context(
            &policy,
            &acc_100k,
            &spots,
            vec![make_opt_order(
                &format!("buy-inv-call-{label}"),
                &inv_call,
                "CALL",
                "50",
                &exp,
                OrderSide::Buy,
                "5",
                "10",
                Some(PositionIntentKind::BuyToOpen),
            )],
            &ctx,
        );
        assert_eq!(
            ev.rejected.first().map(|r| r.code.as_str()),
            Some(expected_code),
            "BUY CALL on inverse ETF in `{label}` must reject with {expected_code}; approved={:?}",
            ev.approved
        );
    }

    // 2. SELL_TO_OPEN PUT on inverse ETF is also economically BEARISH -> blocked under capitulation.
    policy.regime_policy.bear_short_instrument_mode = BearShortInstrumentMode::AnyPermitted;
    let snap_cap = MarketCycleSnapshot {
        available: true,
        phase: Some(MarketCyclePhase::CapitulationNearBottom),
        ..Default::default()
    };
    let ev_sell_inv_put = evaluate_order_batch_with_context(
        &policy,
        &acc_100k,
        &spots,
        vec![make_opt_order(
            "sell-inv-put-cap",
            &inv_put,
            "PUT",
            "50",
            &exp,
            OrderSide::Sell,
            "5",
            "10",
            Some(PositionIntentKind::SellToOpen),
        )],
        &RiskEvalContext {
            now_utc: rth_utc(),
            market_cycle: Some(&snap_cap),
            quotes: Some(&quotes),
            ..Default::default()
        },
    );
    assert_eq!(ev_sell_inv_put.rejected[0].code, "REGIME_NEW_SHORTS_BLOCKED");

    // 3. BUY_TO_OPEN PUT on an inverse ETF (`SYNTHINV`) is economically BULLISH:
    //    allowed in CAPITULATION_NEAR_BOTTOM, AND counted positively under CORRECTION_WATCH net-long cap!
    let ev_buy_inv_put_cap = evaluate_order_batch_with_context(
        &policy,
        &acc_100k,
        &spots,
        vec![make_opt_order(
            "buy-inv-put-cap",
            &inv_put,
            "PUT",
            "50",
            &exp,
            OrderSide::Buy,
            "10",
            "10",
            Some(PositionIntentKind::BuyToOpen),
        )],
        &RiskEvalContext {
            now_utc: rth_utc(),
            market_cycle: Some(&snap_cap),
            quotes: Some(&quotes),
            ..Default::default()
        },
    );
    assert_eq!(
        ev_buy_inv_put_cap.approved.len(),
        1,
        "BUY PUT on inverse ETF is bullish & allowed in capitulation; rejected={:?}",
        ev_buy_inv_put_cap.rejected
    );

    let snap_corr = MarketCycleSnapshot {
        available: true,
        phase: Some(MarketCyclePhase::CorrectionWatch),
        ..Default::default()
    };
    let ctx_corr = RiskEvalContext {
        now_utc: rth_utc(),
        market_cycle: Some(&snap_corr),
        quotes: Some(&quotes),
        ..Default::default()
    };
    // CorrectionWatch cap = 0.20 * $100k = $20k: 20 contracts @ $10 ($20k) passes, 21 contracts ($21k) rejects!
    let ev_inv_put_ok = evaluate_order_batch_with_context(
        &policy,
        &acc_100k,
        &spots,
        vec![make_opt_order(
            "buy-inv-put-ok",
            &inv_put,
            "PUT",
            "50",
            &exp,
            OrderSide::Buy,
            "20",
            "10",
            Some(PositionIntentKind::BuyToOpen),
        )],
        &ctx_corr,
    );
    assert_eq!(ev_inv_put_ok.approved.len(), 1, "rejected={:?}", ev_inv_put_ok.rejected);

    let ev_inv_put_over = evaluate_order_batch_with_context(
        &policy,
        &acc_100k,
        &spots,
        vec![make_opt_order(
            "buy-inv-put-over",
            &inv_put,
            "PUT",
            "50",
            &exp,
            OrderSide::Buy,
            "21",
            "10",
            Some(PositionIntentKind::BuyToOpen),
        )],
        &ctx_corr,
    );
    assert_eq!(ev_inv_put_over.rejected[0].code, "REGIME_NET_LONG_CAP_EXCEEDED");

    // 4. Under BEAR_TREND + InverseEtfOnly, an opening option on an underlying WITHOUT inverse-ETF
    //    metadata MUST fail closed with REGIME_BEAR_SHORT_METADATA_MISSING!
    policy.regime_policy.bear_short_instrument_mode = BearShortInstrumentMode::InverseEtfOnly;
    let (uinv_call, _) = future_occ("UINV", "CALL", 50.0);
    spots.insert(uinv_call.clone(), fd("10"));
    let snap_bear_ok = MarketCycleSnapshot {
        available: true,
        phase: Some(MarketCyclePhase::BearTrend),
        bear_continuation_prob_pct: Some(fd("70.0")),
        vix_ratio: Some(fd("1.00")),
        ..Default::default()
    };
    let ev_opt_missing_meta = evaluate_order_batch_with_context(
        &policy,
        &acc_100k,
        &spots,
        vec![make_opt_order(
            "opt-missing-inv-meta",
            &uinv_call,
            "CALL",
            "50",
            &exp,
            OrderSide::Buy,
            "2",
            "10",
            Some(PositionIntentKind::BuyToOpen),
        )],
        &RiskEvalContext {
            now_utc: rth_utc(),
            market_cycle: Some(&snap_bear_ok),
            quotes: Some(&quotes),
            ..Default::default()
        },
    );
    assert_eq!(
        ev_opt_missing_meta.rejected.first().map(|r| r.code.as_str()),
        Some("REGIME_BEAR_SHORT_METADATA_MISSING"),
        "missing inverse metadata on opening option in InverseEtfOnly must fail closed; approved={:?}",
        ev_opt_missing_meta.approved
    );
}

#[tokio::test]
async fn approval_queue_hydrates_option_iv_delta_regime_and_ground_truth() {
    let tmp = tempfile::tempdir().unwrap();
    let tpl = get_bundled_template("system-short-term-alpha").unwrap();
    let mut policy =
        RiskPolicy::from_template_and_overrides_with_env(&tpl.risk_profile, &RiskOverrides::default(), false)
            .unwrap();
    // Keep filled options open in PaperSimBroker instead of immediately closing via synchronous auto-exit.
    policy.auto_place_exit_orders = false;

    let (occ_hi_iv, exp) = future_occ("NVDA", "CALL", 100.0);
    let (occ_ok_iv, _) = future_occ("NVDA", "CALL", 105.0);

    let mc_phase = Arc::new(Mutex::new("BEAR_TREND".to_string()));
    let gt_status = Arc::new(Mutex::new(200u16));
    let mc_phase_srv = Arc::clone(&mc_phase);
    let gt_status_srv = Arc::clone(&gt_status);
    let hi_occ_srv = occ_hi_iv.clone();
    let ok_occ_srv = occ_ok_iv.clone();
    let exp_srv = exp.clone();

    let base_url = spawn_http_router(move |path_and_q| {
        let path = path_and_q.split('?').next().unwrap_or(path_and_q);
        if path == "/api/v1/market-cycle" {
            return (
                200,
                json!({
                    "available": true,
                    "phase": mc_phase_srv.lock().unwrap().as_str(),
                    "bear_continuation_prob_pct": 65.0,
                    "vix_ratio": 1.01
                }),
            );
        }
        if path == "/api/v1/platform/options/NVDA/chain" {
            return (
                200,
                json!({
                    "symbol": "NVDA",
                    "spot_price": 100.0,
                    "contracts": [
                        {
                            "occ_symbol": hi_occ_srv,
                            "option_type": "CALL",
                            "strike": 100.0,
                            "expiration": exp_srv,
                            "bid": 4.90,
                            "ask": 5.10,
                            "mark": 5.00,
                            "delta": 0.50,
                            "iv": 0.92,
                            "volume": 200,
                            "open_interest": 500
                        },
                        {
                            "occ_symbol": ok_occ_srv,
                            "option_type": "CALL",
                            "strike": 105.0,
                            "expiration": exp_srv,
                            "bid": 2.90,
                            "ask": 3.10,
                            "mark": 3.00,
                            "delta": 0.35,
                            "iv": 0.55,
                            "volume": 300,
                            "open_interest": 600
                        }
                    ]
                }),
            );
        }
        if path == "/api/v1/platform/quotes" {
            return (
                200,
                json!({
                    "quotes": {
                        "NVDA": { "price": 100.0, "is_inverse_etf": false },
                        ok_occ_srv.clone(): { "price": 3.00 },
                        hi_occ_srv.clone(): { "price": 5.00 }
                    }
                }),
            );
        }
        if path.starts_with("/api/v1/platform/ground-truth/") {
            let st = *gt_status_srv.lock().unwrap();
            if st != 200 {
                return (st, json!({"error": "unavailable"}));
            }
            return (
                200,
                json!({
                    "symbol": "NVDA",
                    "spot_price": 100.0,
                    "snapshot_id": "gt-appr-1",
                    "numeric_facts": {"spot_price": 100.0}
                }),
            );
        }
        (404, json!({"error": "not found"}))
    })
    .await;

    let mut cfg = AgentConfig {
        agent_id: "appr-guard-agent".into(),
        template_slug: "system-short-term-alpha".into(),
        api_base_url: base_url.clone(),
        mcp_base_url: base_url.clone(),
        upload_policy: UploadPolicy::LocalOnly,
        symbols: vec!["NVDA".into()],
        approval_queue_path: Some(tmp.path().join("approvals.json").to_string_lossy().into()),
        velocity_ledger_path: Some(tmp.path().join("velocity.json").to_string_lossy().into()),
        ..Default::default()
    };
    cfg.execution_env = ExecutionEnv::Paper;

    let client = QuantVibeClient::new_with_policy(
        &base_url,
        Some("qv_test_appr".into()),
        UploadPolicy::LocalOnly,
        &[],
    )
    .unwrap();

    struct ApprovalTestBroker {
        inner: PaperSimBroker,
        quotes: BTreeMap<String, LiveQuote>,
    }

    #[async_trait]
    impl Broker for ApprovalTestBroker {
        async fn get_account_snapshot(&self) -> Result<AccountSnapshot, BrokerError> {
            self.inner.get_account_snapshot().await
        }
        async fn list_open_orders(&self) -> Result<Vec<OpenOrder>, BrokerError> {
            self.inner.list_open_orders().await
        }
        async fn cancel_order(&self, broker_order_ref: &str) -> Result<(), BrokerError> {
            self.inner.cancel_order(broker_order_ref).await
        }
        async fn get_order_status(
            &self,
            broker_order_ref: &str,
        ) -> Result<OrderStatusSnapshot, BrokerError> {
            self.inner.get_order_status(broker_order_ref).await
        }
        async fn get_market_clock(&self) -> Result<MarketClock, BrokerError> {
            let now_s = Utc::now().to_rfc3339();
            Ok(MarketClock::from_session(
                now_s.clone(),
                MarketSession::Regular,
                ScheduleMode::Hours23_5,
                now_s.clone(),
                now_s,
            ))
        }
        async fn get_asset_spec(&self, symbol: &str) -> Result<AssetSpec, BrokerError> {
            self.inner.get_asset_spec(symbol).await
        }
        async fn list_recent_fills(
            &self,
            agent_order_prefix: Option<&str>,
        ) -> Result<Vec<BrokerFill>, BrokerError> {
            self.inner.list_recent_fills(agent_order_prefix).await
        }
        async fn get_latest_quotes(
            &self,
            symbols: &[String],
        ) -> Result<BTreeMap<String, LiveQuote>, BrokerError> {
            let mut out = BTreeMap::new();
            for s in symbols {
                if let Some(q) = self.quotes.get(s) {
                    out.insert(s.clone(), q.clone());
                }
            }
            Ok(out)
        }
        async fn submit_order(
            &self,
            order: &OrderIntent,
            spot_price: Option<FixedDecimal>,
        ) -> Result<OrderSubmission, BrokerError> {
            self.inner.submit_order(order, spot_price).await
        }
        async fn update_mark_prices(&self, marks: &BTreeMap<String, FixedDecimal>) {
            self.inner.update_mark_prices(marks).await
        }
        async fn health_check(&self) -> Result<String, BrokerError> {
            self.inner.health_check().await
        }
        fn capabilities(&self) -> BrokerCapabilities {
            self.inner.capabilities()
        }
        fn is_simulated(&self) -> bool {
            true
        }
        fn name(&self) -> &'static str {
            "approval_test_broker"
        }
    }

    let inner_broker =
        PaperSimBroker::new(50_000.0, Some(tmp.path().join("paper_state.json"))).unwrap();
    let broker = ApprovalTestBroker {
        inner: inner_broker,
        quotes: BTreeMap::from([
            (
                "NVDA".into(),
                LiveQuote {
                    symbol: "NVDA".into(),
                    bid_price: Some(fd("99.90")),
                    ask_price: Some(fd("100.10")),
                    last_price: Some(fd("100.00")),
                    timestamp_utc: Some(Utc::now().to_rfc3339()),
                },
            ),
            (
                occ_hi_iv.clone(),
                LiveQuote {
                    symbol: occ_hi_iv.clone(),
                    bid_price: Some(fd("4.90")),
                    ask_price: Some(fd("5.10")),
                    last_price: Some(fd("5.00")),
                    timestamp_utc: Some(Utc::now().to_rfc3339()),
                },
            ),
            (
                occ_ok_iv.clone(),
                LiveQuote {
                    symbol: occ_ok_iv.clone(),
                    bid_price: Some(fd("2.90")),
                    ask_price: Some(fd("3.10")),
                    last_price: Some(fd("3.00")),
                    timestamp_utc: Some(Utc::now().to_rfc3339()),
                },
            ),
        ]),
    };

    let queue = ApprovalQueue::from_config(&cfg);
    let now = Utc::now();

    // 1. High-IV (0.92 > 0.80) option in approval queue MUST be rejected with MAX_OPTION_IV_EXCEEDED!
    let mut ord_hi = make_opt_order(
        "appr-hi-iv",
        &occ_hi_iv,
        "CALL",
        "100",
        &exp,
        OrderSide::Buy,
        "1",
        "5.00",
        Some(PositionIntentKind::BuyToOpen),
    );
    ord_hi.take_profit_price = Some(fd("7.00"));
    ord_hi.stop_loss_price = Some(fd("3.50"));
    let rec_hi = queue
        .enqueue("appr-guard-agent", ExecutionEnv::Paper, ord_hi, fd("5.00"), fd("500"), vec![], "hi iv".into(), 600, now)
        .unwrap();
    let res_hi = queue
        .approve_and_execute(&rec_hi.intent_id, &rec_hi.intent_sha256, false, &cfg, &client, &broker, &policy, now)
        .await;
    assert!(
        matches!(res_hi, Err(ApprovalError::StageARejected { ref code, .. }) if code == "MAX_OPTION_IV_EXCEEDED"),
        "expected MAX_OPTION_IV_EXCEEDED, got: {res_hi:?}"
    );

    // 2. Valid-IV (0.55 <= 0.80) option with delta 0.35 (=$3,500 <= $12,500 delta cap) passes cleanly!
    let mut ord_ok = make_opt_order(
        "appr-ok-iv",
        &occ_ok_iv,
        "CALL",
        "105",
        &exp,
        OrderSide::Buy,
        "1",
        "3.00",
        Some(PositionIntentKind::BuyToOpen),
    );
    ord_ok.take_profit_price = Some(fd("4.50"));
    ord_ok.stop_loss_price = Some(fd("2.00"));
    let rec_ok = queue
        .enqueue("appr-guard-agent", ExecutionEnv::Paper, ord_ok, fd("3.00"), fd("300"), vec![], "ok iv".into(), 600, now)
        .unwrap();
    let res_ok = queue
        .approve_and_execute(&rec_ok.intent_id, &rec_ok.intent_sha256, false, &cfg, &client, &broker, &policy, now)
        .await;
    assert!(res_ok.is_ok(), "valid hydrated option in ApprovalQueue must execute: {res_ok:?}");

    // 2b. Equity BUY on NVDA while holding the NVDA CALL above MUST see the held option's hydrated
    //     delta ($3,500) + 95 shares ($9,500) = $13,000 > $12,500 (25% of $50k) -> MAX_SINGLE_UNDERLYING_DELTA_EXCEEDED
    //     while remaining <= $10,000 max_single_position_pct ($9,500 + $300 = $9,800)!
    let mut eq_stack_delta = make_eq_buy("appr-eq-delta-stack", "NVDA", "95", "100");
    eq_stack_delta.order_class = Some(OrderClass::Bracket);
    eq_stack_delta.time_in_force = Some("gtc".into());
    eq_stack_delta.take_profit_price = Some(fd("115"));
    eq_stack_delta.stop_loss_price = Some(fd("92"));
    let rec_eq_stack = queue
        .enqueue("appr-guard-agent", ExecutionEnv::Paper, eq_stack_delta, fd("100"), fd("9500"), vec![], "delta stack".into(), 600, now)
        .unwrap();
    let res_eq_stack = queue
        .approve_and_execute(&rec_eq_stack.intent_id, &rec_eq_stack.intent_sha256, false, &cfg, &client, &broker, &policy, now)
        .await;
    assert!(
        matches!(res_eq_stack, Err(ApprovalError::StageARejected { ref code, .. }) if code == "MAX_SINGLE_UNDERLYING_DELTA_EXCEEDED"),
        "expected MAX_SINGLE_UNDERLYING_DELTA_EXCEEDED while holding NVDA option, got: {res_eq_stack:?}"
    );

    // 3. Equity short in CAPITULATION_NEAR_BOTTOM MUST be blocked by hydrated market_cycle!
    *mc_phase.lock().unwrap() = "CAPITULATION_NEAR_BOTTOM".to_string();
    let mut eq_short = make_eq_sell("appr-cap-short", "NVDA", "10", "100", Some(PositionIntentKind::SellToOpen));
    eq_short.order_class = Some(OrderClass::Bracket);
    eq_short.time_in_force = Some("gtc".into());
    eq_short.take_profit_price = Some(fd("85"));
    eq_short.stop_loss_price = Some(fd("108"));
    let rec_short = queue
        .enqueue("appr-guard-agent", ExecutionEnv::Paper, eq_short, fd("100"), fd("1000"), vec![], "short".into(), 600, now)
        .unwrap();
    let res_short = queue
        .approve_and_execute(&rec_short.intent_id, &rec_short.intent_sha256, false, &cfg, &client, &broker, &policy, now)
        .await;
    assert!(
        matches!(res_short, Err(ApprovalError::StageARejected { ref code, .. }) if code == "REGIME_NEW_SHORTS_BLOCKED"),
        "expected REGIME_NEW_SHORTS_BLOCKED, got: {res_short:?}"
    );

    // 4. Platform 503 ground-truth unavailability MUST block opening equity entry in ApprovalQueue!
    *gt_status.lock().unwrap() = 503;
    let mut eq_buy = make_eq_buy("appr-gt-503", "NVDA", "10", "100");
    eq_buy.order_class = Some(OrderClass::Bracket);
    eq_buy.time_in_force = Some("gtc".into());
    eq_buy.take_profit_price = Some(fd("115"));
    eq_buy.stop_loss_price = Some(fd("92"));
    let rec_buy = queue
        .enqueue("appr-guard-agent", ExecutionEnv::Paper, eq_buy, fd("100"), fd("1000"), vec![], "buy".into(), 600, now)
        .unwrap();
    let res_buy = queue
        .approve_and_execute(&rec_buy.intent_id, &rec_buy.intent_sha256, false, &cfg, &client, &broker, &policy, now)
        .await;
    assert!(
        matches!(res_buy, Err(ApprovalError::StageARejected { ref code, .. }) if code == "GROUND_TRUTH_UNAVAILABLE"),
        "expected GROUND_TRUTH_UNAVAILABLE, got: {res_buy:?}"
    );
}

#[tokio::test]
async fn live_approval_queue_resolves_live_policy_and_enforces_inverse_etf_only() {
    let tmp = tempfile::tempdir().unwrap();
    let base_url = spawn_http_router(move |path_and_q| {
        let path = path_and_q.split('?').next().unwrap_or(path_and_q);
        if path == "/api/v1/market-cycle" {
            return (
                200,
                json!({
                    "available": true,
                    "phase": "BEAR_TREND",
                    "bear_continuation_prob_pct": 70.0,
                    "vix_ratio": 1.00
                }),
            );
        }
        if path == "/api/v1/platform/quotes" {
            return (
                200,
                json!({
                    "quotes": {
                        "NVDA": { "price": 100.0, "is_inverse_etf": false },
                        "SINV": { "price": 50.0, "is_inverse_etf": true, "signed_leverage": -3.0 }
                    }
                }),
            );
        }
        if path == "/api/v1/platform/ground-truth/NVDA" {
            return (
                200,
                json!({
                    "symbol": "NVDA",
                    "spot_price": 100.0,
                    "snapshot_id": "gt-live-nvda",
                    "numeric_facts": {"spot_price": 100.0}
                }),
            );
        }
        if path == "/api/v1/platform/ground-truth/SINV" {
            return (
                200,
                json!({
                    "symbol": "SINV",
                    "spot_price": 50.0,
                    "snapshot_id": "gt-live-sinv",
                    "numeric_facts": {"spot_price": 50.0}
                }),
            );
        }
        (404, json!({"error": "not found"}))
    })
    .await;

    let mut cfg = AgentConfig {
        agent_id: "live-appr-agent".into(),
        template_slug: "system-short-term-alpha".into(),
        api_base_url: base_url.clone(),
        mcp_base_url: base_url.clone(),
        upload_policy: UploadPolicy::LocalOnly,
        symbols: vec!["NVDA".into(), "SINV".into()],
        approval_queue_path: Some(tmp.path().join("approvals.json").to_string_lossy().into()),
        velocity_ledger_path: Some(tmp.path().join("velocity.json").to_string_lossy().into()),
        ..Default::default()
    };
    cfg.execution_env = ExecutionEnv::Live;

    // 1. Synced config snapshot in ExecutionEnv::Live MUST reflect live `0.25` & `InverseEtfOnly`.
    let synced = build_synced_config_snapshot(&cfg, false, false, false, None);
    let synced_rp = synced.risk_policy.regime_policy.expect("synced regime_policy");
    assert_eq!(synced_rp.bear_trend_max_net_long_fraction, Some(fd("0.25")));
    assert_eq!(synced_rp.bear_short_instrument_mode, BearShortInstrumentMode::InverseEtfOnly);

    struct LiveTestBroker {
        inner: PaperSimBroker,
        quotes: BTreeMap<String, LiveQuote>,
    }

    #[async_trait]
    impl Broker for LiveTestBroker {
        async fn get_account_snapshot(&self) -> Result<AccountSnapshot, BrokerError> {
            self.inner.get_account_snapshot().await
        }
        async fn list_open_orders(&self) -> Result<Vec<OpenOrder>, BrokerError> {
            self.inner.list_open_orders().await
        }
        async fn cancel_order(&self, broker_order_ref: &str) -> Result<(), BrokerError> {
            self.inner.cancel_order(broker_order_ref).await
        }
        async fn get_order_status(&self, broker_order_ref: &str) -> Result<OrderStatusSnapshot, BrokerError> {
            self.inner.get_order_status(broker_order_ref).await
        }
        async fn get_market_clock(&self) -> Result<MarketClock, BrokerError> {
            let now_s = Utc::now().to_rfc3339();
            Ok(MarketClock::from_session(
                now_s.clone(),
                MarketSession::Regular,
                ScheduleMode::Hours23_5,
                now_s.clone(),
                now_s,
            ))
        }
        async fn get_asset_spec(&self, symbol: &str) -> Result<AssetSpec, BrokerError> {
            self.inner.get_asset_spec(symbol).await
        }
        async fn list_recent_fills(&self, agent_order_prefix: Option<&str>) -> Result<Vec<BrokerFill>, BrokerError> {
            self.inner.list_recent_fills(agent_order_prefix).await
        }
        async fn get_latest_quotes(&self, symbols: &[String]) -> Result<BTreeMap<String, LiveQuote>, BrokerError> {
            let mut out = BTreeMap::new();
            for s in symbols {
                if let Some(q) = self.quotes.get(s) {
                    out.insert(s.clone(), q.clone());
                }
            }
            Ok(out)
        }
        async fn submit_order(&self, order: &OrderIntent, spot_price: Option<FixedDecimal>) -> Result<OrderSubmission, BrokerError> {
            self.inner.submit_order(order, spot_price).await
        }
        async fn update_mark_prices(&self, marks: &BTreeMap<String, FixedDecimal>) {
            self.inner.update_mark_prices(marks).await
        }
        async fn health_check(&self) -> Result<String, BrokerError> {
            self.inner.health_check().await
        }
        fn capabilities(&self) -> BrokerCapabilities {
            self.inner.capabilities()
        }
        fn is_simulated(&self) -> bool {
            false
        }
        fn is_live(&self) -> bool {
            true
        }
        fn name(&self) -> &'static str {
            "live_test_broker"
        }
    }

    let broker = LiveTestBroker {
        inner: PaperSimBroker::new(50_000.0, Some(tmp.path().join("paper_live.json"))).unwrap(),
        quotes: BTreeMap::from([
            (
                "NVDA".into(),
                LiveQuote {
                    symbol: "NVDA".into(),
                    bid_price: Some(fd("99.90")),
                    ask_price: Some(fd("100.10")),
                    last_price: Some(fd("100.00")),
                    timestamp_utc: Some(Utc::now().to_rfc3339()),
                },
            ),
            (
                "SINV".into(),
                LiveQuote {
                    symbol: "SINV".into(),
                    bid_price: Some(fd("49.95")),
                    ask_price: Some(fd("50.05")),
                    last_price: Some(fd("50.00")),
                    timestamp_utc: Some(Utc::now().to_rfc3339()),
                },
            ),
        ]),
    };

    let client = QuantVibeClient::new_with_policy(
        &base_url,
        Some("qv_live_appr".into()),
        UploadPolicy::LocalOnly,
        &[],
    )
    .unwrap();

    // 2. Shared approval policy resolver MUST yield live `0.25` + `InverseEtfOnly`.
    let risk_policy = resolve_approval_risk_policy(&cfg, &client, &broker).await.unwrap();
    assert_eq!(risk_policy.regime_policy.bear_trend_max_net_long_fraction, Some(fd("0.25")));
    assert_eq!(risk_policy.regime_policy.bear_short_instrument_mode, BearShortInstrumentMode::InverseEtfOnly);

    let queue = ApprovalQueue::from_config(&cfg);
    let now = Utc::now();

    // 3. Direct equity short in BEAR_TREND under live `resolve_approval_risk_policy` MUST reject `REGIME_BEAR_INVERSE_ETF_ONLY`.
    let mut eq_short = make_eq_sell("live-appr-short", "NVDA", "10", "100", Some(PositionIntentKind::SellToOpen));
    eq_short.order_class = Some(OrderClass::Bracket);
    eq_short.time_in_force = Some("gtc".into());
    eq_short.take_profit_price = Some(fd("85"));
    eq_short.stop_loss_price = Some(fd("108"));
    let rec_short = queue
        .enqueue("live-appr-agent", ExecutionEnv::Live, eq_short, fd("100"), fd("1000"), vec![], "live short".into(), 600, now)
        .unwrap();
    let res_short = queue
        .approve_and_execute(&rec_short.intent_id, &rec_short.intent_sha256, true, &cfg, &client, &broker, &risk_policy, now)
        .await;
    assert!(
        matches!(res_short, Err(ApprovalError::StageARejected { ref code, .. }) if code == "REGIME_BEAR_INVERSE_ETF_ONLY"),
        "expected REGIME_BEAR_INVERSE_ETF_ONLY in live approval path, got: {res_short:?}"
    );

    // 4. Verified inverse ETF buy in BEAR_TREND under live approval path MUST succeed!
    let mut inv_buy = make_eq_buy("live-appr-inv", "SINV", "20", "50");
    inv_buy.order_class = Some(OrderClass::Bracket);
    inv_buy.time_in_force = Some("gtc".into());
    inv_buy.take_profit_price = Some(fd("56"));
    inv_buy.stop_loss_price = Some(fd("46"));
    let rec_inv = queue
        .enqueue("live-appr-agent", ExecutionEnv::Live, inv_buy, fd("50"), fd("1000"), vec![], "live inverse".into(), 600, now)
        .unwrap();
    let res_inv = queue
        .approve_and_execute(&rec_inv.intent_id, &rec_inv.intent_sha256, true, &cfg, &client, &broker, &risk_policy, now)
        .await;
    assert!(res_inv.is_ok(), "verified inverse ETF in live BEAR_TREND approval must succeed: {res_inv:?}");
}
