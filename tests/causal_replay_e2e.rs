use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use quant_agent::decimal::FixedDecimal;
use quant_agent::replay::{
    parse_replay_dates, run_replay, score_accepted_order_causally, CausalBar, ReplayAdapterKind,
    ReplayConfig, ReplayStatus,
};
use quant_agent::risk::{AssetType, OrderClass, OrderIntent, OrderSide, OrderType, PositionIntentKind};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::convert::Infallible;
use std::fs;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::net::TcpListener;

fn fd(s: &str) -> FixedDecimal {
    FixedDecimal::from_str_exact(s).unwrap()
}

fn proto_dv(val: f64) -> Value {
    let units = val.trunc() as i64;
    let nanos = ((val - units as f64) * 1_000_000_000.0).round() as i32;
    json!({ "units": units.to_string(), "nanos": nanos })
}

fn proto_bar(date: &str, open: f64, high: f64, low: f64, close: f64) -> Value {
    let parts: Vec<i64> = date.split('-').map(|p| p.parse().unwrap()).collect();
    json!({
        "sessionDate": { "year": parts[0], "month": parts[1], "day": parts[2] },
        "open": proto_dv(open),
        "high": proto_dv(high),
        "low": proto_dv(low),
        "close": proto_dv(close),
        "volume": proto_dv(1_500_000.0)
    })
}

fn extract_qparam(path_q: &str, key: &str) -> Option<String> {
    let query = path_q.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

#[derive(Clone)]
enum MarketCycleMode {
    Normal { as_of_override: Option<String>, available: bool },
    Http503,
    OmitAsOfDate,
}

#[derive(Clone)]
struct PlatformFixtureCfg {
    market_cycle_mode: MarketCycleMode,
    paginated_spy: bool,
    omit_psq_from_search: bool,
    delayed_tp_bars: bool,
}

impl Default for PlatformFixtureCfg {
    fn default() -> Self {
        Self {
            market_cycle_mode: MarketCycleMode::Normal { as_of_override: None, available: true },
            paginated_spy: true,
            omit_psq_from_search: false,
            delayed_tp_bars: false,
        }
    }
}

async fn spawn_http_platform_fixture(
    cfg: PlatformFixtureCfg,
    platform_hits: Arc<AtomicUsize>,
    seen_uris: Arc<Mutex<Vec<String>>>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            let hits = Arc::clone(&platform_hits);
            let uris = Arc::clone(&seen_uris);
            let fcfg = cfg.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    let uris = Arc::clone(&uris);
                    let fcfg = fcfg.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let path_q = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_default();
                        uris.lock().unwrap().push(path_q.clone());

                        let (status, body) = if path_q.starts_with("/api/v1/ohlcv/") {
                            let sym = path_q.trim_start_matches("/api/v1/ohlcv/").split('?').next().unwrap_or("SPY");
                            let before = extract_qparam(&path_q, "before").unwrap_or_default();
                            if sym == "SPY" && fcfg.paginated_spy && before == "2026-06-01" {
                                let bars = vec![
                                    proto_bar("2026-05-28", 98.0, 99.5, 97.5, 99.0),
                                    proto_bar("2026-05-29", 99.0, 100.5, 98.5, 99.5),
                                ];
                                (StatusCode::OK, json!({
                                    "hasMore": false,
                                    "series": { "symbol": "SPY", "bars": bars }
                                }))
                            } else {
                                let bars = if sym == "SH" || sym == "PSQ" {
                                    vec![
                                        proto_bar("2026-05-29", 39.5, 40.2, 39.0, 40.0),
                                        proto_bar("2026-06-01", 40.0, 40.5, 39.5, 40.0),
                                        proto_bar("2026-06-02", 40.0, 45.0, 39.8, 44.0),
                                        proto_bar("2026-06-03", 44.0, 46.0, 43.5, 45.0),
                                    ]
                                } else if fcfg.delayed_tp_bars {
                                    vec![
                                        proto_bar("2026-06-01", 99.5, 101.0, 99.0, 100.0),
                                        proto_bar("2026-06-02", 99.0, 102.0, 98.5, 101.0),
                                        proto_bar("2026-06-03", 101.0, 103.0, 100.0, 102.0),
                                        proto_bar("2026-06-04", 103.0, 112.0, 102.0, 110.0),
                                    ]
                                } else {
                                    vec![
                                        proto_bar("2026-06-01", 99.5, 101.0, 99.0, 100.0),
                                        proto_bar("2026-06-02", 99.0, 112.0, 98.5, 110.0),
                                        proto_bar("2026-06-03", 110.0, 115.0, 109.0, 114.0),
                                        // Adversarial future sentinel beyond scoring cutoff
                                        proto_bar("2099-01-01", 8888.0, 8888.0, 8888.0, 8888.0),
                                    ]
                                };
                                let has_more = sym == "SPY" && fcfg.paginated_spy && before != "2026-06-01";
                                (StatusCode::OK, json!({
                                    "hasMore": has_more,
                                    "series": { "symbol": sym, "bars": bars }
                                }))
                            }
                        } else if path_q.starts_with("/api/v1/symbols/search") {
                            let q = extract_qparam(&path_q, "q").unwrap_or_default().to_ascii_uppercase();
                            let results = match q.as_str() {
                                "SH" => vec![json!({
                                    "symbol": "SH", "company_name": "ProShares Short S&P500",
                                    "asset_class": "inverse_etf", "leverage_multiple": -1.0
                                })],
                                "PSQ" if fcfg.omit_psq_from_search => vec![],
                                "PSQ" => vec![json!({
                                    "symbol": "PSQ", "company_name": "ProShares Short QQQ",
                                    "asset_class": "inverse_etf", "leverage_multiple": -1.0
                                })],
                                _ => vec![json!({
                                    "symbol": q, "company_name": q,
                                    "asset_class": "etf", "leverage_multiple": Value::Null
                                })],
                            };
                            (StatusCode::OK, json!({ "query": q, "count": results.len(), "results": results }))
                        } else if path_q.starts_with("/api/v1/market-cycle") {
                            match &fcfg.market_cycle_mode {
                                MarketCycleMode::Http503 => (
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    json!({ "error": "market-cycle upstream offline" }),
                                ),
                                MarketCycleMode::OmitAsOfDate => (
                                    StatusCode::OK,
                                    json!({
                                        "available": true,
                                        "conclusion": { "phase": "BEAR_TREND", "bear_continuation_prob_pct": 62.0, "vix_ratio": 1.02 }
                                    }),
                                ),
                                MarketCycleMode::Normal { as_of_override, available } => {
                                    let as_of = as_of_override
                                        .clone()
                                        .unwrap_or_else(|| extract_qparam(&path_q, "as_of").unwrap_or_else(|| "2026-06-01".into()));
                                    (StatusCode::OK, json!({
                                        "available": *available,
                                        "as_of_date": as_of,
                                        "conclusion": { "phase": "BEAR_TREND", "bear_continuation_prob_pct": 62.0, "vix_ratio": 1.02 }
                                    }))
                                }
                            }
                        } else {
                            (StatusCode::NOT_FOUND, json!({}))
                        };
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .header("Content-Type", "application/json")
                                .body(Full::new(Bytes::from(body.to_string())))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });
    format!("http://{addr}")
}

fn eq_order(symbol: &str, side: &str, qty: f64, limit: f64, sl: f64, tp: f64) -> Value {
    json!({
        "symbol": symbol, "asset_type": "EQUITY", "side": side,
        "order_type": "LIMIT", "order_class": "bracket", "quantity": qty,
        "limit_price": limit, "stop_price": null, "take_profit_price": tp,
        "stop_loss_price": sl, "stop_loss_limit_price": null,
        "option_type": null, "strike": null, "expiration": null,
        "extended_hours": false, "time_in_force": "gtc",
        "rationale": "Grounded causal replay order."
    })
}

async fn spawn_loopback_openai_with_responses(
    responses: Vec<Value>,
    llm_hits: Arc<AtomicUsize>,
    seen_bodies: Arc<Mutex<Vec<String>>>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seq_resps = Arc::new(responses);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            let hits = Arc::clone(&llm_hits);
            let bodies = Arc::clone(&seen_bodies);
            let resps = Arc::clone(&seq_resps);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    let bodies = Arc::clone(&bodies);
                    let resps = Arc::clone(&resps);
                    async move {
                        let idx = hits.fetch_add(1, Ordering::SeqCst);
                        let raw = req.into_body().collect().await.unwrap().to_bytes();
                        bodies.lock().unwrap().push(String::from_utf8_lossy(&raw).into_owned());
                        let decision_json = resps.get(idx).unwrap_or_else(|| resps.last().unwrap());
                        let resp = json!({
                            "id": format!("chatcmpl-replay-{idx}"),
                            "object": "chat.completion",
                            "choices": [{
                                "index": 0,
                                "message": { "role": "assistant", "content": decision_json.to_string() },
                                "finish_reason": "stop"
                            }]
                        });
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("Content-Type", "application/json")
                                .body(Full::new(Bytes::from(resp.to_string())))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });
    format!("http://{addr}/v1")
}

fn default_spy_decision() -> Value {
    json!({
        "orders": [
            eq_order("SPY", "BUY", 100.0, 101.0, 94.0, 110.0),
            eq_order("SPY", "BUY", 350.0, 101.0, 94.0, 110.0)
        ],
        "order_adjustments": [],
        "cited_metrics": { "SPY.spot_price": 100.0 },
        "run_analysis": {
            "summary": "SPY closes 100.00 on 2026-06-01.",
            "regime": "bear_trend", "market_outlook": "selective",
            "reviewed_investments": [], "key_metrics": [], "thinking_process": []
        }
    })
}

fn write_strict_zero_long_candidate(dir: &TempDir) -> std::path::PathBuf {
    let cand_path = dir.path().join("candidate.md");
    fs::write(
        &cand_path,
        "---\nslug: cand-zero-long\nname: Candidate Zero Long\nsummary: Strict bear cap.\n\
         category: momentum_short_term\nversion: 1.0.0\nrecommended_adapter: openai_compatible\n\
         risk_profile:\n  allow_options: false\n  allow_short: true\n  max_single_position_pct: 0.20\n\
         \x20 max_options_allocation_pct: 0.0\n  max_orders_per_cycle: 4\n  allow_market_orders: false\n\
         \x20 allow_stop_market_orders: false\n  max_limit_collar_pct: 0.05\n\
         \x20 regime_policy:\n    enabled: true\n    bear_trend_max_net_long_fraction: 0.0\n\
         \x20   bear_continuation_min_prob_pct: 55.0\n---\n\n# Strict Candidate\n",
    )
    .unwrap();
    cand_path
}

#[tokio::test]
async fn replay_causal_truncation_pagination_and_ab_comparison_via_real_http() {
    let platform_hits = Arc::new(AtomicUsize::new(0));
    let seen_uris = Arc::new(Mutex::new(Vec::new()));
    let llm_hits = Arc::new(AtomicUsize::new(0));
    let seen_bodies = Arc::new(Mutex::new(Vec::new()));

    let api_base = spawn_http_platform_fixture(
        PlatformFixtureCfg::default(),
        Arc::clone(&platform_hits),
        Arc::clone(&seen_uris),
    )
    .await;
    let openai_base = spawn_loopback_openai_with_responses(
        vec![default_spy_decision()],
        Arc::clone(&llm_hits),
        Arc::clone(&seen_bodies),
    )
    .await;

    let tmp = TempDir::new().unwrap();
    let cand_path = write_strict_zero_long_candidate(&tmp);
    let secret = "sk-replay-test-0001";

    let report = run_replay(ReplayConfig {
        api_base_url: api_base,
        api_key: None,
        dates: parse_replay_dates("2026-06-01").unwrap(),
        symbols: vec!["SPY".into()],
        template_spec: cand_path.to_string_lossy().into_owned(),
        baseline_template_spec: Some("system-short-term-alpha".into()),
        adapter: ReplayAdapterKind::OpenAiCompatible,
        openai_base_url: Some(openai_base),
        model: Some("gpt-4.1".into()),
        horizon_days: 3,
        starting_cash_usd: fd("100000"),
        is_live: false,
        inverse_etfs: BTreeSet::new(),
        env_vars: vec![("OPENAI_API_KEY".into(), secret.into())],
    })
    .await
    .unwrap();
    assert_eq!(report.status, ReplayStatus::Completed);
    assert_eq!(report.llm_requests, 2);
    assert_eq!(llm_hits.load(Ordering::SeqCst), 2);
    assert!(platform_hits.load(Ordering::SeqCst) >= 4);

    // Backward pagination followed `hasMore: true` to `before=2026-06-01`, queried symbol metadata, and market-cycle
    let uris = seen_uris.lock().unwrap().clone();
    assert!(uris.iter().any(|u| u.starts_with("/api/v1/ohlcv/SPY") && u.contains("before=2026-06-24")));
    assert!(uris.iter().any(|u| u.starts_with("/api/v1/ohlcv/SPY") && u.contains("before=2026-06-01")));
    assert!(uris.iter().any(|u| u.starts_with("/api/v1/symbols/search?q=SPY")));
    assert!(uris.iter().any(|u| u == "/api/v1/market-cycle?as_of=2026-06-01"));

    // Runtime check: serialized report must never echo credential secrets
    let report_json = serde_json::to_string(&report).unwrap();
    assert!(!report_json.contains(secret));

    let llm_req_bodies = seen_bodies.lock().unwrap().clone();
    assert_eq!(llm_req_bodies.len(), 2);
    for raw in &llm_req_bodies {
        let req_v: Value = serde_json::from_str(raw).unwrap();
        let user_msg = req_v["messages"][1]["content"].as_str().unwrap();
        let start = user_msg.find("{\n  \"account\"").or_else(|| user_msg.find("{\"account\"")).unwrap();
        let ctx_v: Value = serde_json::from_str(&user_msg[start..]).unwrap();
        let card: Value = serde_json::from_str(
            ctx_v["ground_truth"]["SPY"]["decision_card_json"].as_str().unwrap(),
        )
        .unwrap();
        assert!(raw.contains("100.0"), "causal price 100.0 must be present");
        assert_eq!(card["bars_count"], 3, "backward-paginated 3 bars (05-28, 05-29, 06-01) must appear");
        assert!(card["metrics"]["return_1d_pct"].as_f64().is_some(), "return_1d_pct from paginated 05-29 close must appear");
        assert!(!raw.contains("8888"), "adversarial future bar must be truncated");
        assert!(!raw.contains("2099-01-01"), "future date must not leak into prompt");
        assert!(!raw.contains("2026-06-02"), "T+1 bar date must not leak into prompt");
    }

    let base = report.baseline.as_ref().unwrap();
    assert_eq!(base.proposed_orders, 2);
    assert_eq!(base.accepted_orders, 1);
    assert_eq!(base.rejected_orders, 1);
    assert_eq!(base.filled_trades, 1);
    assert_eq!(base.wins, 1);
    assert!((base.total_pnl_usd - 1100.0).abs() < 1e-4);

    let cand = report.candidate.as_ref().unwrap();
    assert_eq!(cand.accepted_orders, 0);
    assert!(cand.rejections_by_code.contains_key("REGIME_NET_LONG_CAP_EXCEEDED"));
    assert_eq!(cand.total_pnl_usd, 0.0);
}

#[tokio::test]
async fn replay_multiday_chronological_mtm_carries_positions_without_future_pnl_and_enforces_bp() {
    let platform_hits = Arc::new(AtomicUsize::new(0));
    let seen_uris = Arc::new(Mutex::new(Vec::new()));
    let llm_hits = Arc::new(AtomicUsize::new(0));
    let seen_bodies = Arc::new(Mutex::new(Vec::new()));

    let api_base = spawn_http_platform_fixture(
        PlatformFixtureCfg { paginated_spy: false, delayed_tp_bars: true, ..Default::default() },
        Arc::clone(&platform_hits),
        Arc::clone(&seen_uris),
    )
    .await;

    // Starting cash $15,000: Day 1 buys 100 SPY @ 99 ($9,900, TP 110 hit on 06-04),
    // leaving $5,100 free cash on Day 2 -> Day 2's $9,900 QQQ buy exceeds buying_power!
    let day1 = json!({
        "orders": [eq_order("SPY", "BUY", 100.0, 101.0, 94.0, 110.0)],
        "order_adjustments": [],
        "cited_metrics": { "SPY.spot_price": 100.0 },
        "run_analysis": { "summary": "Day 1 SPY", "regime": "bear_trend", "market_outlook": "selective",
            "reviewed_investments": [], "key_metrics": [], "thinking_process": [] }
    });
    let day2 = json!({
        "orders": [eq_order("QQQ", "BUY", 100.0, 102.0, 94.0, 110.0)],
        "order_adjustments": [],
        "cited_metrics": { "SPY.spot_price": 101.0, "QQQ.spot_price": 101.0 },
        "run_analysis": { "summary": "Day 2 QQQ over remaining BP", "regime": "bear_trend", "market_outlook": "selective",
            "reviewed_investments": [], "key_metrics": [], "thinking_process": [] }
    });
    let openai_base = spawn_loopback_openai_with_responses(
        vec![day1, day2],
        Arc::clone(&llm_hits),
        Arc::clone(&seen_bodies),
    )
    .await;

    let tmp = TempDir::new().unwrap();
    let tpl_path = tmp.path().join("mtm_tpl.md");
    fs::write(
        &tpl_path,
        "---\nslug: mtm-test\nname: MTM Test\nsummary: Chronological MTM.\n\
         category: momentum_short_term\nversion: 1.0.0\nrecommended_adapter: openai_compatible\n\
         risk_profile:\n  allow_options: false\n  allow_short: false\n  allow_margin: false\n\
         \x20 max_single_position_pct: 0.90\n  max_invested_capital_pct: 0.95\n  max_options_allocation_pct: 0.0\n\
         \x20 max_orders_per_cycle: 4\n  allow_market_orders: false\n  allow_stop_market_orders: false\n\
         \x20 max_limit_collar_pct: 0.05\n  regime_policy:\n    enabled: false\n---\n\n# MTM\n",
    )
    .unwrap();

    let report = run_replay(ReplayConfig {
        api_base_url: api_base,
        api_key: None,
        dates: parse_replay_dates("2026-06-01,2026-06-02").unwrap(),
        symbols: vec!["SPY".into(), "QQQ".into()],
        template_spec: tpl_path.to_string_lossy().into_owned(),
        baseline_template_spec: None,
        adapter: ReplayAdapterKind::OpenAiCompatible,
        openai_base_url: Some(openai_base),
        model: Some("gpt-4.1".into()),
        horizon_days: 3,
        starting_cash_usd: fd("15000"),
        is_live: false,
        inverse_etfs: BTreeSet::new(),
        env_vars: vec![("OPENAI_API_KEY".into(), "sk-mtm-0001".into())],
    })
    .await
    .unwrap();

    let cand = report.candidate.as_ref().unwrap();
    assert_eq!(cand.days.len(), 2);
    // Day 1 EOD: fill hasn't happened until 06-02 open -> equity stays 15,000 (no future PnL!)
    assert!((cand.days[0].ending_equity_usd - 15000.0).abs() < 1e-4);
    // Day 2 EOD (`06-02`): 100 SPY entered @ 99 (cash = 5,100), marked @ 101 -> equity = 15,200 (NO 06-04 TP 110!)
    assert!((cand.days[1].ending_equity_usd - 15200.0).abs() < 1e-4);
    // Day 2 order exceeding $5,100 remaining buying power is rejected!
    assert_eq!(cand.days[1].accepted_orders, 0);
    assert!(cand.days[1].rejected_orders >= 1);
    assert!(
        cand.days[1].rejections_by_code.contains_key("INSUFFICIENT_CASH")
            || cand.days[1].rejections_by_code.contains_key("INSUFFICIENT_BUYING_POWER"),
        "expected cash/buying-power exhaustion rejection on Day 2, got {:?}",
        cand.days[1].rejections_by_code
    );

    // Inspect Day 2 prompt payload to prove CycleContext carried real position & cash
    let bodies = seen_bodies.lock().unwrap().clone();
    assert_eq!(bodies.len(), 2);
    let req2: Value = serde_json::from_str(&bodies[1]).unwrap();
    let user_msg = req2["messages"][1]["content"].as_str().unwrap();
    let start = user_msg.find("{\n  \"account\"").or_else(|| user_msg.find("{\"account\"")).unwrap();
    let ctx2: Value = serde_json::from_str(&user_msg[start..]).unwrap();
    assert_eq!(ctx2["account"]["cash"], "5100");
    assert_eq!(ctx2["account"]["equity_nav"], "15200");
    assert_eq!(ctx2["account"]["last_equity"], "15000");
    assert_eq!(ctx2["account"]["positions"][0]["symbol"], "SPY");
    assert_eq!(ctx2["account"]["positions"][0]["quantity"], "100");
    assert!(!user_msg.contains("2026-06-04"), "future 06-04 exit bar must not leak into Day 2 prompt");

    // Final summary settles Day 1's 06-04 TP (+$1,100) cleanly
    assert!((cand.total_pnl_usd - 1100.0).abs() < 1e-4);
    assert!((cand.ending_equity_usd - 16100.0).abs() < 1e-4);
}

#[tokio::test]
async fn replay_market_cycle_fails_closed_on_503_unavailable_missing_or_future_and_accepts_rfc3339() {
    let tmp = TempDir::new().unwrap();
    let cand_path = write_strict_zero_long_candidate(&tmp);

    for bad_mode in [
        MarketCycleMode::Http503,
        MarketCycleMode::OmitAsOfDate,
        MarketCycleMode::Normal { as_of_override: None, available: false },
        MarketCycleMode::Normal { as_of_override: Some("2026-06-02".into()), available: true },
    ] {
        let hits = Arc::new(AtomicUsize::new(0));
        let uris = Arc::new(Mutex::new(Vec::new()));
        let api_base = spawn_http_platform_fixture(
            PlatformFixtureCfg { market_cycle_mode: bad_mode, paginated_spy: false, ..Default::default() },
            hits,
            uris,
        )
        .await;
        let res = run_replay(ReplayConfig {
            api_base_url: api_base,
            api_key: None,
            dates: parse_replay_dates("2026-06-01").unwrap(),
            symbols: vec!["SPY".into()],
            template_spec: cand_path.to_string_lossy().into_owned(),
            baseline_template_spec: None,
            adapter: ReplayAdapterKind::Deterministic,
            openai_base_url: None,
            model: None,
            horizon_days: 3,
            starting_cash_usd: fd("100000"),
            is_live: false,
            inverse_etfs: BTreeSet::new(),
            env_vars: Vec::new(),
        })
        .await;
        assert!(res.is_err(), "expected fail-closed error on bad market-cycle response");
    }

    // RFC3339 timestamp on Day T (`2026-06-01T20:00:00Z`) must pass `[..10]` date check!
    let hits = Arc::new(AtomicUsize::new(0));
    let uris = Arc::new(Mutex::new(Vec::new()));
    let api_base = spawn_http_platform_fixture(
        PlatformFixtureCfg {
            market_cycle_mode: MarketCycleMode::Normal {
                as_of_override: Some("2026-06-01T20:00:00Z".into()),
                available: true,
            },
            paginated_spy: false,
            ..Default::default()
        },
        hits,
        uris,
    )
    .await;
    let ok_rep = run_replay(ReplayConfig {
        api_base_url: api_base,
        api_key: None,
        dates: parse_replay_dates("2026-06-01").unwrap(),
        symbols: vec!["SPY".into()],
        template_spec: cand_path.to_string_lossy().into_owned(),
        baseline_template_spec: None,
        adapter: ReplayAdapterKind::Deterministic,
        openai_base_url: None,
        model: None,
        horizon_days: 3,
        starting_cash_usd: fd("100000"),
        is_live: false,
        inverse_etfs: BTreeSet::new(),
        env_vars: Vec::new(),
    })
    .await
    .unwrap();
    assert_eq!(ok_rep.status, ReplayStatus::Completed);
    assert_eq!(ok_rep.llm_requests, 1);
}

#[tokio::test]
async fn replay_live_bear_trend_inverse_etf_only_uses_symbols_search_and_override() {
    let platform_hits = Arc::new(AtomicUsize::new(0));
    let seen_uris = Arc::new(Mutex::new(Vec::new()));
    let llm_hits = Arc::new(AtomicUsize::new(0));
    let seen_bodies = Arc::new(Mutex::new(Vec::new()));

    let api_base = spawn_http_platform_fixture(
        PlatformFixtureCfg { paginated_spy: false, omit_psq_from_search: true, ..Default::default() },
        Arc::clone(&platform_hits),
        Arc::clone(&seen_uris),
    )
    .await;
    let resp = json!({
        "orders": [
            eq_order("SPY", "SELL", 50.0, 99.0, 105.0, 90.0),
            eq_order("SH", "BUY", 100.0, 41.0, 37.0, 44.0),
            eq_order("PSQ", "BUY", 100.0, 41.0, 37.0, 44.0)
        ],
        "order_adjustments": [],
        "cited_metrics": { "SPY.spot_price": 100.0, "SH.spot_price": 40.0, "PSQ.spot_price": 40.0 },
        "run_analysis": { "summary": "Bear inverse test.", "regime": "bear_trend", "market_outlook": "defensive",
            "reviewed_investments": [], "key_metrics": [], "thinking_process": [] }
    });
    let openai_base = spawn_loopback_openai_with_responses(
        vec![resp],
        Arc::clone(&llm_hits),
        Arc::clone(&seen_bodies),
    )
    .await;

    let report = run_replay(ReplayConfig {
        api_base_url: api_base,
        api_key: None,
        dates: parse_replay_dates("2026-06-01").unwrap(),
        symbols: vec!["SPY".into(), "SH".into(), "PSQ".into()],
        template_spec: "system-short-term-alpha".into(),
        baseline_template_spec: None,
        adapter: ReplayAdapterKind::OpenAiCompatible,
        openai_base_url: Some(openai_base),
        model: Some("gpt-4.1".into()),
        horizon_days: 3,
        starting_cash_usd: fd("100000"),
        is_live: true,
        inverse_etfs: ["PSQ".to_string()].into_iter().collect(),
        env_vars: vec![("OPENAI_API_KEY".into(), "sk-bear-test".into())],
    })
    .await
    .unwrap();

    let cand = report.candidate.as_ref().unwrap();
    // Direct SHORT SPY is rejected by live BEAR_TREND InverseEtfOnly!
    assert_eq!(cand.rejections_by_code.get("REGIME_BEAR_INVERSE_ETF_ONLY").copied(), Some(1));
    // SH (from /api/v1/symbols/search asset_class="inverse_etf") and PSQ (from --inverse-etfs override) pass!
    assert_eq!(cand.accepted_orders, 2);
    assert_eq!(cand.filled_trades, 2);
}

#[cfg(unix)]
#[tokio::test]
async fn replay_codex_adapter_strips_mcp_and_quantvibe_env_and_forwards_openai_base_url() {
    use std::os::unix::fs::PermissionsExt;

    let platform_hits = Arc::new(AtomicUsize::new(0));
    let seen_uris = Arc::new(Mutex::new(Vec::new()));
    let api_base = spawn_http_platform_fixture(
        PlatformFixtureCfg { paginated_spy: false, ..Default::default() },
        Arc::clone(&platform_hits),
        Arc::clone(&seen_uris),
    )
    .await;

    let tmp = TempDir::new().unwrap();
    let capture_path = tmp.path().join("codex_capture.txt");
    let fake_codex = tmp.path().join("fake_codex.sh");
    let decision = json!({
        "orders": [],
        "order_adjustments": [],
        "cited_metrics": { "SPY.spot_price": 100.0 },
        "run_analysis": { "summary": "Codex stand pat.", "regime": "bear_trend", "market_outlook": "neutral",
            "reviewed_investments": [], "key_metrics": [], "thinking_process": [] }
    });
    let script = format!(
        "#!/bin/sh\n{{\n  echo \"ARGS:$*\"\n  echo \"OPENAI_BASE_URL=${{OPENAI_BASE_URL:-}}\"\n  echo \"OPENAI_API_KEY=${{OPENAI_API_KEY:-}}\"\n  echo \"QUANTVIBE_API_BASE_URL=${{QUANTVIBE_API_BASE_URL:-}}\"\n  echo \"QUANTVIBE_MCP_BASE_URL=${{QUANTVIBE_MCP_BASE_URL:-}}\"\n  echo \"QUANTVIBE_API_KEY=${{QUANTVIBE_API_KEY:-}}\"\n}} > \"{}\"\ncat >/dev/null\nprintf '%s\\n' '{}'\n",
        capture_path.display(),
        decision
    );
    fs::write(&fake_codex, script).unwrap();
    fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();

    let report = run_replay(ReplayConfig {
        api_base_url: api_base,
        api_key: Some("qv_poison_should_not_reach_codex".into()),
        dates: parse_replay_dates("2026-06-01").unwrap(),
        symbols: vec!["SPY".into()],
        template_spec: "system-short-term-alpha".into(),
        baseline_template_spec: None,
        adapter: ReplayAdapterKind::Codex,
        openai_base_url: Some("http://127.0.0.1:19991/v1".into()),
        model: Some("gpt-5-codex".into()),
        horizon_days: 3,
        starting_cash_usd: fd("100000"),
        is_live: false,
        inverse_etfs: BTreeSet::new(),
        env_vars: vec![
            ("PATH".into(), std::env::var("PATH").unwrap_or_default()),
            ("HOME".into(), tmp.path().to_string_lossy().into_owned()),
            ("CODEX_BIN".into(), fake_codex.to_string_lossy().into_owned()),
            ("OPENAI_API_KEY".into(), "sk-codex-env-only".into()),
            ("QUANTVIBE_API_BASE_URL".into(), "http://127.0.0.1:18888".into()),
            ("QUANTVIBE_MCP_BASE_URL".into(), "http://127.0.0.1:18889".into()),
            ("QUANTVIBE_API_KEY".into(), "qv_poison_key".into()),
        ],
    })
    .await
    .unwrap();

    assert_eq!(report.status, ReplayStatus::Completed);
    assert_eq!(report.llm_requests, 1);
    let captured = fs::read_to_string(&capture_path).unwrap();
    assert!(!captured.contains("mcp_servers.quantvibe"), "Codex replay must omit MCP config: {captured}");
    assert!(captured.contains("OPENAI_BASE_URL=http://127.0.0.1:19991/v1"), "missing OPENAI_BASE_URL: {captured}");
    assert!(captured.contains("OPENAI_API_KEY=sk-codex-env-only"), "missing OPENAI_API_KEY: {captured}");
    assert!(captured.contains("QUANTVIBE_API_BASE_URL=\n"), "QUANTVIBE_API_BASE_URL leaked: {captured}");
    assert!(captured.contains("QUANTVIBE_MCP_BASE_URL=\n"), "QUANTVIBE_MCP_BASE_URL leaked: {captured}");
    assert!(captured.contains("QUANTVIBE_API_KEY=\n"), "QUANTVIBE_API_KEY leaked: {captured}");
}

#[test]
fn replay_date_range_expansion_and_codex_auth_json_symlink_rejection() {
    let range = parse_replay_dates("2026-06-05..2026-06-08").unwrap();
    assert_eq!(range, vec!["2026-06-05", "2026-06-08"]);
    assert!(parse_replay_dates("2026-06-10..2026-06-01").is_err());

    let tmp = TempDir::new().unwrap();
    let codex_dir = tmp.path().join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    let auth_path = codex_dir.join("auth.json");

    #[cfg(unix)]
    {
        let target = tmp.path().join("outside_secret.json");
        fs::write(&target, r#"{"OPENAI_API_KEY":"sk-outside"}"#).unwrap();
        std::os::unix::fs::symlink(&target, &auth_path).unwrap();
        let env_sym = vec![("HOME".into(), tmp.path().to_string_lossy().into_owned())];
        assert!(quant_agent::replay::check_replay_credentials(ReplayAdapterKind::Codex, &env_sym).is_some());
        fs::remove_file(&auth_path).unwrap();
    }

    fs::write(&auth_path, r#"{"OPENAI_API_KEY":"sk-regular-oauth"}"#).unwrap();
    let env_reg = vec![("HOME".into(), tmp.path().to_string_lossy().into_owned())];
    assert_eq!(quant_agent::replay::check_replay_credentials(ReplayAdapterKind::Codex, &env_reg), None);
}

#[tokio::test]
async fn replay_missing_credentials_returns_needs_key_with_zero_network_calls() {
    let platform_hits = Arc::new(AtomicUsize::new(0));
    let seen_uris = Arc::new(Mutex::new(Vec::new()));
    let llm_hits = Arc::new(AtomicUsize::new(0));
    let seen_bodies = Arc::new(Mutex::new(Vec::new()));

    let api_base = spawn_http_platform_fixture(
        PlatformFixtureCfg::default(),
        Arc::clone(&platform_hits),
        Arc::clone(&seen_uris),
    )
    .await;
    let openai_base = spawn_loopback_openai_with_responses(
        vec![default_spy_decision()],
        Arc::clone(&llm_hits),
        Arc::clone(&seen_bodies),
    )
    .await;
    let empty_home = TempDir::new().unwrap();

    for adapter in [ReplayAdapterKind::OpenAiCompatible, ReplayAdapterKind::Codex] {
        let report = run_replay(ReplayConfig {
            api_base_url: api_base.clone(),
            api_key: None,
            dates: parse_replay_dates("2026-06-01").unwrap(),
            symbols: vec!["SPY".into()],
            template_spec: "system-short-term-alpha".into(),
            baseline_template_spec: None,
            adapter,
            openai_base_url: Some(openai_base.clone()),
            model: Some("gpt-4.1".into()),
            horizon_days: 5,
            starting_cash_usd: fd("100000"),
            is_live: false,
            inverse_etfs: BTreeSet::new(),
            env_vars: vec![("HOME".into(), empty_home.path().to_string_lossy().into_owned())],
        })
        .await
        .unwrap();
        assert_eq!(report.status, ReplayStatus::NeedsKey);
        assert_eq!(report.platform_requests, 0);
        assert_eq!(report.llm_requests, 0);
    }
    assert_eq!(platform_hits.load(Ordering::SeqCst), 0);
    assert_eq!(llm_hits.load(Ordering::SeqCst), 0);
}

#[test]
fn replay_causal_t_plus_1_open_fill_limit_miss_stop_tp_and_option_unscored() {
    let bars = vec![
        CausalBar { date: "2026-06-01".into(), open: 100.0, high: 101.0, low: 99.0, close: 100.0, volume: None },
        CausalBar { date: "2026-06-02".into(), open: 102.0, high: 104.0, low: 98.0, close: 103.0, volume: None },
        CausalBar { date: "2026-06-03".into(), open: 103.0, high: 112.0, low: 101.0, close: 111.0, volume: None },
    ];
    let buy_order = |limit: &str, sl: &str, tp: &str| OrderIntent {
        client_order_id: "o1".into(), symbol: "SPY".into(), asset_type: AssetType::Equity,
        side: OrderSide::Buy, order_type: OrderType::Limit, quantity: fd("10"),
        limit_price: Some(fd(limit)), stop_price: None, option_type: None, strike: None,
        expiration: None, position_intent: Some(PositionIntentKind::BuyToOpen), extended_hours: false,
        time_in_force: Some("gtc".into()), order_class: Some(OrderClass::Bracket),
        take_profit_price: Some(fd(tp)), stop_loss_price: Some(fd(sl)),
        stop_loss_limit_price: None, rationale: "test".into(),
    };

    let miss = score_accepted_order_causally(&buy_order("101.0", "95.0", "110.0"), "2026-06-01", &bars, 5);
    assert_eq!(miss.status, "limit_miss");
    assert_eq!(miss.pnl_usd, 0.0);

    let tp_win = score_accepted_order_causally(&buy_order("102.5", "95.0", "110.0"), "2026-06-01", &bars, 5);
    assert_eq!(tp_win.status, "take_profit");
    assert_eq!(tp_win.entry_price, Some(102.0));
    assert_eq!(tp_win.exit_price, Some(110.0));
    assert_eq!(tp_win.pnl_usd, 80.0);

    let sl_first = score_accepted_order_causally(&buy_order("103.0", "99.0", "103.5"), "2026-06-01", &bars, 5);
    assert_eq!(sl_first.status, "stop_loss");
    assert_eq!(sl_first.exit_price, Some(99.0));
    assert_eq!(sl_first.pnl_usd, -30.0);

    let h_close = score_accepted_order_causally(&buy_order("103.0", "90.0", "125.0"), "2026-06-01", &bars, 2);
    assert_eq!(h_close.status, "horizon_close");
    assert_eq!(h_close.exit_date.as_deref(), Some("2026-06-03"));
    assert_eq!(h_close.exit_price, Some(111.0));
    assert_eq!(h_close.pnl_usd, 90.0);

    let mut opt = buy_order("2.50", "1.50", "4.00");
    opt.asset_type = AssetType::Option;
    let opt_out = score_accepted_order_causally(&opt, "2026-06-01", &bars, 5);
    assert_eq!(opt_out.status, "option_unscored");
    assert_eq!(opt_out.pnl_usd, 0.0);
}

#[test]
fn replay_cli_exits_cleanly_on_needs_key_and_writes_out_file() {
    let tmp = TempDir::new().unwrap();
    let out_file = tmp.path().join("replay_out.json");
    let bin = env!("CARGO_BIN_EXE_quant-agent");
    let output = Command::new(bin)
        .env_remove("OPENAI_API_KEY")
        .env("HOME", tmp.path())
        .args([
            "replay", "--api-base", "http://127.0.0.1:19999", "--dates", "2026-06-01",
            "--symbols", "SPY", "--template", "system-short-term-alpha",
            "--adapter", "openai", "--out", out_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    let written: Value = serde_json::from_str(&fs::read_to_string(&out_file).unwrap()).unwrap();
    assert_eq!(written["status"], "needs_key");
    assert_eq!(written["platform_requests"], 0);
    assert_eq!(written["llm_requests"], 0);
}

#[ignore = "Requires live QUANT_REPLAY_LIVE=1, --api-base, and real LLM key"]
#[tokio::test]
async fn replay_live_smoke_entrypoint() {
    if std::env::var("QUANT_REPLAY_LIVE").as_deref() != Ok("1") { return; }
    let api_base = std::env::var("QUANTVIBE_API_BASE_URL").expect("QUANTVIBE_API_BASE_URL");
    let report = run_replay(ReplayConfig {
        api_base_url: api_base,
        api_key: std::env::var("QUANTVIBE_API_KEY").ok(),
        dates: parse_replay_dates("2026-06-01").unwrap(),
        symbols: vec!["SPY".into()],
        template_spec: "system-short-term-alpha".into(),
        baseline_template_spec: None,
        adapter: ReplayAdapterKind::OpenAiCompatible,
        openai_base_url: std::env::var("OPENAI_BASE_URL").ok(),
        model: std::env::var("OPENAI_MODEL").ok(),
        horizon_days: 5,
        starting_cash_usd: fd("100000"),
        is_live: false,
        inverse_etfs: BTreeSet::new(),
        env_vars: std::env::vars().collect(),
    })
    .await
    .unwrap();
    assert!(matches!(report.status, ReplayStatus::Completed | ReplayStatus::NeedsKey));
}
