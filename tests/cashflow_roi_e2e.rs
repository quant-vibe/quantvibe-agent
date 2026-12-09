//! End-to-end multi-cycle verification that `quant-agent` computes cash-flow-adjusted
//! funded ROI (`investment_pnl_usd / cumulative_funded_usd`) and cash-flow-immune drawdown
//! across external wire-ins, normal equity purchases/sales, and external withdrawals.

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use quant_agent::adapters::{AdapterDecision, AdapterError, CycleContext, DecisionAdapter};
use quant_agent::broker::{
    AssetSpec, Broker, BrokerCapabilities, BrokerError, BrokerFill, LiveQuote, MarketClock,
    OpenOrder, OrderStatusSnapshot, OrderSubmission,
};
use quant_agent::config::{AgentConfig, BrokerKind, ExecutionEnv, UploadPolicy};
use quant_agent::decimal::{DecimalValue, FixedDecimal};
use quant_agent::engine::{run_once_cycle, CycleOptions};
use quant_agent::quantvibe_client::QuantVibeClient;
use quant_agent::risk::{
    AccountSnapshot, AssetType, OrderIntent, PositionSnapshot,
};
use quant_agent::wire::{AutoTradeRunAnalysisProto, TelemetrySnapshotRequest};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use tokio::net::TcpListener;

fn fd(s: &str) -> FixedDecimal {
    FixedDecimal::from_str_exact(s).unwrap()
}

fn dec_to_f64(dv: &DecimalValue) -> f64 {
    dv.to_fixed().unwrap().to_f64()
}

#[derive(Clone)]
struct ScriptedSnapshot {
    as_of_utc: String,
    equity_nav: FixedDecimal,
    cash: FixedDecimal,
    realized_pnl: FixedDecimal,
    unrealized_pnl: FixedDecimal,
    last_equity: FixedDecimal,
    positions: Vec<PositionSnapshot>,
}

struct ScriptedLiveBroker {
    current: Arc<Mutex<ScriptedSnapshot>>,
}

#[async_trait]
impl Broker for ScriptedLiveBroker {
    fn name(&self) -> &'static str {
        "scripted_live_alpaca"
    }

    fn is_live(&self) -> bool {
        true
    }

    fn capabilities(&self) -> BrokerCapabilities {
        BrokerCapabilities {
            supports_equities: true,
            supports_options: false,
            supports_short: false,
            supports_fractional: true,
            supports_extended_hours: true,
            supports_bracket_orders: true,
            supports_oco_orders: true,
            supports_replace: true,
            dotted_share_class_symbols: false,
            max_client_order_id_len: 48,
        }
    }

    async fn health_check(&self) -> Result<String, BrokerError> {
        Ok("ok".to_string())
    }

    async fn get_market_clock(&self) -> Result<MarketClock, BrokerError> {
        Ok(MarketClock {
            timestamp_utc: Utc::now().to_rfc3339(),
            is_open: true,
            next_open_utc: (Utc::now() + ChronoDuration::hours(24)).to_rfc3339(),
            next_close_utc: (Utc::now() + ChronoDuration::hours(3)).to_rfc3339(),
            session_phase: "regular".to_string(),
            can_trade_equities: true,
            can_trade_options: false,
            is_extended_hours: false,
            schedule_mode: "23_5".to_string(),
        })
    }

    async fn get_account_snapshot(&self) -> Result<AccountSnapshot, BrokerError> {
        let s = self.current.lock().unwrap().clone();
        // Deliberately mimic raw Alpaca broker math (`(equity - last_equity) / last_equity`)
        // which produces bogus +150.19% on deposit and fake +36.36% drawdown on withdrawal.
        let raw_roi_pct = if s.last_equity.is_positive() {
            s.equity_nav
                .checked_sub(s.last_equity)
                .and_then(|d| FixedDecimal::pct_points(d, s.last_equity))
                .unwrap_or(FixedDecimal::ZERO)
        } else {
            FixedDecimal::ZERO
        };
        let raw_drawdown_pct = if s.last_equity.is_positive() && s.equity_nav < s.last_equity {
            s.last_equity
                .checked_sub(s.equity_nav)
                .and_then(|loss| FixedDecimal::pct_points(loss, s.last_equity))
                .unwrap_or(FixedDecimal::ZERO)
        } else {
            FixedDecimal::ZERO
        };
        Ok(AccountSnapshot {
            as_of_utc: s.as_of_utc,
            equity_nav: s.equity_nav,
            cash: s.cash,
            buying_power: s.cash,
            realized_pnl: s.realized_pnl,
            unrealized_pnl: s.unrealized_pnl,
            roi_pct: raw_roi_pct,
            drawdown_pct: raw_drawdown_pct,
            positions: s.positions,
            account_status: "ACTIVE".to_string(),
            last_equity: s.last_equity,
            non_marginable_buying_power: Some(s.cash),
            ..Default::default()
        })
    }

    async fn list_open_orders(&self) -> Result<Vec<OpenOrder>, BrokerError> {
        Ok(Vec::new())
    }

    async fn cancel_order(&self, _broker_order_ref: &str) -> Result<(), BrokerError> {
        Ok(())
    }

    async fn get_order_status(
        &self,
        _broker_order_ref: &str,
    ) -> Result<OrderStatusSnapshot, BrokerError> {
        Err(BrokerError::HttpStatus {
            status: 404,
            body: "not found".to_string(),
        })
    }

    async fn get_asset_spec(&self, symbol: &str) -> Result<AssetSpec, BrokerError> {
        Ok(AssetSpec {
            symbol: symbol.to_string(),
            status: "active".to_string(),
            tradable: true,
            marginable: true,
            shortable: false,
            easy_to_borrow: true,
            fractionable: true,
            asset_class: "us_equity".to_string(),
            name: symbol.to_string(),
            overnight_tradable: true,
        })
    }

    async fn get_latest_quotes(
        &self,
        _symbols: &[String],
    ) -> Result<BTreeMap<String, LiveQuote>, BrokerError> {
        Ok(BTreeMap::new())
    }

    async fn list_recent_fills(
        &self,
        _agent_order_prefix: Option<&str>,
    ) -> Result<Vec<BrokerFill>, BrokerError> {
        Ok(Vec::new())
    }

    async fn submit_order(
        &self,
        _order: &OrderIntent,
        _spot_price: Option<FixedDecimal>,
    ) -> Result<OrderSubmission, BrokerError> {
        unreachable!("stand-pat test adapter never submits orders")
    }
}

struct StandPatAdapter {
    seen_accounts: Arc<Mutex<Vec<AccountSnapshot>>>,
}

#[async_trait]
impl DecisionAdapter for StandPatAdapter {
    fn name(&self) -> &'static str {
        "stand_pat_test_adapter"
    }

    async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
        self.seen_accounts.lock().unwrap().push(ctx.account.clone());
        Ok(AdapterDecision {
            ground_truth_snapshot_id: ctx.primary_ground_truth_snapshot_id(),
            cited_metrics: BTreeMap::new(),
            orders: Vec::new(),
            order_adjustments: Vec::new(),
            run_analysis: AutoTradeRunAnalysisProto::default(),
        })
    }
}

async fn spawn_telemetry_capture_server(
    captured_snaps: Arc<Mutex<Vec<TelemetrySnapshotRequest>>>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let snaps = Arc::clone(&captured_snaps);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let snaps = Arc::clone(&snaps);
                    async move {
                        let path = req.uri().path().to_string();
                        let body_bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(|b| b.to_bytes())
                            .unwrap_or_default();
                        let (status, payload): (u16, Value) =
                            if path.ends_with("/telemetry/snapshots") {
                                let parsed: TelemetrySnapshotRequest =
                                    serde_json::from_slice(&body_bytes)
                                        .expect("valid TelemetrySnapshotRequest JSON");
                                snaps.lock().unwrap().push(parsed);
                                (
                                    200,
                                    json!({
                                        "snapshot_id": "snap_ok",
                                        "agent_id": "ag_live-personal",
                                        "accounting_consistent": true,
                                        "accounting_discrepancy_usd": {"units": 0, "nanos": 0},
                                        "server_ingested_at_utc": Utc::now().to_rfc3339(),
                                    }),
                                )
                            } else if path.ends_with("/telemetry/runs") {
                                (
                                    200,
                                    json!({
                                        "run_id": "run_ok",
                                        "agent_id": "ag_live-personal",
                                        "grounding_passed": true,
                                        "grounding_score": 100.0,
                                        "max_rel_error_pct": 0.0,
                                        "server_ingested_at_utc": Utc::now().to_rfc3339(),
                                    }),
                                )
                            } else if path.ends_with("/telemetry/config") {
                                (200, json!({ "ok": true }))
                            } else if path.contains("/platform/quotes") {
                                (
                                    200,
                                    json!({
                                        "quotes": [
                                            {"symbol": "SPY", "price": 600.0, "change_pct": 0.1}
                                        ]
                                    }),
                                )
                            } else if path.contains("/platform/ground-truth") {
                                (
                                    200,
                                    json!({
                                        "snapshot_id": "gt_spy_1",
                                        "symbol": "SPY",
                                        "as_of_utc": Utc::now().to_rfc3339(),
                                        "spot_price": {"units": 600, "nanos": 0},
                                        "numeric_ground_truth": {"spot_price": 600.0}
                                    }),
                                )
                            } else {
                                (200, json!({}))
                            };
                        let resp = Response::builder()
                            .status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK))
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(payload.to_string())))
                            .unwrap();
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn e2e_live_deposit_position_sale_and_withdrawal_report_true_funded_roi() {
    let tmp = tempdir().unwrap();
    let captured_snaps = Arc::new(Mutex::new(Vec::<TelemetrySnapshotRequest>::new()));
    let platform_url = spawn_telemetry_capture_server(Arc::clone(&captured_snaps)).await;

    let mut config = AgentConfig {
        agent_id: "ag_live-personal".to_string(),
        execution_env: ExecutionEnv::Live,
        broker: Some(BrokerKind::Alpaca),
        symbols: vec!["SPY".to_string()],
        api_base_url: platform_url.clone(),
        upload_policy: UploadPolicy::LocalOnly,
        push_telemetry: true,
        manage_only_configured_symbols: true,
        approval_queue_path: Some(
            tmp.path()
                .join("approvals.json")
                .to_string_lossy()
                .to_string(),
        ),
        velocity_ledger_path: Some(
            tmp.path()
                .join("velocity_ledger.json")
                .to_string_lossy()
                .to_string(),
        ),
        ..AgentConfig::default()
    };
    config.starting_cash_usd = 10_000.0; // stale default registration value (must NOT pollute live ROI)

    let client =
        QuantVibeClient::new(&platform_url, Some("qv_agent_test_key".to_string())).unwrap();
    let seen_accounts = Arc::new(Mutex::new(Vec::<AccountSnapshot>::new()));
    let adapter = StandPatAdapter {
        seen_accounts: Arc::clone(&seen_accounts),
    };
    let opts = CycleOptions {
        dry_run: false,
        no_telemetry: false,
        allow_live: true,
    };

    let current = Arc::new(Mutex::new(ScriptedSnapshot {
        as_of_utc: "2026-12-07T08:09:35Z".to_string(),
        equity_nav: fd("2000.00"),
        cash: fd("2000.00"),
        realized_pnl: fd("0"),
        unrealized_pnl: fd("0"),
        last_equity: fd("2000.00"),
        positions: Vec::new(),
    }));
    let broker = ScriptedLiveBroker {
        current: Arc::clone(&current),
    };

    // Cycle 1: Initial live funding ($2,000.00)
    let c1 = run_once_cycle(&config, &client, &broker, &adapter, opts)
        .await
        .expect("cycle 1");
    assert!((c1.post_trade_snapshot.roi_pct.to_f64() - 0.0).abs() < 0.01);
    assert!((c1.post_trade_snapshot.drawdown_pct.to_f64() - 0.0).abs() < 0.01);

    // Cycle 2: Bought SPY position, Day 2 pre-deposit ($2,006.27 NAV, +$6.27 unrealized)
    *current.lock().unwrap() = ScriptedSnapshot {
        as_of_utc: "2026-12-08T06:48:00Z".to_string(),
        equity_nav: fd("2006.27"),
        cash: fd("1112.10"),
        realized_pnl: fd("0"),
        unrealized_pnl: fd("6.27"),
        last_equity: fd("2005.05"),
        positions: vec![PositionSnapshot {
            symbol: "SPY".to_string(),
            asset_type: AssetType::Equity,
            quantity: fd("1.5"),
            avg_cost: fd("591.9333"),
            mark_price: fd("596.1133"),
            market_value: fd("894.17"),
            unrealized_pnl: fd("6.27"),
            option_type: None,
            strike: None,
            expiration: None,
        }],
    };
    let c2 = run_once_cycle(&config, &client, &broker, &adapter, opts)
        .await
        .expect("cycle 2");
    assert!((c2.post_trade_snapshot.roi_pct.to_f64() - 0.3135).abs() < 0.02);

    // Cycle 3: +$3,000.00 external wire-in ($5,006.18 NAV; raw Alpaca last_equity=$2,005.05 -> raw ROI +149.68%!)
    *current.lock().unwrap() = ScriptedSnapshot {
        as_of_utc: "2026-12-08T07:07:00Z".to_string(),
        equity_nav: fd("5006.18"),
        cash: fd("4112.10"),
        realized_pnl: fd("0"),
        unrealized_pnl: fd("6.18"),
        last_equity: fd("2005.05"),
        positions: vec![PositionSnapshot {
            symbol: "SPY".to_string(),
            asset_type: AssetType::Equity,
            quantity: fd("1.5"),
            avg_cost: fd("591.9333"),
            mark_price: fd("596.0533"),
            market_value: fd("894.08"),
            unrealized_pnl: fd("6.18"),
            option_type: None,
            strike: None,
            expiration: None,
        }],
    };
    let c3 = run_once_cycle(&config, &client, &broker, &adapter, opts)
        .await
        .expect("cycle 3");
    assert!(
        (c3.post_trade_snapshot.roi_pct.to_f64() - 0.1236).abs() < 0.02,
        "wire-in must report +0.12% on $5k funded baseline, got {}",
        c3.post_trade_snapshot.roi_pct
    );

    // Cycle 4: Deploy cash into equities -> $5,014.46 NAV (+$14.46 investment gain on $5,000 funded = +0.29%)
    *current.lock().unwrap() = ScriptedSnapshot {
        as_of_utc: "2026-12-08T22:13:00Z".to_string(),
        equity_nav: fd("5014.46"),
        cash: fd("1625.98"),
        realized_pnl: fd("0"),
        unrealized_pnl: fd("14.49"),
        last_equity: fd("2005.05"),
        positions: vec![PositionSnapshot {
            symbol: "SPY".to_string(),
            asset_type: AssetType::Equity,
            quantity: fd("5.6"),
            avg_cost: fd("602.498"),
            mark_price: fd("605.0857"),
            market_value: fd("3388.48"),
            unrealized_pnl: fd("14.49"),
            option_type: None,
            strike: None,
            expiration: None,
        }],
    };
    let c4 = run_once_cycle(&config, &client, &broker, &adapter, opts)
        .await
        .expect("cycle 4");
    assert!(
        (c4.post_trade_snapshot.roi_pct.to_f64() - 0.2892).abs() < 0.02,
        "expected ~+0.29% ROI, got {}",
        c4.post_trade_snapshot.roi_pct
    );
    assert!(c4.post_trade_snapshot.drawdown_pct.to_f64() < 0.1);

    // Cycle 5: Rally to +$500 gain ($5,500 NAV), then Cycle 6 sells to 100% cash (even with broker realized_pnl=0)
    *current.lock().unwrap() = ScriptedSnapshot {
        as_of_utc: "2026-12-09T15:00:00Z".to_string(),
        equity_nav: fd("5500.00"),
        cash: fd("1625.98"),
        realized_pnl: fd("0"),
        unrealized_pnl: fd("500.03"),
        last_equity: fd("5014.46"),
        positions: vec![PositionSnapshot {
            symbol: "SPY".to_string(),
            asset_type: AssetType::Equity,
            quantity: fd("5.6"),
            avg_cost: fd("602.498"),
            mark_price: fd("691.789"),
            market_value: fd("3874.02"),
            unrealized_pnl: fd("500.03"),
            option_type: None,
            strike: None,
            expiration: None,
        }],
    };
    let c5 = run_once_cycle(&config, &client, &broker, &adapter, opts)
        .await
        .expect("cycle 5");
    assert!((c5.post_trade_snapshot.roi_pct.to_f64() - 10.0).abs() < 0.05);

    *current.lock().unwrap() = ScriptedSnapshot {
        as_of_utc: "2026-12-09T16:00:00Z".to_string(),
        equity_nav: fd("5500.00"),
        cash: fd("5500.00"),
        realized_pnl: fd("0"),
        unrealized_pnl: fd("0"),
        last_equity: fd("5014.46"),
        positions: Vec::new(),
    };
    let c6 = run_once_cycle(&config, &client, &broker, &adapter, opts)
        .await
        .expect("cycle 6");
    assert!(
        (c6.post_trade_snapshot.roi_pct.to_f64() - 10.0).abs() < 0.05,
        "selling winner to cash must preserve +10.00% ROI, got {}",
        c6.post_trade_snapshot.roi_pct
    );

    // Cycle 7: Wire $2,000 OUT ($5,500 -> $3,500; raw broker last_equity=$5,500 -> raw DD 36.36%!)
    *current.lock().unwrap() = ScriptedSnapshot {
        as_of_utc: "2026-12-10T15:00:00Z".to_string(),
        equity_nav: fd("3500.00"),
        cash: fd("3500.00"),
        realized_pnl: fd("0"),
        unrealized_pnl: fd("0"),
        last_equity: fd("5500.00"),
        positions: Vec::new(),
    };
    let c7 = run_once_cycle(&config, &client, &broker, &adapter, opts)
        .await
        .expect("cycle 7");
    assert!(
        (c7.post_trade_snapshot.roi_pct.to_f64() - 10.0).abs() < 0.05,
        "wiring $2k out must preserve +10.00% ROI on $5k cumulative funding, got {}",
        c7.post_trade_snapshot.roi_pct
    );
    assert!(
        c7.post_trade_snapshot.drawdown_pct.to_f64() < 0.1,
        "wiring $2k out must NEVER fabricate fake drawdown, got {}",
        c7.post_trade_snapshot.drawdown_pct
    );

    // Verify every captured HTTP telemetry snapshot payload
    let snaps = captured_snaps.lock().unwrap();
    assert_eq!(snaps.len(), 7);
    // Cycle 3 snapshot carries explicit net_cash_flow_usd = +$3,000.00 and ~+0.12% ROI (NEVER +150%!)
    let snap3_cf = snaps[2]
        .net_cash_flow_usd
        .as_ref()
        .map(dec_to_f64)
        .unwrap_or(0.0);
    assert!((snap3_cf - 3000.0).abs() < 0.02, "snap3_cf={snap3_cf}");
    assert!((dec_to_f64(&snaps[3].roi_pct) - 0.2892).abs() < 0.02);
    assert!(snaps[3].net_cash_flow_usd.is_none());
    // Cycle 6 (sold to cash) must have NO false cash flow
    assert!(snaps[5].net_cash_flow_usd.is_none());
    assert!((dec_to_f64(&snaps[5].roi_pct) - 10.0).abs() < 0.05);
    // Cycle 7 (withdrawal) carries explicit net_cash_flow_usd = -$2,000.00, +10.00% ROI, 0% drawdown
    let snap7_cf = snaps[6]
        .net_cash_flow_usd
        .as_ref()
        .map(dec_to_f64)
        .unwrap_or(0.0);
    assert!((snap7_cf - (-2000.0)).abs() < 0.02, "snap7_cf={snap7_cf}");
    assert!((dec_to_f64(&snaps[6].roi_pct) - 10.0).abs() < 0.05);
    assert!(dec_to_f64(&snaps[6].drawdown_pct) < 0.1);

    // Verify pre-trade `ctx.account` passed to the AI adapter & risk gates SURVIVES mid-cycle
    // `broker.get_account_snapshot()` mark-price refreshes without reverting to bogus raw ROI/DD!
    let seen = seen_accounts.lock().unwrap();
    assert_eq!(seen.len(), 7);
    // Cycle 3 (+$3,000 wire-in): adapter sees funded ROI ~+0.12% (NOT +149.68%) and adjusted last_equity=$5,005.05
    assert!(
        (seen[2].roi_pct.to_f64() - 0.1236).abs() < 0.02,
        "adapter must see funded ROI on deposit cycle, got {}",
        seen[2].roi_pct
    );
    assert!(
        (seen[2].last_equity.to_f64() - 5005.05).abs() < 0.05,
        "adapter/risk gate must see cash-flow-adjusted last_equity on deposit cycle, got {}",
        seen[2].last_equity
    );
    // Cycle 4 (same ET day after deposit): adapter STILL sees funded ROI ~+0.29% and adjusted last_equity=$5,005.05
    assert!(
        (seen[3].roi_pct.to_f64() - 0.2892).abs() < 0.02,
        "adapter must see funded ROI on post-deposit cycle, got {}",
        seen[3].roi_pct
    );
    assert!(
        (seen[3].last_equity.to_f64() - 5005.05).abs() < 0.05,
        "adapter/risk gate must retain adjusted last_equity across same-ET-day cycles, got {}",
        seen[3].last_equity
    );
    // Cycle 7 ($2,000 heuristically inferred withdrawal): adapter sees +10% funded ROI, while
    // `last_equity` stays fail-closed at $5,500 (never lowered without explicit broker transfer
    // confirmation, so unrecorded realized losses cannot disarm Stage A/B drawdown breakers).
    assert!(
        (seen[6].last_equity.to_f64() - 5500.0).abs() < 0.05,
        "unconfirmed heuristic withdrawal must not disarm drawdown safety by lowering last_equity, got {}",
        seen[6].last_equity
    );
    assert!(
        (seen[6].roi_pct.to_f64() - 10.0).abs() < 0.05,
        "adapter must see +10% funded ROI after withdrawal, got {}",
        seen[6].roi_pct
    );
}
