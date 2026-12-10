use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use quant_agent::deep_analysis_worker::{
    compute_prompt_sha256, process_analysis_task, run_deep_analysis_worker_loop, sha256_hex,
    DeepAnalysisWorkerConfig, DeterministicAnalysisExecutor, OpenAiAnalysisExecutor,
};
use quant_agent::quantvibe_client::{
    AnalysisCompleteRequest, AnalysisStreamChunkRequest, AnalysisTaskEnvelope, QuantVibeClient,
    QuantVibeClientError,
};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::watch;

#[derive(Default)]
struct MockPlatformState {
    queued_tasks: VecDeque<AnalysisTaskEnvelope>,
    poll_count: usize,
    stream_chunks: Vec<AnalysisStreamChunkRequest>,
    completions: Vec<AnalysisCompleteRequest>,
    last_auth_header: Option<String>,
}

async fn spawn_mock_platform_server(
    state: Arc<Mutex<MockPlatformState>>,
) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let Ok((stream, _)) = accept_res else { break; };
                    let io = TokioIo::new(stream);
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let st = Arc::clone(&st);
                            async move { handle_platform_req(req, st).await }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });

    (addr, shutdown_tx)
}

async fn handle_platform_req(
    req: Request<Incoming>,
    state: Arc<Mutex<MockPlatformState>>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let auth = req
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body_bytes = req
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();

    let mut guard = state.lock().unwrap();
    guard.last_auth_header = auth;

    if method == http::Method::GET && path.ends_with("/analysis-tasks/next") {
        guard.poll_count += 1;
        if let Some(task) = guard.queued_tasks.pop_front() {
            let body = serde_json::to_vec(&task).unwrap();
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap());
        }
        return Ok(Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Full::new(Bytes::new()))
            .unwrap());
    }

    if method == http::Method::POST && path.ends_with("/stream") {
        let chunk: AnalysisStreamChunkRequest = serde_json::from_slice(&body_bytes).unwrap();
        let len = chunk.delta.len();
        guard.stream_chunks.push(chunk);
        let resp = json!({
            "ok": true,
            "accepted_bytes": len,
            "total_bytes": len,
        });
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&resp).unwrap())))
            .unwrap());
    }

    if method == http::Method::POST && path.ends_with("/complete") {
        let comp: AnalysisCompleteRequest = serde_json::from_slice(&body_bytes).unwrap();
        let model_id = comp.model_id.clone();
        guard.completions.push(comp);
        let resp = json!({
            "job_id": "job_e2e_1",
            "cache_id": "dac_e2e_1",
            "canonical_model_id": model_id,
            "visibility": "shared_verified",
            "verification_status": "shared_verified",
            "grounding_passed": true,
            "grounding_score": 1.0,
            "max_rel_error_pct": 0.0,
            "sanity_score": 1.0,
            "corroboration_count": 1,
        });
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&resp).unwrap())))
            .unwrap());
    }

    Ok(Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(Full::new(Bytes::from_static(b"not found")))
        .unwrap())
}

#[derive(Default)]
struct MockLlmState {
    calls: usize,
    last_system_prompt: Option<String>,
    last_user_prompt: Option<String>,
    custom_markdown: Option<String>,
}

async fn spawn_mock_openai_server(
    state: Arc<Mutex<MockLlmState>>,
) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let Ok((stream, _)) = accept_res else { break; };
                    let io = TokioIo::new(stream);
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let st = Arc::clone(&st);
                            async move {
                                let body_bytes = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map(|c| c.to_bytes())
                                    .unwrap_or_default();
                                let req_json: Value =
                                    serde_json::from_slice(&body_bytes).unwrap_or_default();
                                let mut g = st.lock().unwrap();
                                g.calls += 1;
                                if let Some(msgs) = req_json.get("messages").and_then(Value::as_array) {
                                    g.last_system_prompt = msgs
                                        .first()
                                        .and_then(|m| m.get("content"))
                                        .and_then(Value::as_str)
                                        .map(str::to_owned);
                                    g.last_user_prompt = msgs
                                        .get(1)
                                        .and_then(|m| m.get("content"))
                                        .and_then(Value::as_str)
                                        .map(str::to_owned);
                                }
                                let md = g.custom_markdown.clone().unwrap_or_else(|| {
                                    "## AAPL Deep Stock Analysis\n\nTrading at $225.00 with VIX 16.50, AAPL maintains strong free cash flow, resilient services margins, and disciplined capital returns. Base fair value is $255.00 supported by primary SEC disclosures at https://www.sec.gov/edgar/browse/?CIK=0000320193.".to_owned()
                                });
                                let content = json!({
                                    "verdict": "BUY",
                                    "conviction": 82.0,
                                    "fair_value_low": 230.0,
                                    "fair_value_base": 255.0,
                                    "fair_value_high": 285.0,
                                    "thesis": "AAPL services compounding and ecosystem lock-in justify $255.00 base fair value.",
                                    "markdown_report": md,
                                    "cited_metrics": {
                                        "spot_price": 225.0,
                                        "vix": 16.5
                                    }
                                });
                                let out_tokens = ((md.chars().count() as f64) * 0.25).round() as u64;
                                let resp_json = json!({
                                    "id": "chatcmpl_e2e",
                                    "model": "gpt-4.1",
                                    "choices": [{
                                        "index": 0,
                                        "message": {
                                            "role": "assistant",
                                            "content": serde_json::to_string(&content).unwrap()
                                        },
                                        "finish_reason": "stop"
                                    }],
                                    "usage": {
                                        "prompt_tokens": 350,
                                        "completion_tokens": out_tokens
                                    }
                                });
                                Ok::<Response<Full<Bytes>>, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from(
                                            serde_json::to_vec(&resp_json).unwrap(),
                                        )))
                                        .unwrap(),
                                )
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });

    (addr, shutdown_tx)
}

fn make_signed_task(tamper_hash: bool) -> AnalysisTaskEnvelope {
    let prompt_version = "deep_stock_v1".to_owned();
    let system_prompt = "You are QuantVibe Federated Deep Stock Analyst.".to_owned();
    let evidence_pack_json = json!({
        "symbol": "AAPL",
        "spot_price": 225.0,
        "ground_truth": {
            "spot_price": 225.0,
            "vix": 16.5
        }
    })
    .to_string();
    let user_prompt = format!("Analyze AAPL with evidence: {evidence_pack_json}");
    let mut prompt_sha256 = compute_prompt_sha256(
        &prompt_version,
        &system_prompt,
        &user_prompt,
        &evidence_pack_json,
    );
    if tamper_hash {
        prompt_sha256 = "0".repeat(64);
    }
    let now = Utc::now();
    AnalysisTaskEnvelope {
        job_id: "daj_e2e_1".to_owned(),
        symbol: "AAPL".to_owned(),
        analysis_date_utc: now.format("%Y-%m-%d").to_string(),
        analysis_type: "deep_stock".to_owned(),
        prompt_version,
        system_prompt,
        user_prompt,
        evidence_pack_json,
        prompt_sha256,
        task_nonce: "abcdef0123456789abcdef0123456789".to_owned(),
        server_task_mac: "mac_verified_token".to_owned(),
        issued_at_utc: (now - ChronoDuration::seconds(1)).to_rfc3339(),
        expires_at_utc: (now + ChronoDuration::seconds(299)).to_rfc3339(),
    }
}

#[tokio::test]
async fn e2e_worker_long_poll_streams_chunks_and_completes_with_verified_trajectory() {
    let platform_state = Arc::new(Mutex::new(MockPlatformState::default()));
    let task = make_signed_task(false);
    platform_state
        .lock()
        .unwrap()
        .queued_tasks
        .push_back(task.clone());
    let (platform_addr, platform_shutdown) = spawn_mock_platform_server(Arc::clone(&platform_state)).await;

    let llm_state = Arc::new(Mutex::new(MockLlmState::default()));
    let (llm_addr, llm_shutdown) = spawn_mock_openai_server(Arc::clone(&llm_state)).await;

    let client = QuantVibeClient::new(
        format!("http://{platform_addr}"),
        Some("qv_agent_e2e_token_123456".to_owned()),
    )
    .unwrap();
    let executor = Arc::new(
        OpenAiAnalysisExecutor::new(
            format!("http://{llm_addr}"),
            "gpt-4.1",
            "local-test-key-not-a-real-secret",
        )
        .unwrap(),
    );

    let (worker_shutdown_tx, worker_shutdown_rx) = watch::channel(false);
    let worker_handle = tokio::spawn(run_deep_analysis_worker_loop(
        client,
        DeepAnalysisWorkerConfig {
            agent_id: "ag_personal_1".to_owned(),
            wait_secs: 1,
        },
        executor,
        worker_shutdown_rx,
    ));

    // Wait until completion arrives on mock platform server.
    for _ in 0..50 {
        if !platform_state.lock().unwrap().completions.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    let _ = worker_shutdown_tx.send(true);
    worker_handle.await.unwrap();
    let _ = platform_shutdown.send(true);
    let _ = llm_shutdown.send(true);

    // Assert LLM received verbatim immutable server prompts.
    {
        let lg = llm_state.lock().unwrap();
        assert_eq!(lg.calls, 1);
        assert_eq!(lg.last_system_prompt.as_deref(), Some(task.system_prompt.as_str()));
        assert_eq!(lg.last_user_prompt.as_deref(), Some(task.user_prompt.as_str()));
    }

    // Assert platform server received Bearer auth, streamed chunks, and verified completion trajectory.
    let pg = platform_state.lock().unwrap();
    assert_eq!(
        pg.last_auth_header.as_deref(),
        Some("Bearer qv_agent_e2e_token_123456")
    );
    assert!(!pg.stream_chunks.is_empty());
    assert_eq!(pg.stream_chunks[0].task_nonce, task.task_nonce);
    assert_eq!(pg.completions.len(), 1);

    let comp = &pg.completions[0];
    assert_eq!(comp.prompt_sha256, task.prompt_sha256);
    assert_eq!(comp.task_nonce, task.task_nonce);
    assert_eq!(comp.server_task_mac, task.server_task_mac);
    assert_eq!(comp.verdict, "BUY");
    assert_eq!(comp.fair_value_base, 255.0);
    assert_eq!(
        comp.trajectory.system_prompt_sha256,
        sha256_hex(&task.system_prompt)
    );
    assert_eq!(
        comp.trajectory.user_prompt_sha256,
        sha256_hex(&task.user_prompt)
    );
    assert_eq!(comp.trajectory.finish_reason, "stop");
    assert!(comp.trajectory.steps.len() >= 3);
    // Verify strictly monotonic step timestamps
    let mut prev = chrono::DateTime::parse_from_rfc3339(&comp.trajectory.started_at_utc).unwrap();
    for step in &comp.trajectory.steps {
        let ts = chrono::DateTime::parse_from_rfc3339(&step.timestamp_utc).unwrap();
        assert!(ts > prev, "step timestamps must be strictly monotonic");
        prev = ts;
    }
}

#[tokio::test]
async fn e2e_worker_rejects_tampered_prompt_sha256_before_calling_llm() {
    let platform_state = Arc::new(Mutex::new(MockPlatformState::default()));
    let (platform_addr, platform_shutdown) = spawn_mock_platform_server(Arc::clone(&platform_state)).await;
    let llm_state = Arc::new(Mutex::new(MockLlmState::default()));
    let (llm_addr, llm_shutdown) = spawn_mock_openai_server(Arc::clone(&llm_state)).await;

    let client = QuantVibeClient::new(
        format!("http://{platform_addr}"),
        Some("qv_agent_e2e_token_123456".to_owned()),
    )
    .unwrap();
    let executor = OpenAiAnalysisExecutor::new(
        format!("http://{llm_addr}"),
        "gpt-4.1",
        "local-test-key-not-a-real-secret",
    )
    .unwrap();

    let tampered_task = make_signed_task(true);
    let res = process_analysis_task(&client, "ag_personal_1", &tampered_task, &executor)
        .await
        .unwrap();
    assert!(res.is_none());
    assert_eq!(llm_state.lock().unwrap().calls, 0);
    assert!(platform_state.lock().unwrap().completions.is_empty());

    let _ = platform_shutdown.send(true);
    let _ = llm_shutdown.send(true);
}

#[tokio::test]
async fn e2e_worker_local_dlp_blocks_secret_leak_before_upload() {
    let platform_state = Arc::new(Mutex::new(MockPlatformState::default()));
    let (platform_addr, platform_shutdown) = spawn_mock_platform_server(Arc::clone(&platform_state)).await;
    let llm_state = Arc::new(Mutex::new(MockLlmState {
        custom_markdown: Some(
            "AAPL report accidentally echoed sk-proj-abcdefghijklmnopqrstuvwxyz1234567890"
                .to_owned(),
        ),
        ..Default::default()
    }));
    let (llm_addr, llm_shutdown) = spawn_mock_openai_server(Arc::clone(&llm_state)).await;

    let client = QuantVibeClient::new(
        format!("http://{platform_addr}"),
        Some("qv_agent_e2e_token_123456".to_owned()),
    )
    .unwrap();
    let executor = OpenAiAnalysisExecutor::new(
        format!("http://{llm_addr}"),
        "gpt-4.1",
        "local-test-key-not-a-real-secret",
    )
    .unwrap();

    let task = make_signed_task(false);
    let err = process_analysis_task(&client, "ag_personal_1", &task, &executor)
        .await
        .unwrap_err();
    let dlp_err = err.downcast_ref::<QuantVibeClientError>();
    assert!(
        matches!(dlp_err, Some(QuantVibeClientError::DlpBlocked(_))),
        "expected DlpBlocked, got: {err:?}"
    );
    assert!(platform_state.lock().unwrap().completions.is_empty());
    assert!(platform_state.lock().unwrap().stream_chunks.is_empty());

    let _ = platform_shutdown.send(true);
    let _ = llm_shutdown.send(true);
}

#[tokio::test]
async fn e2e_deterministic_executor_completes_grounded_task() {
    let platform_state = Arc::new(Mutex::new(MockPlatformState::default()));
    let (platform_addr, platform_shutdown) = spawn_mock_platform_server(Arc::clone(&platform_state)).await;
    let client = QuantVibeClient::new(
        format!("http://{platform_addr}"),
        Some("qv_agent_e2e_token_123456".to_owned()),
    )
    .unwrap();
    let executor = DeterministicAnalysisExecutor::default();
    let task = make_signed_task(false);

    let resp = process_analysis_task(&client, "ag_personal_1", &task, &executor)
        .await
        .unwrap()
        .expect("completion receipt");
    assert_eq!(resp.visibility, "shared_verified");
    assert_eq!(platform_state.lock().unwrap().completions.len(), 1);
    assert!(!platform_state.lock().unwrap().stream_chunks.is_empty());

    let _ = platform_shutdown.send(true);
}
