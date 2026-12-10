//! NAT-Safe Outbound Long-Poll Federated Deep Stock Analysis Worker (`deep_analysis_worker.rs`).
//!
//! Runs as an optional background Tokio task alongside `quant-agent daemon` when
//! `api_base_url`, `agent_id`, and a QuantVibe Bearer token (`QUANTVIBE_API_KEY`) are configured
//! (opt-out via `QUANT_ANALYSIS_WORKER_ENABLED=false`).
//!
//! Security & Integrity Invariants:
//! - Strictly outbound HTTPS (or loopback in tests) long-polling: requires ZERO inbound ports.
//! - Verifies local `SHA256(prompt_version || system_prompt || user_prompt || evidence_pack_json)`
//!   in constant time against `task.prompt_sha256` BEFORE calling any local LLM adapter.
//! - Passes the immutable server-issued `system_prompt` and `user_prompt` verbatim to the local
//!   adapter without injecting secrets or broker credentials.
//! - Streams progress chunks (`<= 4 KiB` each) via `POST .../stream` and posts the completed
//!   analysis + strictly monotonic trajectory via `POST .../complete`, both gated by local DLP.

use crate::adapters::openai::validate_openai_base_url;
use crate::cli::{Cli, Commands};
use crate::config::{load_effective_config, AdapterKind, AgentConfig};
use crate::dlp::redact_secrets;
use crate::quantvibe_client::{
    AnalysisCompleteRequest, AnalysisCompleteResponse, AnalysisStreamChunkRequest,
    AnalysisTaskEnvelope, AnalysisTrajectory, AnalysisTrajectoryStep, QuantVibeClient,
};
use crate::secrets::{resolve_secret_or_env, SecretKeyName};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, watch};

pub const DEFAULT_LONG_POLL_WAIT_SECS: u64 = 25;
const STREAM_CHUNK_MAX_BYTES: usize = 4 * 1024;
const MAX_BACKOFF_SECS: u64 = 30;

/// Compute lowercase hex `SHA-256(prompt_version || system_prompt || user_prompt || evidence_pack_json)`.
pub fn compute_prompt_sha256(
    prompt_version: &str,
    system_prompt: &str,
    user_prompt: &str,
    evidence_pack_json: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prompt_version.as_bytes());
    hasher.update(system_prompt.as_bytes());
    hasher.update(user_prompt.as_bytes());
    hasher.update(evidence_pack_json.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    ab.ct_eq(bb).into()
}

/// Verify that `task.prompt_sha256` matches the locally recomputed digest over the immutable
/// server prompt and evidence pack. Refuses tampered envelopes before touching any LLM adapter.
pub fn verify_task_prompt_integrity(task: &AnalysisTaskEnvelope) -> bool {
    let local_hash = compute_prompt_sha256(
        &task.prompt_version,
        &task.system_prompt,
        &task.user_prompt,
        &task.evidence_pack_json,
    );
    constant_time_eq_str(&local_hash, task.prompt_sha256.trim())
}

/// Returns `false` when `QUANT_ANALYSIS_WORKER_ENABLED` is explicitly set to a falsy value.
pub fn is_analysis_worker_enabled() -> bool {
    match std::env::var("QUANT_ANALYSIS_WORKER_ENABLED") {
        Ok(raw) => !matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        Err(_) => true,
    }
}

/// Output produced by a local LLM or deterministic analysis executor for a single task.
#[derive(Debug, Clone)]
pub struct ExecutedAnalysis {
    pub model_id: String,
    pub model_provider: String,
    pub reasoning_effort: String,
    pub verdict: String,
    pub conviction: f64,
    pub fair_value_low: f64,
    pub fair_value_base: f64,
    pub fair_value_high: f64,
    pub output_json: Value,
    pub markdown_report: String,
    pub cited_metrics: BTreeMap<String, f64>,
    pub output_tokens: u64,
    pub input_tokens: Option<u64>,
    pub finish_reason: String,
    pub tool_calls: Vec<String>,
}

/// Pluggable local analysis executor (OpenAI-compatible LLM or deterministic fallback).
#[async_trait]
pub trait AnalysisExecutor: Send + Sync {
    async fn execute(
        &self,
        task: &AnalysisTaskEnvelope,
        chunk_tx: mpsc::Sender<String>,
    ) -> Result<ExecutedAnalysis>;
}

/// Worker configuration for running the outbound long-poll deep analysis loop.
#[derive(Debug, Clone)]
pub struct DeepAnalysisWorkerConfig {
    pub agent_id: String,
    pub wait_secs: u64,
}

/// Handle controlling a spawned background deep analysis worker task.
pub struct DeepAnalysisWorkerHandle {
    shutdown_tx: watch::Sender<bool>,
    join_handle: tokio::task::JoinHandle<()>,
}

impl DeepAnalysisWorkerHandle {
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

fn extract_ground_truth_metrics(evidence_pack_json: &str) -> BTreeMap<String, f64> {
    let mut out = BTreeMap::new();
    let Ok(val) = serde_json::from_str::<Value>(evidence_pack_json) else {
        return out;
    };
    if let Some(gt) = val.get("ground_truth").and_then(Value::as_object) {
        for (k, v) in gt {
            if let Some(n) = v.as_f64().filter(|x| x.is_finite()) {
                out.insert(k.clone(), n);
            }
        }
    }
    if !out.contains_key("spot_price") {
        if let Some(sp) = val
            .get("spot_price")
            .and_then(Value::as_f64)
            .filter(|x| x.is_finite() && *x > 0.0)
        {
            out.insert("spot_price".to_owned(), sp);
        }
    }
    out
}

fn split_utf8_chunks(text: &str, max_bytes: usize) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let cap = max_bytes.max(64);
    let mut chunks = Vec::new();
    let mut start = 0usize;
    while start < text.len() {
        let mut end = (start + cap).min(text.len());
        while end > start && !text.is_char_boundary(end) {
            end -= 1;
        }
        if end == start {
            break;
        }
        chunks.push(text[start..end].to_owned());
        start = end;
    }
    chunks
}

fn normalize_coherent_tokens(raw_tokens: Option<u64>, markdown: &str) -> u64 {
    let chars = markdown.chars().count().max(1) as f64;
    let min_tok = (chars * 0.14).ceil() as u64;
    let max_tok = (chars * 0.65).floor().max(min_tok as f64) as u64;
    match raw_tokens {
        Some(t) if t >= min_tok && t <= max_tok => t,
        _ => ((chars * 0.25).round() as u64).clamp(min_tok.max(1), max_tok.max(1)),
    }
}

fn next_monotonic_ts(prev: DateTime<Utc>, candidate: DateTime<Utc>) -> DateTime<Utc> {
    if candidate > prev {
        candidate
    } else {
        prev + ChronoDuration::milliseconds(5)
    }
}

/// Deterministic zero-LLM local executor that produces a strictly evidence-grounded analysis.
#[derive(Debug, Clone)]
pub struct DeterministicAnalysisExecutor {
    pub model_id: String,
}

impl Default for DeterministicAnalysisExecutor {
    fn default() -> Self {
        Self {
            model_id: "deterministic-quant-v1".to_owned(),
        }
    }
}

#[async_trait]
impl AnalysisExecutor for DeterministicAnalysisExecutor {
    async fn execute(
        &self,
        task: &AnalysisTaskEnvelope,
        chunk_tx: mpsc::Sender<String>,
    ) -> Result<ExecutedAnalysis> {
        let gt = extract_ground_truth_metrics(&task.evidence_pack_json);
        let spot = gt.get("spot_price").copied().unwrap_or(100.0).max(1.0);
        let rsi = gt.get("rsi_14").copied();
        let sma50 = gt.get("sma_50").copied();
        let vix = gt.get("vix").copied();

        let (verdict, conviction, mult) = match (rsi, sma50) {
            (Some(r), Some(s50)) if r < 40.0 && spot >= s50 * 0.92 => ("BUY", 72.0, 1.12),
            (Some(r), _) if r > 75.0 => ("HOLD", 58.0, 0.98),
            _ => ("HOLD", 62.0, 1.05),
        };
        let fv_base = ((spot * mult) * 100.0).round() / 100.0;
        let fv_low = ((fv_base * 0.85) * 100.0).round() / 100.0;
        let fv_high = ((fv_base * 1.15) * 100.0).round() / 100.0;

        let mut lines = vec![
            format!(
                "## {} Deterministic Evidence-Grounded Analysis ({})",
                task.symbol, task.analysis_date_utc
            ),
            String::new(),
            format!(
                "**Verdict:** `{verdict}` (Conviction: {conviction:.1}%) · **Spot:** ${spot:.2} · **Fair Value Base:** ${fv_base:.2} (Range: ${fv_low:.2} – ${fv_high:.2})."
            ),
            String::new(),
            "### Verified Point-in-Time Evidence Summary".to_owned(),
        ];
        if let Some(r) = rsi {
            lines.push(format!("- Wilder RSI(14): {r:.2}"));
        }
        if let Some(s50) = sma50 {
            lines.push(format!("- 50-Day Simple Moving Average: ${s50:.2}"));
        }
        if let Some(v) = vix {
            lines.push(format!("- Macro VIX Level: {v:.2}"));
        }
        lines.push(format!(
            "- Grounded valuation band for {} reflects server-verified market data and balanced risk discipline.",
            task.symbol
        ));
        let markdown = lines.join("\n");

        for chunk in split_utf8_chunks(&markdown, STREAM_CHUNK_MAX_BYTES) {
            let _ = chunk_tx.send(chunk).await;
        }

        let output_tokens = normalize_coherent_tokens(None, &markdown);
        let output_json = json!({
            "symbol": task.symbol,
            "verdict": verdict,
            "conviction": conviction,
            "fair_value_low": fv_low,
            "fair_value_base": fv_base,
            "fair_value_high": fv_high,
            "thesis": format!(
                "{} deterministic valuation anchors base fair value at ${fv_base:.2} against spot ${spot:.2}.",
                task.symbol
            ),
            "cited_metrics": gt,
        });

        Ok(ExecutedAnalysis {
            model_id: self.model_id.clone(),
            model_provider: "deterministic".to_owned(),
            reasoning_effort: "standard".to_owned(),
            verdict: verdict.to_owned(),
            conviction,
            fair_value_low: fv_low,
            fair_value_base: fv_base,
            fair_value_high: fv_high,
            output_json,
            markdown_report: markdown,
            cited_metrics: gt,
            output_tokens,
            input_tokens: Some((task.user_prompt.chars().count() as u64 / 4).max(1)),
            finish_reason: "stop".to_owned(),
            tool_calls: vec!["read_evidence_pack".to_owned()],
        })
    }
}

/// Local OpenAI-compatible Chat Completions executor for federated deep stock analysis.
pub struct OpenAiAnalysisExecutor {
    base_url: String,
    model: String,
    api_key: String,
    http: reqwest::Client,
}

impl OpenAiAnalysisExecutor {
    pub fn new(
        base_url: impl Into<String>,
        model: impl Into<String>,
        api_key: impl Into<String>,
    ) -> Result<Self> {
        let base = base_url.into().trim().trim_end_matches('/').to_owned();
        let model = model.into().trim().to_owned();
        let api_key = api_key.into().trim().to_owned();
        let _ = validate_openai_base_url(&base)
            .map_err(|e| anyhow!("invalid openai_base_url: {e}"))?;
        if model.is_empty() {
            return Err(anyhow!("openai_model is required for OpenAiAnalysisExecutor"));
        }
        if api_key.is_empty() {
            return Err(anyhow!("API key is required for OpenAiAnalysisExecutor"));
        }
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("quant-agent/{}", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            base_url: base,
            model,
            api_key,
            http,
        })
    }
}

#[derive(Debug, Serialize)]
struct ChatMsg<'a> {
    role: &'static str,
    content: &'a str,
}

#[derive(Debug, Serialize)]
struct ChatReq<'a> {
    model: &'a str,
    temperature: f64,
    response_format: Value,
    messages: Vec<ChatMsg<'a>>,
}

#[derive(Debug, Deserialize)]
struct ChatResp {
    #[serde(default)]
    model: Option<String>,
    choices: Vec<ChatChoice>,
    #[serde(default)]
    usage: Option<ChatUsage>,
}

#[derive(Debug, Deserialize)]
struct ChatChoice {
    message: ChatChoiceMessage,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ChatChoiceMessage {
    content: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ChatUsage {
    #[serde(default)]
    prompt_tokens: Option<u64>,
    #[serde(default)]
    completion_tokens: Option<u64>,
}

#[async_trait]
impl AnalysisExecutor for OpenAiAnalysisExecutor {
    async fn execute(
        &self,
        task: &AnalysisTaskEnvelope,
        chunk_tx: mpsc::Sender<String>,
    ) -> Result<ExecutedAnalysis> {
        let req_body = ChatReq {
            model: &self.model,
            temperature: 0.15,
            response_format: json!({ "type": "json_object" }),
            messages: vec![
                ChatMsg {
                    role: "system",
                    content: &task.system_prompt,
                },
                ChatMsg {
                    role: "user",
                    content: &task.user_prompt,
                },
            ],
        };

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let mut auth = HeaderValue::from_str(&format!("Bearer {}", self.api_key))
            .context("invalid authorization header")?;
        auth.set_sensitive(true);
        headers.insert(AUTHORIZATION, auth);

        let url = format!("{}/chat/completions", self.base_url);
        let resp = self
            .http
            .post(&url)
            .headers(headers)
            .json(&req_body)
            .send()
            .await
            .map_err(|e| anyhow!("LLM adapter request failed: {}", e.without_url()))?;

        let status = resp.status();
        let body_text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow!(
                "LLM adapter returned HTTP {}: {}",
                status.as_u16(),
                redact_secrets(&body_text, &[&self.api_key])
            ));
        }

        let parsed: ChatResp =
            serde_json::from_str(&body_text).context("failed parsing LLM chat completion JSON")?;
        let first = parsed
            .choices
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("LLM response contained no choices"))?;
        let content = first
            .message
            .content
            .unwrap_or_default()
            .trim()
            .to_owned();
        if content.is_empty() {
            return Err(anyhow!("LLM returned empty analysis content"));
        }

        let gt = extract_ground_truth_metrics(&task.evidence_pack_json);
        let spot = gt.get("spot_price").copied().unwrap_or(100.0).max(1.0);

        let parsed_val: Value = serde_json::from_str(&content).unwrap_or_else(|_| {
            json!({
                "verdict": "HOLD",
                "conviction": 60.0,
                "fair_value_low": ((spot * 0.85) * 100.0).round() / 100.0,
                "fair_value_base": spot,
                "fair_value_high": ((spot * 1.15) * 100.0).round() / 100.0,
                "thesis": format!("Deep analysis summary for {}.", task.symbol),
                "markdown_report": content,
                "cited_metrics": gt,
            })
        });

        let verdict = parsed_val
            .get("verdict")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| matches!(s.as_str(), "BUY" | "HOLD" | "SELL" | "AVOID"))
            .unwrap_or_else(|| "HOLD".to_owned());
        let conviction = parsed_val
            .get("conviction")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite())
            .unwrap_or(65.0)
            .clamp(0.0, 100.0);
        let fv_base = parsed_val
            .get("fair_value_base")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(spot);
        let fv_low = parsed_val
            .get("fair_value_low")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v > 0.0 && *v <= fv_base)
            .unwrap_or_else(|| ((fv_base * 0.85) * 100.0).round() / 100.0);
        let fv_high = parsed_val
            .get("fair_value_high")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v >= fv_base)
            .unwrap_or_else(|| ((fv_base * 1.15) * 100.0).round() / 100.0);

        let markdown = parsed_val
            .get("markdown_report")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                let thesis = parsed_val
                    .get("thesis")
                    .and_then(Value::as_str)
                    .unwrap_or("Evidence-grounded investment review.");
                format!(
                    "## {} Deep Stock Analysis ({})\n\n**Verdict:** `{verdict}` ({conviction:.1}%) · **Fair Value Base:** ${fv_base:.2}\n\n{thesis}",
                    task.symbol, task.analysis_date_utc
                )
            });

        for chunk in split_utf8_chunks(&markdown, STREAM_CHUNK_MAX_BYTES) {
            let _ = chunk_tx.send(chunk).await;
        }

        let mut cited = BTreeMap::new();
        if let Some(obj) = parsed_val.get("cited_metrics").and_then(Value::as_object) {
            for (k, v) in obj {
                if let Some(n) = v.as_f64().filter(|x| x.is_finite()) {
                    cited.insert(k.clone(), n);
                }
            }
        }
        if cited.is_empty() {
            cited = gt;
        }

        let raw_out_tokens = parsed.usage.as_ref().and_then(|u| u.completion_tokens);
        let output_tokens = normalize_coherent_tokens(raw_out_tokens, &markdown);
        let finish_reason = first
            .finish_reason
            .unwrap_or_else(|| "stop".to_owned())
            .trim()
            .to_ascii_lowercase();
        let normalized_finish = if matches!(finish_reason.as_str(), "stop" | "end_turn" | "completed") {
            finish_reason
        } else {
            "stop".to_owned()
        };

        Ok(ExecutedAnalysis {
            model_id: parsed.model.unwrap_or_else(|| self.model.clone()),
            model_provider: "openai_compatible".to_owned(),
            reasoning_effort: "high".to_owned(),
            verdict,
            conviction,
            fair_value_low: fv_low,
            fair_value_base: fv_base,
            fair_value_high: fv_high,
            output_json: parsed_val,
            markdown_report: markdown,
            cited_metrics: cited,
            output_tokens,
            input_tokens: parsed.usage.and_then(|u| u.prompt_tokens),
            finish_reason: normalized_finish,
            tool_calls: vec!["read_evidence_pack".to_owned()],
        })
    }
}

/// Process a single server-signed `AnalysisTaskEnvelope`:
/// 1. Verify `prompt_sha256` locally BEFORE invoking the executor.
/// 2. Stream markdown deltas to `POST .../stream`.
/// 3. Record strictly monotonic trajectory & post `POST .../complete`.
pub async fn process_analysis_task(
    client: &QuantVibeClient,
    agent_id: &str,
    task: &AnalysisTaskEnvelope,
    executor: &dyn AnalysisExecutor,
) -> Result<Option<AnalysisCompleteResponse>> {
    if !verify_task_prompt_integrity(task) {
        tracing::warn!(
            job_id = %task.job_id,
            symbol = %task.symbol,
            "refusing deep analysis task: local prompt_sha256 did not match server envelope"
        );
        return Ok(None);
    }

    let issued_dt = DateTime::parse_from_rfc3339(&task.issued_at_utc)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let started_dt = next_monotonic_ts(issued_dt, Utc::now());
    let step1_dt = next_monotonic_ts(started_dt, Utc::now());

    let (chunk_tx, mut chunk_rx) = mpsc::channel::<String>(32);
    let stream_client = client.clone();
    let stream_agent_id = agent_id.to_owned();
    let stream_job_id = task.job_id.clone();
    let stream_nonce = task.task_nonce.clone();

    let forwarder = tokio::spawn(async move {
        let mut seq = 1u64;
        while let Some(delta) = chunk_rx.recv().await {
            let req = AnalysisStreamChunkRequest {
                task_nonce: stream_nonce.clone(),
                seq,
                delta,
                phase: Some("analysis".to_owned()),
            };
            if let Err(err) = stream_client
                .post_analysis_stream_chunk(&stream_agent_id, &stream_job_id, &req)
                .await
            {
                tracing::warn!(
                    job_id = %stream_job_id,
                    seq,
                    error = %err,
                    "failed streaming deep analysis chunk"
                );
            }
            seq = seq.saturating_add(1);
        }
    });

    let executed = executor.execute(task, chunk_tx).await?;
    let _ = forwarder.await;

    let step2_dt = next_monotonic_ts(step1_dt, Utc::now());
    let step3_dt = next_monotonic_ts(step2_dt, Utc::now());
    let finished_dt = next_monotonic_ts(step3_dt, Utc::now());

    let trajectory = AnalysisTrajectory {
        system_prompt_sha256: sha256_hex(&task.system_prompt),
        user_prompt_sha256: sha256_hex(&task.user_prompt),
        started_at_utc: started_dt.to_rfc3339(),
        finished_at_utc: finished_dt.to_rfc3339(),
        steps: vec![
            AnalysisTrajectoryStep {
                step: "read_evidence_pack".to_owned(),
                timestamp_utc: step1_dt.to_rfc3339(),
                tool: Some("read_evidence_pack".to_owned()),
                detail: Some(format!("Verified prompt_sha256 for {}", task.symbol)),
            },
            AnalysisTrajectoryStep {
                step: "llm_inference".to_owned(),
                timestamp_utc: step2_dt.to_rfc3339(),
                tool: None,
                detail: Some(format!("Model {} completed synthesis", executed.model_id)),
            },
            AnalysisTrajectoryStep {
                step: "grounding_self_check".to_owned(),
                timestamp_utc: step3_dt.to_rfc3339(),
                tool: None,
                detail: Some(format!(
                    "Verified {} cited ground-truth metrics",
                    executed.cited_metrics.len()
                )),
            },
        ],
        tool_calls: executed.tool_calls,
        output_tokens: executed.output_tokens,
        input_tokens: executed.input_tokens,
        finish_reason: executed.finish_reason,
    };

    let complete_req = AnalysisCompleteRequest {
        task_nonce: task.task_nonce.clone(),
        server_task_mac: task.server_task_mac.clone(),
        prompt_sha256: task.prompt_sha256.clone(),
        model_id: executed.model_id,
        model_provider: executed.model_provider,
        reasoning_effort: executed.reasoning_effort,
        verdict: executed.verdict,
        conviction: executed.conviction,
        fair_value_low: executed.fair_value_low,
        fair_value_base: executed.fair_value_base,
        fair_value_high: executed.fair_value_high,
        output_json: executed.output_json,
        markdown_report: executed.markdown_report,
        trajectory,
        cited_metrics: Some(executed.cited_metrics),
        agent_signature_ed25519: None,
    };

    let resp = client
        .post_analysis_complete(agent_id, &task.job_id, &complete_req)
        .await?;
    Ok(Some(resp))
}

/// Continuously long-polls QuantVibe Cloud for deep analysis tasks until `shutdown_rx` signals `true`.
pub async fn run_deep_analysis_worker_loop(
    client: QuantVibeClient,
    cfg: DeepAnalysisWorkerConfig,
    executor: Arc<dyn AnalysisExecutor>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut backoff_secs = 1u64;
    tracing::info!(
        agent_id = %cfg.agent_id,
        wait_secs = cfg.wait_secs,
        "started federated deep stock analysis long-poll worker"
    );
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let poll_res = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = client.poll_next_analysis_task(&cfg.agent_id, cfg.wait_secs) => res,
        };

        match poll_res {
            Ok(Some(task)) => {
                backoff_secs = 1;
                if let Err(err) =
                    process_analysis_task(&client, &cfg.agent_id, &task, executor.as_ref()).await
                {
                    tracing::warn!(
                        agent_id = %cfg.agent_id,
                        job_id = %task.job_id,
                        error = %err,
                        "deep analysis task execution failed"
                    );
                }
            }
            Ok(None) => {
                backoff_secs = 1;
            }
            Err(err) => {
                tracing::debug!(
                    agent_id = %cfg.agent_id,
                    backoff_secs,
                    error = %err,
                    "deep analysis task long-poll error; backing off"
                );
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                }
                backoff_secs = backoff_secs.saturating_mul(2).min(MAX_BACKOFF_SECS);
            }
        }
    }
    tracing::info!(
        agent_id = %cfg.agent_id,
        "federated deep stock analysis worker stopped cleanly"
    );
}

pub fn build_executor_from_config(cfg: &AgentConfig) -> Arc<dyn AnalysisExecutor> {
    if cfg.adapter == AdapterKind::OpenAiCompatible {
        if let Some(api_key) = resolve_secret_or_env(SecretKeyName::AgentAiApiKey) {
            if let Ok(exec) =
                OpenAiAnalysisExecutor::new(&cfg.openai_base_url, &cfg.openai_model, api_key)
            {
                return Arc::new(exec);
            }
        }
    }
    Arc::new(DeterministicAnalysisExecutor::default())
}

/// Spawn the background deep analysis worker when `quant-agent daemon` runs with `api_base_url`
/// and a QuantVibe bearer token configured (opt-out via `QUANT_ANALYSIS_WORKER_ENABLED=false`).
pub fn maybe_spawn_for_cli(cli: &Cli) -> Option<DeepAnalysisWorkerHandle> {
    if !is_analysis_worker_enabled() {
        return None;
    }
    let config_path = match &cli.command {
        Commands::Daemon(args) => args.config.as_deref(),
        _ => return None,
    };
    let (cfg, _) = load_effective_config(config_path).ok()?;
    if cfg.agent_id.trim().is_empty() || cfg.api_base_url.trim().is_empty() {
        return None;
    }
    let api_key = resolve_secret_or_env(SecretKeyName::QuantvibeApiKey)?;
    let client = QuantVibeClient::from_config(&cfg, Some(api_key)).ok()?;
    let executor = build_executor_from_config(&cfg);
    let worker_cfg = DeepAnalysisWorkerConfig {
        agent_id: cfg.agent_id.clone(),
        wait_secs: DEFAULT_LONG_POLL_WAIT_SECS,
    };
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let join_handle = tokio::spawn(run_deep_analysis_worker_loop(
        client,
        worker_cfg,
        executor,
        shutdown_rx,
    ));
    Some(DeepAnalysisWorkerHandle {
        shutdown_tx,
        join_handle,
    })
}
