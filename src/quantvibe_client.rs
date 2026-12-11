use crate::config::UploadPolicy;
use crate::dlp::{redact_secrets, scan_json, scan_text, DlpScanMode, DlpScanReport};
use crate::symbols::{canonicalize_symbol, to_dash_alias};
use crate::wire::{
    CreateTemplateRequest, GroundTruthPackProto, StrategyReviewTriggerRequest,
    StrategyReviewTriggerResponse, StrategyTemplateProto, TelemetryConfigSyncRequest,
    TelemetryConfigSyncResponse, TelemetryFillsBatchRequest, TelemetryFillsBatchResponse,
    TelemetryIntentCommitRequest, TelemetryIntentCommitResponse, TelemetryRunRequest,
    TelemetryRunResponse, TelemetrySnapshotRequest, TelemetrySnapshotResponse,
};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt;
use std::time::Duration;
use thiserror::Error;
use url::{Host, Url};

const DEFAULT_MAX_RETRIES: usize = 3;
const DEFAULT_INITIAL_BACKOFF_MS: u64 = 250;
const MAX_BACKOFF_MS: u64 = 5_000;
/// Upper bound on a server-requested `Retry-After` wait (seconds) before giving up.
pub const MAX_RETRY_AFTER_SECS: u64 = 10;
pub const MAX_FILLS_PER_BATCH: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisTaskEnvelope {
    pub job_id: String,
    pub symbol: String,
    pub analysis_date_utc: String,
    pub analysis_type: String,
    pub prompt_version: String,
    pub system_prompt: String,
    pub user_prompt: String,
    pub evidence_pack_json: String,
    pub prompt_sha256: String,
    pub task_nonce: String,
    pub server_task_mac: String,
    pub issued_at_utc: String,
    pub expires_at_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisStreamChunkRequest {
    pub task_nonce: String,
    pub seq: u64,
    pub delta: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisStreamChunkResponse {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub accepted_bytes: usize,
    #[serde(default)]
    pub total_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisTrajectoryStep {
    pub step: String,
    pub timestamp_utc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisTrajectory {
    pub system_prompt_sha256: String,
    pub user_prompt_sha256: String,
    pub started_at_utc: String,
    pub finished_at_utc: String,
    #[serde(default)]
    pub steps: Vec<AnalysisTrajectoryStep>,
    #[serde(default)]
    pub tool_calls: Vec<String>,
    pub output_tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    pub finish_reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalysisCompleteRequest {
    pub task_nonce: String,
    pub server_task_mac: String,
    pub prompt_sha256: String,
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
    pub trajectory: AnalysisTrajectory,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cited_metrics: Option<std::collections::BTreeMap<String, f64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_signature_ed25519: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AnalysisCompleteResponse {
    #[serde(default)]
    pub job_id: String,
    #[serde(default)]
    pub cache_id: String,
    #[serde(default)]
    pub canonical_model_id: String,
    #[serde(default)]
    pub visibility: String,
    #[serde(default)]
    pub verification_status: String,
    #[serde(default)]
    pub rejection_reason: String,
    #[serde(default)]
    pub grounding_passed: bool,
    #[serde(default)]
    pub grounding_score: f64,
    #[serde(default)]
    pub max_rel_error_pct: f64,
    #[serde(default)]
    pub sanity_score: f64,
    #[serde(default)]
    pub corroboration_count: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StrategyPoolItem {
    pub symbol: String,
    #[serde(default)]
    pub strategy_slug: String,
    #[serde(default)]
    pub strategy_version: String,
    #[serde(default)]
    pub strategy_name: String,
    #[serde(default)]
    pub score: f64,
    #[serde(default)]
    pub signal_reason: String,
    #[serde(default)]
    pub as_of_utc: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundStrategySummary {
    pub template_slug: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub is_system: bool,
    #[serde(default)]
    pub pinned_version: String,
    #[serde(default)]
    pub max_symbols: usize,
    #[serde(default = "default_true_bool")]
    pub enabled: bool,
}

fn default_true_bool() -> bool {
    true
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AgentWatchlistAndFocus {
    pub symbols: Vec<String>,
    #[serde(default)]
    pub manual_symbols: Vec<String>,
    #[serde(default)]
    pub strategy_pool_items: Vec<StrategyPoolItem>,
    #[serde(default)]
    pub bound_strategies: Vec<BoundStrategySummary>,
    pub focus_categories: Vec<String>,
    pub focus_strategy: String,
}

/// Parses the JSON payload returned by `GET /api/v1/platform/agents/{agent_id}/watchlist`,
/// gracefully defaulting additive `manual_symbols`, `strategy_pool_items`, and `bound_strategies`
/// fields on older servers.
pub fn parse_agent_watchlist_and_focus_value(val: &Value) -> AgentWatchlistAndFocus {
    let arr = val
        .get("symbols")
        .and_then(Value::as_array)
        .or_else(|| val.get("watchlist").and_then(Value::as_array))
        .or_else(|| val.get("watched_symbols").and_then(Value::as_array));
    let mut symbols = Vec::new();
    if let Some(items) = arr {
        for item in items {
            if let Some(raw) = item.as_str() {
                let canon = canonicalize_symbol(raw);
                if !canon.is_empty() && !symbols.contains(&canon) {
                    symbols.push(canon);
                }
            }
        }
    }
    let mut manual_symbols = Vec::new();
    if let Some(items) = val.get("manual_symbols").and_then(Value::as_array) {
        for item in items {
            if let Some(raw) = item.as_str() {
                let canon = canonicalize_symbol(raw);
                if !canon.is_empty() && !manual_symbols.contains(&canon) {
                    manual_symbols.push(canon);
                }
            }
        }
    }
    let mut strategy_pool_items = Vec::new();
    if let Some(items) = val.get("strategy_pool_items").and_then(Value::as_array) {
        for item in items {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let raw_sym = obj.get("symbol").and_then(Value::as_str).unwrap_or("");
            let canon = canonicalize_symbol(raw_sym);
            if canon.is_empty() {
                continue;
            }
            let score = obj
                .get("score")
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite())
                .unwrap_or(0.0);
            let strategy_slug = obj
                .get("strategy_slug")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let strategy_version = obj
                .get("strategy_version")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let strategy_name = obj
                .get("strategy_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let signal_reason = obj
                .get("signal_reason")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let as_of_utc = obj
                .get("as_of_utc")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if !symbols.contains(&canon) {
                symbols.push(canon.clone());
            }
            strategy_pool_items.push(StrategyPoolItem {
                symbol: canon,
                strategy_slug,
                strategy_version,
                strategy_name,
                score,
                signal_reason,
                as_of_utc,
            });
        }
    }
    let mut bound_strategies = Vec::new();
    if let Some(items) = val.get("bound_strategies").and_then(Value::as_array) {
        for item in items {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let slug = obj
                .get("template_slug")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if slug.is_empty() {
                continue;
            }
            bound_strategies.push(BoundStrategySummary {
                template_slug: slug,
                name: obj
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string(),
                is_system: obj.get("is_system").and_then(Value::as_bool).unwrap_or(false),
                pinned_version: obj
                    .get("pinned_version")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string(),
                max_symbols: obj
                    .get("max_symbols")
                    .and_then(Value::as_u64)
                    .unwrap_or(10) as usize,
                enabled: obj.get("enabled").and_then(Value::as_bool).unwrap_or(true),
            });
        }
    }
    let mut focus_categories = Vec::new();
    if let Some(cats) = val
        .get("focus_categories")
        .and_then(Value::as_array)
        .or_else(|| val.get("categories").and_then(Value::as_array))
    {
        for item in cats {
            if let Some(raw) = item.as_str() {
                let tok = raw.trim().to_ascii_lowercase();
                if !tok.is_empty() && !focus_categories.contains(&tok) {
                    focus_categories.push(tok);
                }
            }
        }
    }
    let focus_strategy = val
        .get("focus_strategy")
        .or_else(|| val.get("strategy"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    AgentWatchlistAndFocus {
        symbols,
        manual_symbols,
        strategy_pool_items,
        bound_strategies,
        focus_categories,
        focus_strategy,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SubscriptionRequiredInfo {
    pub path: String,
    pub pack_id: String,
    pub pack_name: String,
    pub monthly_price_usd: Option<f64>,
    pub upgrade_url: String,
    pub message: String,
}

#[derive(Debug, Error)]
pub enum QuantVibeClientError {
    #[error("security guard blocked outgoing broker credential header `{0}`")]
    BrokerHeaderBlocked(String),
    #[error("upload policy / URL security guard blocked target endpoint: {0}")]
    UploadTargetBlocked(String),
    #[error("pre-flight local DLP scan blocked outbound payload ({} violation(s))", .0.violations.len())]
    DlpBlocked(DlpScanReport),
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error(
        "QuantVibe Intel subscription required (HTTP 402) on `{}`: pack `{}` ({}) — enable at {}: {}",
        .0.path,
        .0.pack_id,
        .0.pack_name,
        .0.upgrade_url,
        .0.message
    )]
    SubscriptionRequired(Box<SubscriptionRequiredInfo>),
    #[error("HTTP {status} error from {path}: {body}")]
    HttpStatus {
        status: u16,
        path: String,
        body: String,
    },
    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid header value: {0}")]
    InvalidHeader(String),
}

pub fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

pub fn is_rfc1918_or_ula(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_private(),
        Some(Host::Ipv6(ip)) => (ip.segments()[0] & 0xfe00) == 0xfc00,
        _ => false,
    }
}

pub fn is_docker_internal_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(d)) => {
            let lower = d.to_ascii_lowercase();
            if lower.ends_with('.') || lower.is_empty() {
                return false;
            }
            if lower == "host.docker.internal" {
                return true;
            }
            // Single-label Docker Compose / container network service name (e.g. `quant-ui`, `quant-api`).
            // Explicitly excludes any dotted public domain (including `*.quantvibe.app`).
            !lower.contains('.')
                && lower
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        }
        _ => false,
    }
}

/// Validates an outbound QuantVibe API / MCP endpoint URL against strict URL hygiene,
/// HTTPS requirements, and `UploadPolicy` (`LocalOnly` vs `Allowlist`).
pub fn validate_upload_target(
    raw_url: &str,
    upload_policy: UploadPolicy,
    allowed_hosts: &[String],
) -> Result<Url, QuantVibeClientError> {
    let trimmed = raw_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(QuantVibeClientError::UploadTargetBlocked(
            "endpoint URL cannot be empty".into(),
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|e| {
        QuantVibeClientError::UploadTargetBlocked(format!(
            "malformed endpoint URL: {}",
            redact_secrets(&e.to_string(), &[])
        ))
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(QuantVibeClientError::UploadTargetBlocked(
            "endpoint URL must not contain embedded userinfo credentials".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(QuantVibeClientError::UploadTargetBlocked(
            "base endpoint URL must not contain query or fragment".into(),
        ));
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(QuantVibeClientError::UploadTargetBlocked(format!(
            "unsupported URL scheme `{scheme}` (expected http or https)"
        )));
    }
    let Some(host_str) = parsed.host_str() else {
        return Err(QuantVibeClientError::UploadTargetBlocked(
            "endpoint URL missing host".into(),
        ));
    };
    let host_lower = host_str.to_ascii_lowercase();
    if host_lower.ends_with('.') {
        return Err(QuantVibeClientError::UploadTargetBlocked(
            "endpoint host must not have a trailing dot".into(),
        ));
    }

    let loopback = is_loopback_host(&parsed);

    match upload_policy {
        UploadPolicy::LocalOnly => {
            if host_lower == "quantvibe.app" || host_lower.ends_with(".quantvibe.app") {
                return Err(QuantVibeClientError::UploadTargetBlocked(format!(
                    "upload_policy=local_only (QUANTVIBE_LOCAL_ONLY) blocks public QuantVibe host `{host_lower}`"
                )));
            }
            if !(loopback || is_rfc1918_or_ula(&parsed) || is_docker_internal_host(&parsed)) {
                return Err(QuantVibeClientError::UploadTargetBlocked(format!(
                    "upload_policy=local_only blocks non-local host `{host_lower}`; only loopback, RFC1918 LAN, or Docker internal service names are allowed"
                )));
            }
        }
        UploadPolicy::Allowlist => {
            if !loopback && scheme != "https" {
                return Err(QuantVibeClientError::UploadTargetBlocked(format!(
                    "non-loopback endpoint `{host_lower}` requires https:// (plaintext http:// blocked)"
                )));
            }
            if !loopback && !allowed_hosts.is_empty() {
                let matched = allowed_hosts.iter().any(|entry| {
                    let pat = entry.trim().to_ascii_lowercase();
                    if let Some(suffix) = pat.strip_prefix("*.") {
                        host_lower == suffix || host_lower.ends_with(&format!(".{suffix}"))
                    } else {
                        host_lower == pat
                    }
                });
                if !matched {
                    return Err(QuantVibeClientError::UploadTargetBlocked(format!(
                        "host `{host_lower}` is not in allowed_upload_hosts"
                    )));
                }
            }
        }
    }

    Ok(parsed)
}

/// Outgoing header safety guard: fails closed if ANY header name resembles a broker credential
/// header (`APCA-*`, `*ALPACA*`, `*BROKER*`, `*TRADE-GATEWAY*`).
pub fn assert_no_broker_headers(headers: &HeaderMap) -> Result<(), QuantVibeClientError> {
    for (name, _) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        if lower.starts_with("apca-")
            || lower.contains("alpaca")
            || lower.contains("broker")
            || lower.contains("trade-gateway")
        {
            return Err(QuantVibeClientError::BrokerHeaderBlocked(
                name.as_str().to_string(),
            ));
        }
    }
    Ok(())
}

/// Outgoing QuantVibe Cloud/Platform header safety guard: blocks broker headers AND
/// agent AI key headers (`x-agent-ai-api-key`) so user AI credentials never leave
/// the local `quant-agent` -> `agent-swarm` boundary.
pub fn assert_no_platform_forbidden_headers(
    headers: &HeaderMap,
) -> Result<(), QuantVibeClientError> {
    assert_no_broker_headers(headers)?;
    for (name, _) in headers {
        if name.as_str().eq_ignore_ascii_case("x-agent-ai-api-key") {
            return Err(QuantVibeClientError::BrokerHeaderBlocked(
                name.as_str().to_string(),
            ));
        }
    }
    Ok(())
}

/// Deterministic per-order pre-trade intent commitment digest matching server verification in
/// `platform_ingest.rs`: lowercase hex `SHA256("{agent_id}|{SYMBOL}|{SIDE}|{nonce}")`.
pub fn compute_intent_commit_sha256(
    agent_id: &str,
    symbol: &str,
    side: &str,
    reveal_nonce: &str,
) -> String {
    let preimage = format!(
        "{}|{}|{}|{}",
        agent_id.trim(),
        canonicalize_symbol(symbol),
        side.trim().to_ascii_uppercase(),
        reveal_nonce.trim()
    );
    let mut hasher = Sha256::new();
    hasher.update(preimage.as_bytes());
    hex::encode(hasher.finalize())
}

/// Strictly read-only QuantVibe market/research client + one-way telemetry & template publisher.
/// Holds ZERO broker credentials at the type level.
#[derive(Clone)]
pub struct QuantVibeClient {
    http: reqwest::Client,
    api_base_url: String,
    api_key: Option<String>,
    upload_policy: UploadPolicy,
    allowed_upload_hosts: Vec<String>,
    loopback_target: bool,
    allow_local_anonymous_reads: bool,
    max_retries: usize,
    initial_backoff_ms: u64,
}

impl fmt::Debug for QuantVibeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuantVibeClient")
            .field("api_base_url", &self.api_base_url)
            .field(
                "api_key",
                &self.api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("max_retries", &self.max_retries)
            .finish()
    }
}

impl QuantVibeClient {
    pub fn new(api_base_url: impl Into<String>, api_key: Option<String>) -> Result<Self, QuantVibeClientError> {
        Self::new_with_policy(api_base_url, api_key, UploadPolicy::Allowlist, &[])
    }

    pub fn new_with_policy(
        api_base_url: impl Into<String>,
        api_key: Option<String>,
        upload_policy: UploadPolicy,
        allowed_upload_hosts: &[String],
    ) -> Result<Self, QuantVibeClientError> {
        let raw = api_base_url.into();
        let parsed = validate_upload_target(&raw, upload_policy, allowed_upload_hosts)?;
        let loopback_target = is_loopback_host(&parsed);

        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("quant-agent/{}", env!("CARGO_PKG_VERSION")))
            .build()?;
        let base = raw.trim().trim_end_matches('/').to_string();
        let cleaned_key = api_key.and_then(|k| {
            let trimmed = k.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        });
        Ok(Self {
            http,
            api_base_url: base,
            api_key: cleaned_key,
            upload_policy,
            allowed_upload_hosts: allowed_upload_hosts.to_vec(),
            loopback_target,
            allow_local_anonymous_reads: false,
            max_retries: DEFAULT_MAX_RETRIES,
            initial_backoff_ms: DEFAULT_INITIAL_BACKOFF_MS,
        })
    }

    /// Canonical factory constructing a `QuantVibeClient` from [`crate::config::AgentConfig`],
    /// preserving `upload_policy`, `allowed_upload_hosts`, and `allow_local_anonymous_reads`.
    pub fn from_config(
        cfg: &crate::config::AgentConfig,
        api_key: Option<String>,
    ) -> Result<Self, QuantVibeClientError> {
        Ok(Self::new_with_policy(
            &cfg.api_base_url,
            api_key,
            cfg.upload_policy,
            &cfg.allowed_upload_hosts,
        )?
        .with_local_anonymous_reads(cfg.allow_local_anonymous_reads))
    }

    /// Opt in to anonymous read-only QuantVibe Platform requests when targeting a validated local
    /// platform under `UploadPolicy::LocalOnly` (strictly ignored on any public/cloud host).
    pub fn with_local_anonymous_reads(mut self, allow: bool) -> Self {
        self.allow_local_anonymous_reads = allow;
        self
    }

    pub fn assert_allowed_upload_target(&self) -> Result<(), QuantVibeClientError> {
        let _ = validate_upload_target(
            &self.api_base_url,
            self.upload_policy,
            &self.allowed_upload_hosts,
        )?;
        Ok(())
    }

    pub fn is_loopback_target(&self) -> bool {
        self.loopback_target
    }

    pub fn upload_policy(&self) -> UploadPolicy {
        self.upload_policy
    }

    pub fn with_retry_config(mut self, max_retries: usize, initial_backoff_ms: u64) -> Self {
        self.max_retries = max_retries;
        self.initial_backoff_ms = initial_backoff_ms;
        self
    }

    pub fn api_base_url(&self) -> &str {
        &self.api_base_url
    }

    pub fn has_api_key(&self) -> bool {
        self.api_key.is_some()
    }

    /// Returns `true` when `upload_policy` is `LocalOnly` (`QUANTVIBE_LOCAL_ONLY=1`) and
    /// `api_base_url` is a validated local endpoint (loopback, RFC1918/ULA, or single-label
    /// container service host).
    pub fn is_local_platform_target(&self) -> bool {
        self.upload_policy == UploadPolicy::LocalOnly
            && validate_upload_target(&self.api_base_url, UploadPolicy::LocalOnly, &[]).is_ok()
    }

    /// Returns `true` when read-only QuantVibe Platform calls (`quotes`, `discover`,
    /// `ground-truth`, `templates`, `mcp`) are permitted:
    /// - Always enabled when `QUANTVIBE_API_KEY` is configured, OR
    /// - Enabled anonymously in `QUANTVIBE_LOCAL_ONLY=1` mode targeting a validated local
    ///   QuantVibe Platform (e.g. Public Edition on `http://127.0.0.1:8501` or `http://quant-ui:8501`),
    ///   while failing closed on any public/cloud host without an API key and preserving
    ///   zero-call pure standalone mode when `allow_local_anonymous_reads` is false.
    pub fn allows_platform_reads(&self) -> bool {
        self.has_api_key() || (self.allow_local_anonymous_reads && self.is_local_platform_target())
    }

    pub fn is_cloud_subscriber(&self) -> bool {
        self.has_api_key() && self.upload_policy != UploadPolicy::LocalOnly
    }

    // --- Strictly Read-Only Market & Research Endpoints ---

    /// Fetches a Strategy Hub template, decoding the `{template, versions, latest}` detail
    /// wrapper (or a flat template object).
    pub async fn get_template(&self, slug: &str) -> Result<StrategyTemplateProto, QuantVibeClientError> {
        let path = format!("/api/v1/platform/templates/{}", encode_segment(slug));
        let raw: Value = self.get_json(&path).await?;
        Ok(StrategyTemplateProto::from_api_value(raw)?)
    }

    pub async fn get_quotes(&self, symbols: &[String]) -> Result<Value, QuantVibeClientError> {
        let joined = symbols
            .iter()
            .map(|s| encode_segment(&canonicalize_symbol(s)))
            .collect::<Vec<_>>()
            .join(",");
        let path = format!("/api/v1/platform/quotes?symbols={joined}");
        self.get_json(&path).await
    }

    pub async fn get_market_cycle(&self) -> Result<Value, QuantVibeClientError> {
        self.get_market_cycle_as_of(None).await
    }

    pub async fn get_market_cycle_as_of(
        &self,
        as_of_date: Option<&str>,
    ) -> Result<Value, QuantVibeClientError> {
        let path = match as_of_date.map(str::trim).filter(|s| !s.is_empty()) {
            Some(date) => format!("/api/v1/market-cycle?as_of={}", encode_segment(date)),
            None => "/api/v1/market-cycle".to_string(),
        };
        self.get_json(&path).await
    }

    pub async fn get_ohlcv(
        &self,
        symbol: &str,
        before: Option<&str>,
        bars: Option<u32>,
    ) -> Result<Value, QuantVibeClientError> {
        let mut path = format!(
            "/api/v1/ohlcv/{}",
            encode_segment(&canonicalize_symbol(symbol))
        );
        let mut params = Vec::new();
        if let Some(limit) = bars {
            let clamped = limit.clamp(1, 10_000);
            params.push(format!("bars={clamped}"));
        }
        if let Some(before_date) = before.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(format!("before={}", encode_segment(before_date)));
        }
        if !params.is_empty() {
            path.push('?');
            path.push_str(&params.join("&"));
        }
        self.get_json(&path).await
    }

    pub async fn get_symbol_metadata(&self, symbol: &str) -> Result<Value, QuantVibeClientError> {
        let canonical = canonicalize_symbol(symbol);
        let path = format!(
            "/api/v1/symbols/search?q={}&limit=10",
            encode_segment(&canonical)
        );
        self.get_json(&path).await
    }

    pub async fn get_candlestick(
        &self,
        symbol: &str,
        lookback_days: Option<u32>,
        recent_bars: Option<u32>,
    ) -> Result<Value, QuantVibeClientError> {
        let mut path = format!(
            "/api/v1/platform/candlestick/{}",
            encode_segment(&canonicalize_symbol(symbol))
        );
        let mut params = Vec::new();
        if let Some(days) = lookback_days {
            let clamped = days.clamp(5, 1000);
            params.push(format!("lookback_days={clamped}"));
        }
        if let Some(bars) = recent_bars {
            let clamped = bars.clamp(5, 40);
            params.push(format!("recent_bars={clamped}"));
        }
        if !params.is_empty() {
            path.push('?');
            path.push_str(&params.join("&"));
        }
        self.get_json(&path).await
    }

    pub async fn discover_opportunities(&self) -> Result<Value, QuantVibeClientError> {
        self.discover_opportunities_for(None, &[], None, Some(50)).await
    }

    pub async fn discover_opportunities_for(
        &self,
        strategy: Option<&str>,
        categories: &[String],
        agent_id: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Value, QuantVibeClientError> {
        let mut params = Vec::new();
        if let Some(s) = strategy.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(format!("strategy={}", encode_segment(s)));
        }
        let cleaned_cats: Vec<String> = categories
            .iter()
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty())
            .collect();
        if !cleaned_cats.is_empty() {
            params.push(format!("categories={}", encode_segment(&cleaned_cats.join(","))));
        }
        if let Some(aid) = agent_id.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(format!("agent_id={}", encode_segment(aid)));
        }
        if let Some(lim) = limit {
            params.push(format!("limit={}", lim.clamp(1, 100)));
        }
        let path = if params.is_empty() {
            "/api/v1/platform/discover".to_string()
        } else {
            format!("/api/v1/platform/discover?{}", params.join("&"))
        };
        self.get_json(&path).await
    }

    pub async fn get_options_chain(
        &self,
        symbol: &str,
        expiration: Option<&str>,
    ) -> Result<Value, QuantVibeClientError> {
        let mut path = format!(
            "/api/v1/platform/options/{}/chain",
            encode_segment(&canonicalize_symbol(symbol))
        );
        if let Some(exp) = expiration.filter(|s| !s.trim().is_empty()) {
            path.push_str(&format!("?expiration={}", encode_segment(exp)));
        }
        self.get_json(&path).await
    }

    pub async fn get_ground_truth(
        &self,
        symbol: &str,
    ) -> Result<GroundTruthPackProto, QuantVibeClientError> {
        let canon = canonicalize_symbol(symbol);
        let path = format!("/api/v1/platform/ground-truth/{}", encode_segment(&canon));
        match self.get_json::<GroundTruthPackProto>(&path).await {
            Ok(mut pack) => {
                if !pack.symbol.trim().is_empty() {
                    pack.symbol = canonicalize_symbol(&pack.symbol);
                }
                Ok(pack)
            }
            Err(QuantVibeClientError::HttpStatus { status: 404, .. }) => {
                if let Some(dash) = to_dash_alias(&canon) {
                    let alt = format!("/api/v1/platform/ground-truth/{}", encode_segment(&dash));
                    let mut pack: GroundTruthPackProto = self.get_json(&alt).await?;
                    if !pack.symbol.trim().is_empty() {
                        pack.symbol = canonicalize_symbol(&pack.symbol);
                    }
                    return Ok(pack);
                }
                Err(QuantVibeClientError::HttpStatus {
                    status: 404,
                    path,
                    body: format!("ground truth not found for {canon}"),
                })
            }
            Err(err) => Err(err),
        }
    }

    pub async fn get_desk_card(&self, symbol: &str) -> Result<Value, QuantVibeClientError> {
        let canon = canonicalize_symbol(symbol);
        let path = format!("/api/v1/desk/cards/{}", encode_segment(&canon));
        match self.get_json(&path).await {
            Ok(card) => Ok(card),
            Err(QuantVibeClientError::HttpStatus { status: 404, .. }) => {
                if let Some(dash) = to_dash_alias(&canon) {
                    let alt = format!("/api/v1/desk/cards/{}", encode_segment(&dash));
                    return self.get_json(&alt).await;
                }
                Err(QuantVibeClientError::HttpStatus {
                    status: 404,
                    path,
                    body: format!("desk card not found for {canon}"),
                })
            }
            Err(err) => Err(err),
        }
    }

    /// Fetches the strictly read-only deterministic TOS-1 tactical card for a symbol.
    pub async fn get_tactical_card(&self, symbol: &str) -> Result<Value, QuantVibeClientError> {
        let canon = canonicalize_symbol(symbol);
        let path = format!("/api/v1/platform/desk/tactical/cards/{}", encode_segment(&canon));
        match self.get_json(&path).await {
            Ok(card) => Ok(card),
            Err(QuantVibeClientError::HttpStatus { status: 404, .. }) => {
                if let Some(dash) = to_dash_alias(&canon) {
                    let alt = format!(
                        "/api/v1/platform/desk/tactical/cards/{}",
                        encode_segment(&dash)
                    );
                    return self.get_json(&alt).await;
                }
                Err(QuantVibeClientError::HttpStatus {
                    status: 404,
                    path,
                    body: format!("tactical card not found for {canon}"),
                })
            }
            Err(err) => Err(err),
        }
    }

    /// Fetches the user-managed watchlist symbols AND discovery focus preferences assigned to
    /// this AI trader in QuantVibe Cloud in a single round-trip.
    pub async fn get_agent_watchlist_and_focus(
        &self,
        agent_id: &str,
    ) -> Result<AgentWatchlistAndFocus, QuantVibeClientError> {
        let clean_id = agent_id.trim();
        if clean_id.is_empty() {
            return Ok(AgentWatchlistAndFocus::default());
        }
        let path = format!("/api/v1/platform/agents/{}/watchlist", encode_segment(clean_id));
        let val: Value = self.get_json(&path).await?;
        Ok(parse_agent_watchlist_and_focus_value(&val))
    }

    /// Fetches the user-managed watchlist symbols assigned to this AI trader in QuantVibe Cloud.
    /// These tickers are analyzed on top of the ranked opportunities returned by discovery.
    pub async fn get_agent_watchlist(
        &self,
        agent_id: &str,
    ) -> Result<Vec<String>, QuantVibeClientError> {
        Ok(self.get_agent_watchlist_and_focus(agent_id).await?.symbols)
    }

    /// Fetches the read-only discovery focus categories & strategy lens for an AI trader.
    pub async fn get_agent_focus(&self, agent_id: &str) -> Result<Value, QuantVibeClientError> {
        let clean_id = agent_id.trim();
        let path = format!("/api/v1/platform/agents/{}/focus", encode_segment(clean_id));
        self.get_json(&path).await
    }

    /// Validates endpoint reachability and API key scope for `quant-agent doctor`.
    pub async fn check_health_and_scope(&self) -> Result<String, QuantVibeClientError> {
        let spy = vec!["SPY".to_string()];
        let _ = self.get_quotes(&spy).await?;
        Ok(format!(
            "reachable ({}, auth={})",
            self.api_base_url,
            if self.has_api_key() {
                "bearer"
            } else {
                "anonymous"
            }
        ))
    }

    // --- One-Way Telemetry Push Endpoints (Pre-flight Local DLP + Idempotency-Key + Backoff) ---

    pub async fn commit_intent(
        &self,
        agent_id: &str,
        req: &TelemetryIntentCommitRequest,
    ) -> Result<TelemetryIntentCommitResponse, QuantVibeClientError> {
        self.assert_dlp_clean(req, DlpScanMode::TelemetryPayload)?;
        let path = format!(
            "/api/v1/platform/agents/{}/telemetry/intents/commit",
            encode_segment(agent_id)
        );
        self.post_json(&path, req, Some(&req.idempotency_key), true)
            .await
    }

    pub async fn push_fills(
        &self,
        agent_id: &str,
        req: &TelemetryFillsBatchRequest,
    ) -> Result<TelemetryFillsBatchResponse, QuantVibeClientError> {
        self.assert_dlp_clean(req, DlpScanMode::TelemetryPayload)?;
        let path = format!(
            "/api/v1/platform/agents/{}/telemetry/fills",
            encode_segment(agent_id)
        );
        self.post_json(&path, req, Some(&req.idempotency_key), true)
            .await
    }

    pub async fn push_snapshot(
        &self,
        agent_id: &str,
        req: &TelemetrySnapshotRequest,
    ) -> Result<TelemetrySnapshotResponse, QuantVibeClientError> {
        self.assert_dlp_clean(req, DlpScanMode::TelemetryPayload)?;
        let path = format!(
            "/api/v1/platform/agents/{}/telemetry/snapshots",
            encode_segment(agent_id)
        );
        self.post_json(&path, req, Some(&req.idempotency_key), true)
            .await
    }

    pub async fn push_run(
        &self,
        agent_id: &str,
        req: &TelemetryRunRequest,
    ) -> Result<TelemetryRunResponse, QuantVibeClientError> {
        self.assert_dlp_clean(req, DlpScanMode::TelemetryPayload)?;
        let path = format!(
            "/api/v1/platform/agents/{}/telemetry/runs",
            encode_segment(agent_id)
        );
        self.post_json(&path, req, Some(&req.idempotency_key), true)
            .await
    }

    pub async fn push_config(
        &self,
        agent_id: &str,
        req: &TelemetryConfigSyncRequest,
    ) -> Result<TelemetryConfigSyncResponse, QuantVibeClientError> {
        self.assert_dlp_clean(req, DlpScanMode::TelemetryPayload)?;
        let path = format!(
            "/api/v1/platform/agents/{}/telemetry/config",
            encode_segment(agent_id)
        );
        self.post_json(&path, req, Some(&req.idempotency_key), true)
            .await
    }

    /// Triggers a scheduled periodic strategy review on QuantVibe Platform (`POST
    /// /api/v1/platform/agents/{agent_id}/strategy-reviews/trigger`).
    ///
    /// Uses a generous per-request timeout (240s) for long-running model reviews and zero
    /// retries so repeated calls are controlled strictly by the server's configured interval
    /// (`skipped_not_due` / `skipped_disabled` / `skipped_in_progress`).
    pub async fn trigger_strategy_review(
        &self,
        agent_id: &str,
    ) -> Result<StrategyReviewTriggerResponse, QuantVibeClientError> {
        self.assert_allowed_upload_target()?;
        let path = format!(
            "/api/v1/platform/agents/{}/strategy-reviews/trigger",
            encode_segment(agent_id)
        );
        let url = format!("{}{}", self.api_base_url, path);
        let payload = StrategyReviewTriggerRequest { force: false };
        let body_bytes = serde_json::to_vec(&payload)?;
        let headers = self.build_headers(None)?;
        let req = self
            .http
            .request(Method::POST, &url)
            .headers(headers)
            .timeout(Duration::from_secs(240))
            .body(body_bytes)
            .build()?;
        assert_no_platform_forbidden_headers(req.headers())?;

        let resp = self
            .http
            .execute(req)
            .await
            .map_err(|err| QuantVibeClientError::Transport(err.without_url()))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if status.is_success() {
            if text.trim().is_empty() {
                return Ok(StrategyReviewTriggerResponse::default());
            }
            return Ok(serde_json::from_str(&text)?);
        }
        let extra: Vec<&str> = self.api_key.as_deref().into_iter().collect();
        if status == StatusCode::PAYMENT_REQUIRED {
            return Err(parse_subscription_required_error(&path, &text, &extra));
        }
        Err(QuantVibeClientError::HttpStatus {
            status: status.as_u16(),
            path,
            body: redact_secrets(&text, &extra),
        })
    }

    // --- Federated Deep Stock Analysis Worker Endpoints (NAT-Safe Long-Poll) ---

    /// Long-polls `GET /api/v1/platform/agents/{agent_id}/analysis-tasks/next?wait_secs={wait_secs}`
    /// for a server-signed deep stock analysis task. Returns `Ok(None)` on HTTP `204 No Content`.
    pub async fn poll_next_analysis_task(
        &self,
        agent_id: &str,
        wait_secs: u64,
    ) -> Result<Option<AnalysisTaskEnvelope>, QuantVibeClientError> {
        self.assert_allowed_upload_target()?;
        let clamped_wait = wait_secs.min(30);
        let path = format!(
            "/api/v1/platform/agents/{}/analysis-tasks/next?wait_secs={clamped_wait}",
            encode_segment(agent_id)
        );
        let url = format!("{}{}", self.api_base_url, path);
        let headers = self.build_headers(None)?;
        let req = self
            .http
            .request(Method::GET, &url)
            .headers(headers)
            .timeout(Duration::from_secs(clamped_wait.saturating_add(15)))
            .build()?;
        assert_no_platform_forbidden_headers(req.headers())?;

        let resp = self
            .http
            .execute(req)
            .await
            .map_err(|err| QuantVibeClientError::Transport(err.without_url()))?;
        let status = resp.status();
        if status == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        let text = resp.text().await.unwrap_or_default();
        if status.is_success() {
            if text.trim().is_empty() {
                return Ok(None);
            }
            let envelope: AnalysisTaskEnvelope = serde_json::from_str(&text)?;
            return Ok(Some(envelope));
        }
        let extra: Vec<&str> = self.api_key.as_deref().into_iter().collect();
        if status == StatusCode::PAYMENT_REQUIRED {
            return Err(parse_subscription_required_error(&path, &text, &extra));
        }
        Err(QuantVibeClientError::HttpStatus {
            status: status.as_u16(),
            path,
            body: redact_secrets(&text, &extra),
        })
    }

    /// Streams a real-time analysis markdown delta chunk to QuantVibe Cloud after pre-flight DLP scan.
    pub async fn post_analysis_stream_chunk(
        &self,
        agent_id: &str,
        job_id: &str,
        req: &AnalysisStreamChunkRequest,
    ) -> Result<AnalysisStreamChunkResponse, QuantVibeClientError> {
        let delta_scan = scan_text(&req.delta, DlpScanMode::TelemetryPayload);
        if !delta_scan.passed {
            return Err(QuantVibeClientError::DlpBlocked(delta_scan));
        }
        self.assert_dlp_clean(req, DlpScanMode::TelemetryPayload)?;
        let path = format!(
            "/api/v1/platform/agents/{}/analysis-tasks/{}/stream",
            encode_segment(agent_id),
            encode_segment(job_id)
        );
        self.post_json(&path, req, None, false).await
    }

    /// Posts the completed deep stock analysis + verification trajectory after pre-flight DLP scan.
    pub async fn post_analysis_complete(
        &self,
        agent_id: &str,
        job_id: &str,
        req: &AnalysisCompleteRequest,
    ) -> Result<AnalysisCompleteResponse, QuantVibeClientError> {
        let md_scan = scan_text(&req.markdown_report, DlpScanMode::TelemetryPayload);
        if !md_scan.passed {
            return Err(QuantVibeClientError::DlpBlocked(md_scan));
        }
        self.assert_dlp_clean(req, DlpScanMode::TelemetryPayload)?;
        let path = format!(
            "/api/v1/platform/agents/{}/analysis-tasks/{}/complete",
            encode_segment(agent_id),
            encode_segment(job_id)
        );
        self.post_json(&path, req, None, false).await
    }

    // --- Template Hub Publishing (Pre-flight Local DLP + Prompt-Injection Check) ---

    pub async fn publish_template(
        &self,
        req: &CreateTemplateRequest,
    ) -> Result<StrategyTemplateProto, QuantVibeClientError> {
        let md_scan = scan_text(&req.system_prompt_md, DlpScanMode::TemplatePublish);
        if !md_scan.passed {
            return Err(QuantVibeClientError::DlpBlocked(md_scan));
        }
        self.assert_dlp_clean(req, DlpScanMode::TemplatePublish)?;
        let raw: Value = self
            .post_json("/api/v1/platform/templates", req, None, false)
            .await?;
        Ok(StrategyTemplateProto::from_api_value(raw)?)
    }

    fn assert_dlp_clean<T: Serialize>(
        &self,
        payload: &T,
        mode: DlpScanMode,
    ) -> Result<(), QuantVibeClientError> {
        let report = scan_json(payload, mode)?;
        if !report.passed {
            return Err(QuantVibeClientError::DlpBlocked(report));
        }
        Ok(())
    }

    fn build_headers(&self, idempotency_key: Option<&str>) -> Result<HeaderMap, QuantVibeClientError> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(key) = &self.api_key {
            let mut val = HeaderValue::from_str(&format!("Bearer {key}"))
                .map_err(|e| QuantVibeClientError::InvalidHeader(e.to_string()))?;
            val.set_sensitive(true);
            headers.insert(AUTHORIZATION, val);
        }
        if let Some(idem) = idempotency_key {
            let name = HeaderName::from_static("idempotency-key");
            let val = HeaderValue::from_str(idem)
                .map_err(|e| QuantVibeClientError::InvalidHeader(e.to_string()))?;
            headers.insert(name, val);
        }
        assert_no_platform_forbidden_headers(&headers)?;
        Ok(headers)
    }

    async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, QuantVibeClientError> {
        self.execute_json::<(), T>(Method::GET, path, None, None, true)
            .await
    }

    async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        idempotency_key: Option<&str>,
        retryable: bool,
    ) -> Result<T, QuantVibeClientError> {
        self.execute_json(Method::POST, path, Some(body), idempotency_key, retryable)
            .await
    }

    async fn execute_json<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        idempotency_key: Option<&str>,
        retryable: bool,
    ) -> Result<T, QuantVibeClientError> {
        self.assert_allowed_upload_target()?;
        let url = format!("{}{}", self.api_base_url, path);
        let body_bytes = match body {
            Some(b) => Some(serde_json::to_vec(b)?),
            None => None,
        };
        let headers = self.build_headers(idempotency_key)?;
        let attempts = if retryable { self.max_retries + 1 } else { 1 };

        for attempt in 0..attempts {
            let mut req_builder = self.http.request(method.clone(), &url).headers(headers.clone());
            if let Some(bytes) = &body_bytes {
                req_builder = req_builder.body(bytes.clone());
            }
            let req = req_builder.build()?;
            assert_no_platform_forbidden_headers(req.headers())?;

            match self.http.execute(req).await {
                Ok(resp) => {
                    let status = resp.status();
                    let retry_after = parse_retry_after_secs(resp.headers());
                    let text = resp.text().await.unwrap_or_default();
                    if status.is_success() {
                        if text.trim().is_empty() {
                            return Ok(serde_json::from_str("null")?);
                        }
                        return Ok(serde_json::from_str(&text)?);
                    }
                    let extra: Vec<&str> = self.api_key.as_deref().into_iter().collect();
                    if status == StatusCode::PAYMENT_REQUIRED {
                        return Err(parse_subscription_required_error(path, &text, &extra));
                    }
                    let retry_after_too_long =
                        retry_after.is_some_and(|secs| secs > MAX_RETRY_AFTER_SECS);
                    let should_retry = retryable
                        && attempt + 1 < attempts
                        && !retry_after_too_long
                        && (status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error());
                    if should_retry {
                        let backoff_ms = self
                            .initial_backoff_ms
                            .saturating_mul(1u64 << attempt.min(6))
                            .min(MAX_BACKOFF_MS);
                        // Honor the server's `Retry-After` (bounded) so a shared per-key rate
                        // bucket has refilled before the retry.
                        let wait_ms = retry_after
                            .map(|secs| secs.saturating_mul(1_000))
                            .map_or(backoff_ms, |ra| ra.max(backoff_ms));
                        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                        continue;
                    }
                    return Err(QuantVibeClientError::HttpStatus {
                        status: status.as_u16(),
                        path: path.to_string(),
                        body: redact_secrets(&text, &extra),
                    });
                }
                Err(err) => {
                    if retryable && attempt + 1 < attempts {
                        let backoff_ms = self
                            .initial_backoff_ms
                            .saturating_mul(1u64 << attempt.min(6))
                            .min(MAX_BACKOFF_MS);
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        continue;
                    }
                    return Err(QuantVibeClientError::Transport(err.without_url()));
                }
            }
        }

        unreachable!("retry loop always returns on final attempt")
    }
}

/// Parses HTTP 402 Payment Required (`intel_subscription_required`) JSON without panicking.
pub fn parse_subscription_required_error(
    path: &str,
    body: &str,
    extra_secrets: &[&str],
) -> QuantVibeClientError {
    let parsed: Option<Value> = serde_json::from_str(body).ok();
    let err_obj = parsed
        .as_ref()
        .and_then(|v| v.get("error").or(Some(v)));
    let extract_str = |key: &str| -> Option<String> {
        err_obj
            .and_then(|o| o.get(key))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| redact_secrets(s, extra_secrets))
    };
    let pack_id = extract_str("pack_id").unwrap_or_else(|| "unknown".to_string());
    let pack_name = extract_str("pack_name").unwrap_or_else(|| pack_id.clone());
    let monthly_price_usd = err_obj
        .and_then(|o| o.get("monthly_price_usd"))
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite());
    let upgrade_url = extract_str("upgrade_url")
        .unwrap_or_else(|| "/account?tab=subscriptions".to_string());
    let fallback_msg = if body.trim().is_empty() {
        "Active QuantVibe Intel subscription pack required".to_string()
    } else {
        redact_secrets(body.trim(), extra_secrets)
    };
    let message = extract_str("message").unwrap_or(fallback_msg);
    QuantVibeClientError::SubscriptionRequired(Box::new(SubscriptionRequiredInfo {
        path: path.to_string(),
        pack_id,
        pack_name,
        monthly_price_usd,
        upgrade_url,
        message,
    }))
}

/// Parses an integer-seconds `Retry-After` header (HTTP-date forms are ignored).
pub fn parse_retry_after_secs(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
}

fn encode_segment(raw: &str) -> String {
    if raw == "." {
        return "%2E".to_string();
    }
    if raw == ".." {
        return "%2E%2E".to_string();
    }
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_header_guard_blocks_all_broker_headers() {
        let mut clean = HeaderMap::new();
        clean.insert(AUTHORIZATION, HeaderValue::from_static("Bearer qv_test_abc"));
        assert!(assert_no_broker_headers(&clean).is_ok());

        for forbidden in [
            "apca-api-key-id",
            "apca-api-secret-key",
            "x-alpaca-token",
            "x-broker-secret",
        ] {
            let mut dirty = HeaderMap::new();
            dirty.insert(
                HeaderName::from_bytes(forbidden.as_bytes()).unwrap(),
                HeaderValue::from_static("test"),
            );
            assert!(
                matches!(
                    assert_no_broker_headers(&dirty),
                    Err(QuantVibeClientError::BrokerHeaderBlocked(_))
                ),
                "expected {forbidden} to be blocked"
            );
        }
    }

    #[test]
    fn intent_commit_sha256_matches_exact_platform_ingest_formula() {
        let h1 = compute_intent_commit_sha256("ag-1", "nvda", "buy", "nonce-1");
        let h2 = compute_intent_commit_sha256(" ag-1 ", "NVDA", "BUY", " nonce-1 ");
        let h3 = compute_intent_commit_sha256("ag-1", "NVDA", "BUY", "nonce-2");
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
        assert_eq!(h1.len(), 64);

        // Verify exact preimage SHA256("ag-1|NVDA|BUY|nonce-1")
        let mut expected = Sha256::new();
        expected.update(b"ag-1|NVDA|BUY|nonce-1");
        assert_eq!(h1, hex::encode(expected.finalize()));
    }

    #[test]
    fn upload_policy_enforces_local_only_https_and_no_userinfo() {
        // LocalOnly allows loopback, RFC1918 LAN, Docker internal service names; blocks public & quantvibe.app
        assert!(validate_upload_target("http://127.0.0.1:8501", UploadPolicy::LocalOnly, &[]).is_ok());
        assert!(validate_upload_target("http://localhost:8501", UploadPolicy::LocalOnly, &[]).is_ok());
        assert!(validate_upload_target("http://192.168.1.50:8501", UploadPolicy::LocalOnly, &[]).is_ok());
        assert!(validate_upload_target("http://10.0.0.12:8501", UploadPolicy::LocalOnly, &[]).is_ok());
        assert!(validate_upload_target("http://quant-ui:8501", UploadPolicy::LocalOnly, &[]).is_ok());
        assert!(validate_upload_target("http://host.docker.internal:8501", UploadPolicy::LocalOnly, &[]).is_ok());

        for blocked in [
            "https://api.quantvibe.app",
            "https://mcp.quantvibe.app",
            "https://quantvibe.app",
            "https://evil.example",
            "http://127.0.0.1:80@api.quantvibe.app",
        ] {
            assert!(
                validate_upload_target(blocked, UploadPolicy::LocalOnly, &[]).is_err(),
                "expected LocalOnly to block {blocked}"
            );
        }

        // Allowlist requires https:// for non-loopback remote endpoints
        assert!(validate_upload_target("https://api.quantvibe.app", UploadPolicy::Allowlist, &[]).is_ok());
        assert!(validate_upload_target("http://127.0.0.1:8501", UploadPolicy::Allowlist, &[]).is_ok());
        assert!(validate_upload_target("http://api.quantvibe.app", UploadPolicy::Allowlist, &[]).is_err());
        assert!(validate_upload_target("https://user:pass@api.quantvibe.app", UploadPolicy::Allowlist, &[]).is_err());
        assert!(validate_upload_target("https://api.quantvibe.app.", UploadPolicy::Allowlist, &[]).is_err());
    }

    #[test]
    fn client_debug_redacts_api_key() {
        let client =
            QuantVibeClient::new("https://api.quantvibe.app", Some("qv_test_supersecret123".into()))
                .unwrap();
        let dbg = format!("{client:?}");
        assert!(!dbg.contains("qv_test_supersecret123"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn encode_segment_prevents_path_traversal() {
        assert_eq!(encode_segment(".."), "%2E%2E");
        assert_eq!(encode_segment("."), "%2E");
        assert_eq!(encode_segment("../admin"), "..%2Fadmin");
        assert_eq!(encode_segment("BRK.B"), "BRK.B");
    }

    #[test]
    fn parses_402_intel_subscription_required_and_falls_back_cleanly() {
        let err = parse_subscription_required_error(
            "/api/v1/platform/quotes?symbols=SPY",
            r#"{"error":{"code":"intel_subscription_required","message":"Enable Real-Time L1 pack","pack_id":"realtime_ibkr_l1","pack_name":"Real-Time IBKR L1","monthly_price_usd":15.0,"upgrade_url":"/account?tab=subscriptions"}}"#,
            &["qv_secret_123456"],
        );
        match &err {
            QuantVibeClientError::SubscriptionRequired(info) => {
                assert_eq!(info.pack_id, "realtime_ibkr_l1");
                assert_eq!(info.pack_name, "Real-Time IBKR L1");
                assert_eq!(info.monthly_price_usd, Some(15.0));
                assert_eq!(info.upgrade_url, "/account?tab=subscriptions");
                assert!(info.message.contains("Real-Time L1"));
            }
            other => panic!("expected SubscriptionRequired, got {other:?}"),
        }
        let rendered = err.to_string();
        assert!(rendered.contains("realtime_ibkr_l1"));
        assert!(rendered.contains("/account?tab=subscriptions"));

        // Malformed / non-JSON 402 body still parses without panic and redacts secrets
        let fallback = parse_subscription_required_error(
            "/api/v1/platform/ground-truth/NVDA",
            "payment required token=qv_secret_123456",
            &["qv_secret_123456"],
        );
        let fallback_str = fallback.to_string();
        assert!(!fallback_str.contains("qv_secret_123456"));
        assert!(fallback_str.contains("/account?tab=subscriptions"));
    }

    #[test]
    fn local_only_allows_anonymous_platform_reads_while_cloud_fails_closed() {
        // Default Allowlist against cloud host without API key MUST fail closed (even if flag set).
        let cloud_no_key = QuantVibeClient::new_with_policy(
            "https://api.quantvibe.app",
            None,
            UploadPolicy::Allowlist,
            &[],
        )
        .unwrap()
        .with_local_anonymous_reads(true);
        assert!(!cloud_no_key.has_api_key());
        assert!(!cloud_no_key.is_local_platform_target());
        assert!(!cloud_no_key.allows_platform_reads());

        // Pure standalone LocalOnly without `QUANTVIBE_LOCAL_ONLY=1` / anonymous-reads opt-in
        // preserves zero platform calls.
        let standalone_local = QuantVibeClient::new_with_policy(
            "http://127.0.0.1:8501",
            None,
            UploadPolicy::LocalOnly,
            &[],
        )
        .unwrap();
        assert!(!standalone_local.allows_platform_reads());

        // Explicit QUANTVIBE_LOCAL_ONLY=1 targeting local QuantVibe Platform enables
        // anonymous read-only intel/template calls without requiring a cloud API key.
        for local_url in [
            "http://127.0.0.1:8501",
            "http://quant-ui:8501",
            "http://192.168.1.50:8501",
        ] {
            let mut cfg = crate::config::AgentConfig {
                api_base_url: local_url.to_string(),
                mcp_base_url: local_url.to_string(),
                ..Default::default()
            };
            let mut env = std::collections::BTreeMap::new();
            env.insert("QUANTVIBE_LOCAL_ONLY".to_string(), "1".to_string());
            cfg.apply_env_map(&env).unwrap();
            let local_client = QuantVibeClient::from_config(&cfg, None).unwrap();
            assert!(!local_client.has_api_key());
            assert!(local_client.is_local_platform_target());
            assert!(local_client.allows_platform_reads());
            assert!(!local_client.is_cloud_subscriber());
        }

        // LocalOnly targeting any public/cloud host MUST still fail closed at construction.
        assert!(QuantVibeClient::new_with_policy(
            "https://api.quantvibe.app",
            None,
            UploadPolicy::LocalOnly,
            &[],
        )
        .is_err());

        // Cloud host WITH an API key allows platform reads normally.
        let cloud_with_key = QuantVibeClient::new_with_policy(
            "https://api.quantvibe.app",
            Some("qv_agent_valid_key_123456".into()),
            UploadPolicy::Allowlist,
            &[],
        )
        .unwrap();
        assert!(cloud_with_key.allows_platform_reads());
        assert!(cloud_with_key.is_cloud_subscriber());
    }

    #[tokio::test]
    async fn trigger_strategy_review_posts_bearer_request_and_parses_outcomes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for body_json in [
                r#"{"ok":true,"status":"completed","agent_id":"ag_rev_1","review":{"review_id":"srev_1","headline":"Tighten stops"}}"#,
                r#"{"ok":true,"status":"skipped_not_due","agent_id":"ag_rev_1","next_due_at_utc":"2026-12-09T21:00:00Z","retry_after_seconds":17900}"#,
            ] {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&buf[..n]);
                assert!(req_str.starts_with("POST /api/v1/platform/agents/ag_rev_1/strategy-reviews/trigger "));
                assert!(req_str.contains("authorization: Bearer qv_agent_test_key_012345")
                    || req_str.contains("Authorization: Bearer qv_agent_test_key_012345"));
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_json.len(),
                    body_json
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let client = QuantVibeClient::new_with_policy(
            format!("http://{addr}"),
            Some("qv_agent_test_key_012345".into()),
            UploadPolicy::LocalOnly,
            &[],
        )
        .unwrap();

        let r1 = client.trigger_strategy_review("ag_rev_1").await.unwrap();
        assert!(r1.ok);
        assert_eq!(r1.status, "completed");
        assert!(r1.review.is_some());

        let r2 = client.trigger_strategy_review("ag_rev_1").await.unwrap();
        assert!(r2.ok);
        assert_eq!(r2.status, "skipped_not_due");
        assert_eq!(r2.retry_after_seconds, 17900);
    }

    #[test]
    fn parse_watchlist_parses_strategy_pool_items_and_preserves_legacy_compat() {
        let rich = serde_json::json!({
            "agent_id": "ag_1",
            "symbols": ["AAPL", "NVDA", "AVGO"],
            "manual_symbols": ["AAPL"],
            "strategy_pool_items": [
                {
                    "symbol": "nvda",
                    "strategy_slug": "system-quant-momentum-leaders",
                    "strategy_version": "1.0.0",
                    "strategy_name": "Quant Momentum Leaders",
                    "score": 88.45,
                    "signal_reason": "3M +31.2%, 1M +11.4%, RSI 62.1, above SMA50/200",
                    "as_of_utc": "2026-12-09T18:00:00Z"
                },
                {
                    "symbol": "AVGO",
                    "strategy_slug": "system-quant-semiconductor-leaders",
                    "strategy_version": "1.0.0",
                    "strategy_name": "Quant Semiconductor & AI Leaders",
                    "score": 82.10,
                    "signal_reason": "3M +24.0%, above SMA50/200",
                    "as_of_utc": "2026-12-09T18:00:00Z"
                }
            ],
            "bound_strategies": [
                {
                    "template_slug": "system-quant-momentum-leaders",
                    "name": "Quant Momentum Leaders",
                    "is_system": true,
                    "pinned_version": "",
                    "max_symbols": 10,
                    "enabled": true
                }
            ],
            "focus_categories": ["semiconductors_ai"],
            "focus_strategy": "momentum"
        });
        let parsed = parse_agent_watchlist_and_focus_value(&rich);
        assert_eq!(parsed.symbols, vec!["AAPL", "NVDA", "AVGO"]);
        assert_eq!(parsed.manual_symbols, vec!["AAPL"]);
        assert_eq!(parsed.strategy_pool_items.len(), 2);
        assert_eq!(parsed.strategy_pool_items[0].symbol, "NVDA");
        assert_eq!(
            parsed.strategy_pool_items[0].strategy_slug,
            "system-quant-momentum-leaders"
        );
        assert!((parsed.strategy_pool_items[0].score - 88.45).abs() < 1e-6);
        assert_eq!(parsed.bound_strategies.len(), 1);
        assert!(parsed.bound_strategies[0].is_system);

        // Legacy payload from older QuantVibe server lacking strategy pool fields
        let legacy = serde_json::json!({
            "watchlist": ["msft", "soxl"],
            "focus_categories": ["megacap_tech"],
            "focus_strategy": "short_term_alpha"
        });
        let parsed_legacy = parse_agent_watchlist_and_focus_value(&legacy);
        assert_eq!(parsed_legacy.symbols, vec!["MSFT", "SOXL"]);
        assert!(parsed_legacy.manual_symbols.is_empty());
        assert!(parsed_legacy.strategy_pool_items.is_empty());
        assert!(parsed_legacy.bound_strategies.is_empty());
        assert_eq!(parsed_legacy.focus_strategy, "short_term_alpha");
    }
}
