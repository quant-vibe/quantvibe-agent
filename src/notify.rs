//! Opt-in NotifyHub client for `quant-agent` supporting gRPC-Web Protobuf (default) and JSON REST
//! with canonical `sha256=` HMAC-SHA256 signing, HTTPS SSRF protection, zero redirects, and
//! strict secret redaction.

use crate::config::{AgentConfig, ExecutionEnv};
use crate::dlp::redact_secrets;
use crate::engine::CycleSummary;
use crate::quantvibe_client::is_loopback_host;
use chrono::Utc;
use hmac::{Hmac, Mac};
use prost::Message;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;
use url::Url;

type HmacSha256 = Hmac<Sha256>;

pub const SEND_NOTIFICATION_RPC_PATH: &str = "/notifyhub.v1.NotifyHubService/SendNotification";
pub const JSON_NOTIFICATIONS_PATH: &str = "/v1/notifications";
pub const NOTIFY_HUB_AUTO_TRADE_EVENT_TYPE: &str = "quant.auto_trade";
pub const NOTIFY_HUB_AUTO_TRADE_CATEGORY: &str = "auto_trade";

#[derive(Clone, PartialEq, Message)]
struct ChannelTargetProto {
    #[prost(string, tag = "1")]
    channel: String,
    #[prost(string, tag = "2")]
    credential_id: String,
    #[prost(string, tag = "3")]
    credential_name: String,
    #[prost(string, tag = "4")]
    target: String,
    #[prost(string, tag = "5")]
    overrides_json: String,
}

#[derive(Clone, PartialEq, Message)]
struct SendNotificationRequestProto {
    #[prost(string, tag = "1")]
    tenant_id: String,
    #[prost(string, tag = "2")]
    user_id: String,
    #[prost(string, tag = "3")]
    idempotency_key: String,
    #[prost(string, tag = "4")]
    dedup_key: String,
    #[prost(uint32, tag = "5")]
    dedup_window_seconds: u32,
    #[prost(string, tag = "6")]
    event_type: String,
    #[prost(string, tag = "7")]
    category: String,
    #[prost(string, tag = "8")]
    severity: String,
    #[prost(string, tag = "9")]
    title: String,
    #[prost(string, tag = "10")]
    body: String,
    #[prost(string, tag = "11")]
    payload_json: String,
    #[prost(btree_map = "string, string", tag = "12")]
    tags: BTreeMap<String, String>,
    #[prost(string, tag = "13")]
    deep_link: String,
    #[prost(message, repeated, tag = "14")]
    channels: Vec<ChannelTargetProto>,
    #[prost(bool, tag = "15")]
    bypass_preferences: bool,
    #[prost(bool, tag = "16")]
    bypass_quiet_hours: bool,
    #[prost(bool, tag = "17")]
    sync: bool,
    #[prost(string, tag = "18")]
    route_name: String,
}

#[derive(Clone, PartialEq, Message)]
struct SendNotificationResponseProto {
    #[prost(string, tag = "1")]
    notification_id: String,
    #[prost(string, tag = "2")]
    status: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyHubTransport {
    GrpcWeb,
    Json,
}

impl NotifyHubTransport {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" | "rest" | "http" => Self::Json,
            _ => Self::GrpcWeb,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::GrpcWeb => "grpc-web",
            Self::Json => "json",
        }
    }
}

#[derive(Clone)]
pub struct NotifyHubConfig {
    pub base_url: String,
    pub api_key: String,
    pub hmac_secret: Option<String>,
    pub tenant_id: String,
    pub route_name: String,
    pub deep_link: String,
    pub transport: NotifyHubTransport,
    pub allow_loopback: bool,
}

impl fmt::Debug for NotifyHubConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotifyHubConfig")
            .field("base_url", &self.base_url)
            .field("has_api_key", &!self.api_key.trim().is_empty())
            .field("has_hmac_secret", &self.hmac_secret.is_some())
            .field("tenant_id", &self.tenant_id)
            .field("transport", &self.transport.as_str())
            .finish()
    }
}

impl NotifyHubConfig {
    /// Load opt-in NotifyHub configuration from environment variables.
    /// Returns `None` unless BOTH `QUANT_NOTIFY_HUB_API_KEY` (or `NOTIFY_HUB_API_KEY`) AND an
    /// explicit `QUANT_NOTIFY_HUB_BASE_URL` (or `NOTIFY_HUB_BASE_URL`) are configured.
    pub fn from_env() -> Option<Self> {
        let non_empty = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let api_key = non_empty("QUANT_NOTIFY_HUB_API_KEY")
            .or_else(|| non_empty("NOTIFY_HUB_API_KEY"))?;
        let Some(raw_base_url) = non_empty("QUANT_NOTIFY_HUB_BASE_URL")
            .or_else(|| non_empty("NOTIFY_HUB_BASE_URL"))
        else {
            tracing::warn!(
                "ignoring NotifyHub configuration: QUANT_NOTIFY_HUB_BASE_URL (or NOTIFY_HUB_BASE_URL) must be set explicitly"
            );
            return None;
        };
        let base_url = raw_base_url.trim_end_matches('/').to_string();
        if validate_notify_url(&base_url, false).is_err() {
            tracing::warn!(
                base_url = %base_url,
                "ignoring NotifyHub configuration: base URL failed HTTPS validation"
            );
            return None;
        }
        let hmac_secret = non_empty("QUANT_NOTIFY_HUB_HMAC_SECRET")
            .or_else(|| non_empty("NOTIFY_HUB_HMAC_SECRET"));
        let tenant_id = non_empty("QUANT_NOTIFY_HUB_TENANT_ID")
            .or_else(|| non_empty("NOTIFY_HUB_TENANT_ID"))
            .unwrap_or_else(|| "default".to_string());
        let route_name = non_empty("QUANT_NOTIFY_HUB_ROUTE_NAME").unwrap_or_default();
        let deep_link = non_empty("QUANT_NOTIFY_HUB_DEEP_LINK")
            .or_else(|| non_empty("QUANT_LIVE_CONTROL_UI_URL"))
            .unwrap_or_default();
        let transport = non_empty("QUANT_NOTIFY_HUB_TRANSPORT")
            .or_else(|| non_empty("NOTIFY_HUB_TRANSPORT"))
            .map(|v| NotifyHubTransport::parse(&v))
            .unwrap_or(NotifyHubTransport::GrpcWeb);

        Some(Self {
            base_url,
            api_key,
            hmac_secret,
            tenant_id,
            route_name,
            deep_link,
            transport,
            allow_loopback: false,
        })
    }
}

#[derive(Debug, Clone)]
pub struct NotifyEvent {
    pub idempotency_key: String,
    pub event_type: String,
    pub sub_event: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub body: String,
    pub symbols: Vec<String>,
    pub bypass_quiet_hours: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct NotifyDeliveryReceipt {
    pub ok: bool,
    pub transport: String,
    pub status_code: Option<u16>,
    pub detail: String,
}

fn validate_notify_url(raw: &str, allow_loopback: bool) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed).map_err(|e| format!("invalid URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL must not contain userinfo credentials".to_string());
    }
    if parsed.host_str().is_none() {
        return Err("URL missing host".to_string());
    }
    let loopback = is_loopback_host(&parsed);
    if loopback && !allow_loopback {
        return Err("loopback NotifyHub URL is forbidden in production".to_string());
    }
    if !loopback && parsed.scheme() != "https" {
        return Err("NotifyHub URL must use https://".to_string());
    }
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("unsupported NotifyHub URL scheme".to_string());
    }
    Ok(trimmed.to_string())
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn sign_hmac_canonical(secret: &str, ts: i64, method: &str, path: &str, body_part: &str) -> String {
    let canonical = format!("{ts}.{}.{path}.{body_part}", method.to_ascii_uppercase());
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(canonical.as_bytes());
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

fn encode_grpc_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(0x00);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_grpc_web_response(bytes: &[u8]) -> (Option<Vec<u8>>, Option<i32>, Option<String>) {
    let mut pos = 0usize;
    let mut payload: Option<Vec<u8>> = None;
    let mut grpc_status: Option<i32> = None;
    let mut grpc_message: Option<String> = None;
    while pos + 5 <= bytes.len() {
        let flag = bytes[pos];
        let len = u32::from_be_bytes([
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
            bytes[pos + 4],
        ]) as usize;
        pos += 5;
        if pos + len > bytes.len() {
            break;
        }
        let frame = &bytes[pos..pos + len];
        pos += len;
        if flag == 0x00 {
            payload = Some(frame.to_vec());
        } else if (flag & 0x80) != 0 {
            let text = String::from_utf8_lossy(frame);
            for line in text.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    let kl = k.trim().to_ascii_lowercase();
                    let val = v.trim();
                    if kl == "grpc-status" {
                        grpc_status = val.parse::<i32>().ok();
                    } else if kl == "grpc-message" {
                        grpc_message = Some(val.to_string());
                    }
                }
            }
        }
    }
    (payload, grpc_status, grpc_message)
}

fn build_notify_tags_and_payload(
    cfg: &NotifyHubConfig,
    ev: &NotifyEvent,
) -> (BTreeMap<String, String>, serde_json::Value) {
    let mut tags = BTreeMap::new();
    tags.insert("source".to_string(), "quant-agent".to_string());
    if !ev.sub_event.trim().is_empty() {
        tags.insert("sub_event".to_string(), ev.sub_event.trim().to_string());
    }
    if !ev.symbols.is_empty() {
        tags.insert("symbols".to_string(), ev.symbols.join(","));
    }
    if !cfg.route_name.is_empty() {
        tags.insert("route".to_string(), cfg.route_name.clone());
    }
    let payload = json!({
        "source": "quant-agent",
        "category": ev.category,
        "event_type": ev.event_type,
        "sub_event": ev.sub_event,
        "symbols": ev.symbols,
    });
    (tags, payload)
}

fn build_send_notification_proto(
    cfg: &NotifyHubConfig,
    ev: &NotifyEvent,
    safe_title: &str,
    safe_body: &str,
    tags: BTreeMap<String, String>,
    payload_json: String,
) -> SendNotificationRequestProto {
    SendNotificationRequestProto {
        tenant_id: cfg.tenant_id.clone(),
        user_id: String::new(),
        idempotency_key: ev.idempotency_key.clone(),
        dedup_key: String::new(),
        dedup_window_seconds: 0,
        event_type: ev.event_type.clone(),
        category: ev.category.clone(),
        severity: ev.severity.clone(),
        title: safe_title.chars().take(250).collect(),
        body: safe_body.chars().take(4000).collect(),
        payload_json,
        tags,
        deep_link: cfg.deep_link.clone(),
        channels: Vec::new(),
        bypass_preferences: false,
        bypass_quiet_hours: ev.bypass_quiet_hours,
        sync: false,
        route_name: cfg.route_name.clone(),
    }
}

pub async fn dispatch_notification(
    cfg: &NotifyHubConfig,
    ev: &NotifyEvent,
) -> NotifyDeliveryReceipt {
    let base = match validate_notify_url(&cfg.base_url, cfg.allow_loopback) {
        Ok(b) => b,
        Err(e) => {
            return NotifyDeliveryReceipt {
                ok: false,
                transport: cfg.transport.as_str().to_string(),
                status_code: None,
                detail: e,
            };
        }
    };

    let mut extra_secrets: Vec<&str> = vec![cfg.api_key.as_str()];
    if let Some(ref h) = cfg.hmac_secret {
        extra_secrets.push(h.as_str());
    }

    let safe_title = redact_secrets(&ev.title, &extra_secrets);
    let safe_body = redact_secrets(&ev.body, &extra_secrets);

    let (tags, payload_val) = build_notify_tags_and_payload(cfg, ev);
    let payload_json = payload_val.to_string();

    let client = match reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("quant-agent-notify/0.1")
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return NotifyDeliveryReceipt {
                ok: false,
                transport: cfg.transport.as_str().to_string(),
                status_code: None,
                detail: format!("HTTP client error: {e}"),
            };
        }
    };

    let ts = Utc::now().timestamp();
    let mut headers = HeaderMap::new();
    if let Ok(mut auth_val) = HeaderValue::from_str(&format!("Bearer {}", cfg.api_key.trim())) {
        auth_val.set_sensitive(true);
        headers.insert(AUTHORIZATION, auth_val);
    }
    if !ev.idempotency_key.trim().is_empty() {
        if let Ok(v) = HeaderValue::from_str(ev.idempotency_key.trim()) {
            headers.insert("Idempotency-Key", v);
        }
    }

    let (url, wire_body) = match cfg.transport {
        NotifyHubTransport::GrpcWeb => {
            let proto = build_send_notification_proto(
                cfg,
                ev,
                &safe_title,
                &safe_body,
                tags,
                payload_json,
            );
            let framed = encode_grpc_frame(&proto.encode_to_vec());
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/grpc-web+proto"),
            );
            headers.insert(
                ACCEPT,
                HeaderValue::from_static("application/grpc-web+proto"),
            );
            headers.insert("X-Grpc-Web", HeaderValue::from_static("1"));
            if let Some(ref hmac_sec) = cfg.hmac_secret {
                let body_hash = sha256_hex(&framed);
                let sig = sign_hmac_canonical(
                    hmac_sec.trim(),
                    ts,
                    "POST",
                    SEND_NOTIFICATION_RPC_PATH,
                    &format!("sha256:{body_hash}"),
                );
                if let Ok(v) = HeaderValue::from_str(&ts.to_string()) {
                    headers.insert("X-Notify-Timestamp", v);
                }
                if let Ok(v) = HeaderValue::from_str(&sig) {
                    headers.insert("X-Notify-Signature", v);
                }
                if let Ok(v) = HeaderValue::from_str(&body_hash) {
                    headers.insert("X-Notify-Body-Sha256", v);
                }
            }
            (format!("{base}{SEND_NOTIFICATION_RPC_PATH}"), framed)
        }
        NotifyHubTransport::Json => {
            let raw_json = json!({
                "tenantId": cfg.tenant_id,
                "idempotencyKey": ev.idempotency_key,
                "eventType": ev.event_type,
                "category": ev.category,
                "severity": ev.severity,
                "title": safe_title,
                "body": safe_body,
                "payload": payload_val,
                "deepLink": cfg.deep_link,
                "tags": tags,
                "bypassQuietHours": ev.bypass_quiet_hours,
            })
            .to_string();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
            if let Some(ref hmac_sec) = cfg.hmac_secret {
                let sig = sign_hmac_canonical(
                    hmac_sec.trim(),
                    ts,
                    "POST",
                    JSON_NOTIFICATIONS_PATH,
                    &raw_json,
                );
                if let Ok(v) = HeaderValue::from_str(&ts.to_string()) {
                    headers.insert("X-Notify-Timestamp", v);
                }
                if let Ok(v) = HeaderValue::from_str(&sig) {
                    headers.insert("X-Notify-Signature", v);
                }
            }
            (format!("{base}{JSON_NOTIFICATIONS_PATH}"), raw_json.into_bytes())
        }
    };

    match client.post(&url).headers(headers).body(wire_body).send().await {
        Ok(resp) => {
            let status_code = resp.status().as_u16();
            let hdr_grpc_status = resp
                .headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<i32>().ok());
            let hdr_grpc_msg = resp
                .headers()
                .get("grpc-message")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let bytes = resp.bytes().await.unwrap_or_default();
            if !(200..300).contains(&status_code) {
                let snippet = String::from_utf8_lossy(&bytes);
                return NotifyDeliveryReceipt {
                    ok: false,
                    transport: cfg.transport.as_str().to_string(),
                    status_code: Some(status_code),
                    detail: redact_secrets(&format!("HTTP {status_code}: {snippet}"), &extra_secrets)
                        .chars()
                        .take(240)
                        .collect(),
                };
            }
            match cfg.transport {
                NotifyHubTransport::GrpcWeb => {
                    let (payload, trailer_status, trailer_msg) = decode_grpc_web_response(&bytes);
                    let code = trailer_status.or(hdr_grpc_status).unwrap_or(0);
                    if code != 0 {
                        let msg = trailer_msg
                            .or(hdr_grpc_msg)
                            .unwrap_or_else(|| format!("gRPC error {code}"));
                        return NotifyDeliveryReceipt {
                            ok: false,
                            transport: "grpc-web".to_string(),
                            status_code: Some(status_code),
                            detail: redact_secrets(&format!("grpc-status={code}: {msg}"), &extra_secrets),
                        };
                    }
                    let detail = payload
                        .as_deref()
                        .and_then(|p| SendNotificationResponseProto::decode(p).ok())
                        .map(|r| format!("grpc-status=0 id={} status={}", r.notification_id, r.status))
                        .unwrap_or_else(|| "grpc-status=0".to_string());
                    NotifyDeliveryReceipt {
                        ok: true,
                        transport: "grpc-web".to_string(),
                        status_code: Some(status_code),
                        detail,
                    }
                }
                NotifyHubTransport::Json => NotifyDeliveryReceipt {
                    ok: true,
                    transport: "json".to_string(),
                    status_code: Some(status_code),
                    detail: format!("HTTP {status_code}"),
                },
            }
        }
        Err(e) => NotifyDeliveryReceipt {
            ok: false,
            transport: cfg.transport.as_str().to_string(),
            status_code: None,
            detail: redact_secrets(&format!("request failed: {e}"), &extra_secrets),
        },
    }
}

/// Parse comma-separated internal cluster hostnames allowed for plaintext `http://` Bark URLs
/// from `QUANT_BARK_ALLOWED_INTERNAL_HOSTS` (empty by default).
pub fn parse_bark_allowed_internal_hosts(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| {
            !s.is_empty()
                && !s.contains('*')
                && !s.contains('/')
                && !s.contains(':')
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        })
        .collect()
}

/// Opt-in Bark push configuration loaded from `QUANT_BARK_URL`.
#[derive(Clone)]
pub struct BarkConfig {
    pub push_url: String,
    pub preview: String,
    pub deep_link: String,
    pub allow_loopback: bool,
    pub allowed_internal_hosts: Vec<String>,
}

impl std::fmt::Debug for BarkConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BarkConfig")
            .field("preview", &self.preview)
            .field("deep_link", &self.deep_link)
            .field("allowed_internal_hosts", &self.allowed_internal_hosts)
            .finish()
    }
}

impl BarkConfig {
    pub fn from_env() -> Option<Self> {
        let raw = std::env::var("QUANT_BARK_URL").ok()?;
        let trimmed = raw.trim().trim_end_matches('/').to_string();
        if trimmed.is_empty() {
            return None;
        }
        let allowed_internal_hosts = parse_bark_allowed_internal_hosts(
            std::env::var("QUANT_BARK_ALLOWED_INTERNAL_HOSTS")
                .ok()
                .as_deref(),
        );
        let preview =
            validate_and_mask_bark_url(&trimmed, false, &allowed_internal_hosts).ok()?;
        let deep_link = std::env::var("QUANT_LIVE_CONTROL_UI_URL")
            .or_else(|_| std::env::var("QUANT_PUBLIC_BASE_URL"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
            .unwrap_or_default();
        Some(Self {
            push_url: trimmed,
            preview,
            deep_link,
            allow_loopback: false,
            allowed_internal_hosts,
        })
    }
}

fn validate_and_mask_bark_url(
    raw: &str,
    allow_loopback: bool,
    allowed_internal_hosts: &[String],
) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed).map_err(|e| format!("invalid Bark URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Bark URL must not contain userinfo credentials".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "Bark URL missing host".to_string())?
        .to_ascii_lowercase();
    let segs: Vec<&str> = parsed
        .path()
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if segs.is_empty() {
        return Err("Bark URL must include a device key path segment".to_string());
    }
    let loopback = is_loopback_host(&parsed);
    let is_internal_bark = allowed_internal_hosts.iter().any(|h| h == &host);
    match parsed.scheme() {
        "https" => {
            if loopback && !allow_loopback {
                return Err("loopback Bark URL is forbidden in production".to_string());
            }
        }
        "http" => {
            if loopback {
                if !allow_loopback {
                    return Err("loopback Bark URL is forbidden in production".to_string());
                }
            } else if !is_internal_bark {
                return Err(format!(
                    "plaintext http:// Bark host `{host}` is not listed in QUANT_BARK_ALLOWED_INTERNAL_HOSTS"
                ));
            }
        }
        other => return Err(format!("unsupported Bark URL scheme `{other}`")),
    }
    let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
    Ok(format!("{}://{}{}/•••", parsed.scheme(), host, port_part))
}

/// Dispatch a [`NotifyEvent`] to Bark (`POST <QUANT_BARK_URL>`).
pub async fn dispatch_bark_notification(cfg: &BarkConfig, ev: &NotifyEvent) -> NotifyDeliveryReceipt {
    if let Err(e) =
        validate_and_mask_bark_url(&cfg.push_url, cfg.allow_loopback, &cfg.allowed_internal_hosts)
    {
        return NotifyDeliveryReceipt {
            ok: false,
            transport: "bark".to_string(),
            status_code: None,
            detail: e,
        };
    }
    let client = match reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return NotifyDeliveryReceipt {
                ok: false,
                transport: "bark".to_string(),
                status_code: None,
                detail: format!("http client init failed: {e}"),
            }
        }
    };
    let level = match ev.severity.to_ascii_lowercase().as_str() {
        "critical" | "high" => "timeSensitive",
        _ => "active",
    };
    let mut payload = json!({
        "title": ev.title,
        "body": ev.body,
        "group": "QuantVibe Live",
        "level": level,
    });
    if !cfg.deep_link.is_empty() {
        payload["url"] = serde_json::Value::String(cfg.deep_link.clone());
    }
    let secrets = [cfg.push_url.as_str()];
    match client
        .post(&cfg.push_url)
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json")
        .json(&payload)
        .send()
        .await
    {
        Ok(resp) => {
            let status_code = resp.status().as_u16();
            let bytes = resp.bytes().await.unwrap_or_default();
            if (200..300).contains(&status_code) {
                NotifyDeliveryReceipt {
                    ok: true,
                    transport: "bark".to_string(),
                    status_code: Some(status_code),
                    detail: format!("HTTP {status_code} ({})", cfg.preview),
                }
            } else {
                let snippet = String::from_utf8_lossy(&bytes);
                NotifyDeliveryReceipt {
                    ok: false,
                    transport: "bark".to_string(),
                    status_code: Some(status_code),
                    detail: redact_secrets(&format!("HTTP {status_code}: {snippet}"), &secrets)
                        .chars()
                        .take(240)
                        .collect(),
                }
            }
        }
        Err(e) => NotifyDeliveryReceipt {
            ok: false,
            transport: "bark".to_string(),
            status_code: None,
            detail: redact_secrets(&format!("bark request failed: {e}"), &secrets),
        },
    }
}

/// Dispatch an event to all configured push destinations (NotifyHub and/or Bark).
pub async fn dispatch_all_configured(ev: &NotifyEvent) -> Vec<NotifyDeliveryReceipt> {
    let mut receipts = Vec::new();
    if let Some(nh_cfg) = NotifyHubConfig::from_env() {
        receipts.push(dispatch_notification(&nh_cfg, ev).await);
    }
    if let Some(bark_cfg) = BarkConfig::from_env() {
        receipts.push(dispatch_bark_notification(&bark_cfg, ev).await);
    }
    receipts
}

/// Dispatch best-effort NotifyHub / Bark alerts after a daemon cycle completes (never blocks trading).
pub async fn notify_cycle_summary(config: &AgentConfig, summary: &CycleSummary) {
    let nh_opt = NotifyHubConfig::from_env();
    let bark_opt = BarkConfig::from_env();
    if nh_opt.is_none() && bark_opt.is_none() {
        return;
    }
    let is_live = config.execution_env == ExecutionEnv::Live;
    let env_tag = if is_live { "LIVE" } else { "PAPER" };

    // 1. Pending human approvals
    if !summary.orders_pending_approval.is_empty() {
        let mut syms = Vec::new();
        let mut lines = Vec::new();
        for rec in &summary.orders_pending_approval {
            syms.push(rec.order.symbol.clone());
            lines.push(format!(
                "- {} {} {} {} (${}) [{}]",
                rec.order.side.as_wire_str(),
                rec.order.quantity,
                rec.order.symbol,
                rec.order.order_type.as_wire_str(),
                rec.notional_usd,
                rec.intent_id
            ));
        }
        let ev = NotifyEvent {
            idempotency_key: format!("qv-agent:appr:{}", summary.run_id),
            event_type: NOTIFY_HUB_AUTO_TRADE_EVENT_TYPE.to_string(),
            sub_event: "agent.approval_required".to_string(),
            category: NOTIFY_HUB_AUTO_TRADE_CATEGORY.to_string(),
            severity: "high".to_string(),
            title: format!(
                "[{env_tag} APPROVAL REQUIRED] {} queued {} order(s)",
                config.agent_id,
                summary.orders_pending_approval.len()
            ),
            body: format!(
                "Agent `{}` queued {} order(s) for human review (NAV ${}):\n{}",
                config.agent_id,
                summary.orders_pending_approval.len(),
                summary.post_trade_snapshot.equity_nav,
                lines.join("\n")
            ),
            symbols: syms,
            bypass_quiet_hours: is_live,
        };
        if let Some(ref nh_cfg) = nh_opt {
            let r = dispatch_notification(nh_cfg, &ev).await;
            tracing::info!(ok = r.ok, detail = %r.detail, "NotifyHub approval alert dispatched");
        }
        if let Some(ref bark_cfg) = bark_opt {
            let r = dispatch_bark_notification(bark_cfg, &ev).await;
            tracing::info!(ok = r.ok, detail = %r.detail, "Bark approval alert dispatched");
        }
    }

    // 2. Executed fills, resting order submissions, or delayed fills
    let has_activity = !summary.fills_executed.is_empty()
        || summary.orders_approved > 0
        || summary.delayed_fills_synced > 0;
    if has_activity {
        let mut syms: Vec<String> = summary
            .fills_executed
            .iter()
            .map(|f| f.symbol.clone())
            .collect();
        syms.sort();
        syms.dedup();
        let mut lines = Vec::new();
        for f in &summary.fills_executed {
            lines.push(format!(
                "- FILLED {} {} {} @ ${} (notional ${})",
                f.side.as_wire_str(),
                f.quantity,
                f.symbol,
                f.fill_price,
                f.notional
            ));
        }
        if summary.orders_pending > 0 {
            lines.push(format!(
                "- {} order(s) accepted by broker and working/resting",
                summary.orders_pending
            ));
        }
        if summary.delayed_fills_synced > 0 {
            lines.push(format!(
                "- {} delayed fill(s) settled and synced",
                summary.delayed_fills_synced
            ));
        }
        let body = format!(
            "Run `{}` ({}) · NAV: ${} · Realized P&L: ${} · Dexter: {}\n{}",
            summary.run_id,
            summary.template_slug,
            summary.post_trade_snapshot.equity_nav,
            summary.post_trade_snapshot.realized_pnl,
            if summary.dexter_report.passed { "PASS" } else { "BLOCKED" },
            lines.join("\n")
        );
        let ev = NotifyEvent {
            idempotency_key: format!("qv-agent:trade:{}", summary.run_id),
            event_type: NOTIFY_HUB_AUTO_TRADE_EVENT_TYPE.to_string(),
            sub_event: "agent.trade_activity".to_string(),
            category: NOTIFY_HUB_AUTO_TRADE_CATEGORY.to_string(),
            severity: "high".to_string(),
            title: format!(
                "[{env_tag} TRADE] {} · approved={}, fills={}, resting={}",
                config.agent_id,
                summary.orders_approved,
                summary.fills_executed.len() + summary.delayed_fills_synced,
                summary.orders_pending
            ),
            body,
            symbols: syms,
            bypass_quiet_hours: is_live,
        };
        if let Some(ref nh_cfg) = nh_opt {
            let r = dispatch_notification(nh_cfg, &ev).await;
            tracing::info!(ok = r.ok, detail = %r.detail, "NotifyHub trade activity alert dispatched");
        }
        if let Some(ref bark_cfg) = bark_opt {
            let r = dispatch_bark_notification(bark_cfg, &ev).await;
            tracing::info!(ok = r.ok, detail = %r.detail, "Bark trade activity alert dispatched");
        }
    } else if !summary.dexter_report.passed && summary.orders_proposed > 0 {
        let ev = NotifyEvent {
            idempotency_key: format!("qv-agent:dexter:{}", summary.run_id),
            event_type: NOTIFY_HUB_AUTO_TRADE_EVENT_TYPE.to_string(),
            sub_event: "agent.dexter_blocked".to_string(),
            category: NOTIFY_HUB_AUTO_TRADE_CATEGORY.to_string(),
            severity: "high".to_string(),
            title: format!(
                "[{env_tag} DEXTER BLOCKED] {} blocked {} proposed order(s)",
                config.agent_id, summary.orders_proposed
            ),
            body: format!(
                "Run `{}` failed Dexter <= 1.0% grounding check (score={:.3}). NAV: ${}.",
                summary.run_id,
                summary.dexter_report.grounding_score,
                summary.post_trade_snapshot.equity_nav
            ),
            symbols: Vec::new(),
            bypass_quiet_hours: false,
        };
        if let Some(ref nh_cfg) = nh_opt {
            let r = dispatch_notification(nh_cfg, &ev).await;
            tracing::info!(ok = r.ok, detail = %r.detail, "NotifyHub Dexter block alert dispatched");
        }
        if let Some(ref bark_cfg) = bark_opt {
            let r = dispatch_bark_notification(bark_cfg, &ev).await;
            tracing::info!(ok = r.ok, detail = %r.detail, "Bark Dexter block alert dispatched");
        }
    }
}

/// Dispatch best-effort NotifyHub / Bark alert when a daemon cycle fails (e.g. timeout or broker outage).
pub async fn notify_cycle_failure(config: &AgentConfig, error_text: &str) {
    let nh_opt = NotifyHubConfig::from_env();
    let bark_opt = BarkConfig::from_env();
    if nh_opt.is_none() && bark_opt.is_none() {
        return;
    }
    let is_live = config.execution_env == ExecutionEnv::Live;
    let env_tag = if is_live { "LIVE" } else { "PAPER" };
    let ev = NotifyEvent {
        idempotency_key: format!(
            "qv-agent:err:{}:{}",
            config.agent_id,
            Utc::now().timestamp() / 300
        ),
        event_type: NOTIFY_HUB_AUTO_TRADE_EVENT_TYPE.to_string(),
        sub_event: "agent.cycle_failed".to_string(),
        category: NOTIFY_HUB_AUTO_TRADE_CATEGORY.to_string(),
        severity: if is_live { "critical" } else { "high" }.to_string(),
        title: format!("[{env_tag} CYCLE ERROR] {}", config.agent_id),
        body: format!(
            "Daemon cycle failed and will retry after interval ({}s):\n{}",
            config.interval_seconds,
            redact_secrets(error_text, &[])
        ),
        symbols: Vec::new(),
        bypass_quiet_hours: is_live,
    };
    if let Some(ref nh_cfg) = nh_opt {
        let r = dispatch_notification(nh_cfg, &ev).await;
        tracing::info!(ok = r.ok, detail = %r.detail, "NotifyHub cycle failure alert dispatched");
    }
    if let Some(ref bark_cfg) = bark_opt {
        let r = dispatch_bark_notification(bark_cfg, &ev).await;
        tracing::info!(ok = r.ok, detail = %r.detail, "Bark cycle failure alert dispatched");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bark_url_validation_requires_allowlist_for_internal_http_and_masks_key() {
        assert!(
            validate_and_mask_bark_url("http://push.internal:8080/my_device_secret_123", false, &[])
                .is_err()
        );
        let allowed = parse_bark_allowed_internal_hosts(Some("push.internal, *.bad, push.svc.local"));
        assert_eq!(allowed, vec!["push.internal", "push.svc.local"]);
        let masked = validate_and_mask_bark_url(
            "http://push.internal:8080/my_device_secret_123",
            false,
            &allowed,
        )
        .expect("allowlisted internal bark host permitted");
        assert_eq!(masked, "http://push.internal:8080/•••");
        assert!(!masked.contains("my_device_secret_123"));

        let https_masked =
            validate_and_mask_bark_url("https://api.day.app/my_device_secret_456", false, &[])
                .expect("public https bark allowed");
        assert_eq!(https_masked, "https://api.day.app/•••");
        assert!(!https_masked.contains("my_device_secret_456"));

        assert!(validate_and_mask_bark_url("http://example.com/secret", false, &allowed).is_err());
        assert!(validate_and_mask_bark_url("https://api.day.app/", false, &[]).is_err());
    }

    #[test]
    fn notify_hub_proto_routes_quant_auto_trade_with_sub_event() {
        let cfg = NotifyHubConfig {
            base_url: "https://notify.example.com".to_string(),
            api_key: "nhk_test_key".to_string(),
            hmac_secret: None,
            tenant_id: "default".to_string(),
            route_name: String::new(),
            deep_link: "https://trader.example.com".to_string(),
            transport: NotifyHubTransport::GrpcWeb,
            allow_loopback: false,
        };
        let ev = NotifyEvent {
            idempotency_key: "qv-agent:test:ag_live-personal:uuid-1".to_string(),
            event_type: NOTIFY_HUB_AUTO_TRADE_EVENT_TYPE.to_string(),
            sub_event: "agent.test".to_string(),
            category: NOTIFY_HUB_AUTO_TRADE_CATEGORY.to_string(),
            severity: "high".to_string(),
            title: "[TEST] ag_live-personal Live Control Alert".to_string(),
            body: "Live test alert".to_string(),
            symbols: vec!["MSFT".to_string()],
            bypass_quiet_hours: true,
        };
        let (tags, payload_val) = build_notify_tags_and_payload(&cfg, &ev);
        let proto = build_send_notification_proto(
            &cfg,
            &ev,
            &ev.title,
            &ev.body,
            tags,
            payload_val.to_string(),
        );
        assert_eq!(proto.event_type, "quant.auto_trade");
        assert_eq!(proto.category, "auto_trade");
        assert_eq!(proto.severity, "high");
        assert_eq!(proto.dedup_key, "");
        assert_eq!(proto.tags.get("sub_event").map(String::as_str), Some("agent.test"));
        let parsed: serde_json::Value = serde_json::from_str(&proto.payload_json).unwrap();
        assert_eq!(parsed["sub_event"], "agent.test");
    }
}
