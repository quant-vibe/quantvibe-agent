use crate::adapters::{
    parse_adapter_decision_json, AdapterDecision, AdapterError, CycleContext, DecisionAdapter,
};
use crate::dlp::redact_secrets;
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

const DEFAULT_TIMEOUT_SECS: u64 = 120;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// External local MCP agent adapter.
/// Supports either:
/// 1. Reading a local JSON decision file (`QUANT_AGENT_DECISION_FILE`), OR
/// 2. Serving a strictly loopback-only (`127.0.0.1` / `::1`) local HTTP intake where an
///    external agent pulls read-only context (`GET /context`) + read-only QuantVibe MCP tools
///    (`quant-agent mcp-serve`) and submits a JSON decision (`POST /decision`) without ever
///    seeing broker credentials.
#[derive(Clone)]
pub struct McpExternalAdapter {
    bind_addr: String,
    decision_file: Option<PathBuf>,
    auth_token: String,
    timeout: Duration,
}

impl fmt::Debug for McpExternalAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpExternalAdapter")
            .field("bind_addr", &self.bind_addr)
            .field("decision_file", &self.decision_file)
            .field("auth_token", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl McpExternalAdapter {
    pub fn new(bind_addr: impl Into<String>, decision_file: Option<PathBuf>) -> Self {
        let env_file = decision_file.or_else(|| {
            std::env::var("QUANT_AGENT_DECISION_FILE")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
        });
        let timeout_secs = std::env::var("QUANT_AGENT_MCP_EXTERNAL_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_TIMEOUT_SECS);
        let auth_token = std::env::var("QUANT_AGENT_MCP_EXTERNAL_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()));
        Self {
            bind_addr: bind_addr.into(),
            decision_file: env_file,
            auth_token,
            timeout: Duration::from_secs(timeout_secs),
        }
    }

    pub fn with_auth_token(mut self, token: impl Into<String>) -> Self {
        let trimmed = token.into().trim().to_string();
        if !trimmed.is_empty() {
            self.auth_token = trimmed;
        }
        self
    }

    pub fn auth_token(&self) -> &str {
        &self.auth_token
    }

    pub fn validate_loopback_addr(bind_addr: &str) -> Result<SocketAddr, AdapterError> {
        let addr: SocketAddr = bind_addr
            .parse()
            .map_err(|e| AdapterError::Configuration(format!("invalid bind addr `{bind_addr}`: {e}")))?;
        if !addr.ip().is_loopback() {
            return Err(AdapterError::NonLoopbackBind(bind_addr.to_string()));
        }
        Ok(addr)
    }
}

fn is_loopback_host_header(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix("[::1]") {
        return rest.is_empty()
            || rest
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok());
    }
    let (h, port_opt) = match trimmed.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (trimmed, None),
    };
    if let Some(p) = port_opt {
        if p.parse::<u16>().is_err() {
            return false;
        }
    }
    h == "127.0.0.1" || h.eq_ignore_ascii_case("localhost")
}

/// Enforces P1-2 CSRF, DNS-rebinding, Content-Type, and Bearer auth guards on loopback HTTP requests.
fn validate_loopback_request_security(
    req: &SimpleHttpRequest,
    expected_token: &str,
    require_json_content_type: bool,
) -> Result<(), (u16, &'static str, &'static str)> {
    // 1. Reject DNS-rebinding non-loopback Host headers
    let Some(host) = req.headers.get("host") else {
        return Err((403, "Forbidden", r#"{"accepted":false,"error":"missing Host header"}"#));
    };
    if !is_loopback_host_header(host) {
        return Err((
            403,
            "Forbidden",
            r#"{"accepted":false,"error":"non-loopback Host header rejected"}"#,
        ));
    }

    // 2. Reject browser CSRF Origin header unconditionally
    if req.headers.contains_key("origin") {
        return Err((
            403,
            "Forbidden",
            r#"{"accepted":false,"error":"browser Origin header rejected"}"#,
        ));
    }

    // 3. Reject cross-site / browser-initiated Sec-Fetch-Site headers
    if let Some(sfs) = req.headers.get("sec-fetch-site") {
        if !sfs.trim().eq_ignore_ascii_case("none") {
            return Err((
                403,
                "Forbidden",
                r#"{"accepted":false,"error":"browser Sec-Fetch-Site header rejected"}"#,
            ));
        }
    }

    // 4. Require constant-time verified Authorization: Bearer <token>
    let Some(auth) = req.headers.get("authorization") else {
        return Err((
            401,
            "Unauthorized",
            r#"{"accepted":false,"error":"missing Authorization Bearer token"}"#,
        ));
    };
    let supplied = auth
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| auth.trim().strip_prefix("bearer "))
        .unwrap_or("")
        .trim();
    if supplied.is_empty()
        || !bool::from(supplied.as_bytes().ct_eq(expected_token.as_bytes()))
    {
        return Err((
            401,
            "Unauthorized",
            r#"{"accepted":false,"error":"invalid Bearer token"}"#,
        ));
    }

    // 5. Require explicit application/json Content-Type on mutating POST /decision
    if require_json_content_type {
        let ct_ok = req.headers.get("content-type").is_some_and(|ct| {
            ct.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        });
        if !ct_ok {
            return Err((
                403,
                "Forbidden",
                r#"{"accepted":false,"error":"Content-Type must be application/json"}"#,
            ));
        }
    }

    Ok(())
}

#[async_trait]
impl DecisionAdapter for McpExternalAdapter {
    async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
        if let Some(ref path) = self.decision_file {
            let raw = fs::read_to_string(path)?;
            return parse_adapter_decision_json(&raw, ctx, "mcp_external");
        }

        let addr = Self::validate_loopback_addr(&self.bind_addr)?;
        let listener = TcpListener::bind(addr).await?;
        let context_json = serde_json::to_string(ctx)
            .map_err(|e| AdapterError::Parse(e.to_string()))?;

        tracing::info!(
            bind = %listener.local_addr()?,
            "mcp_external intake listening on loopback (GET /context, POST /decision)"
        );

        let deadline = tokio::time::Instant::now() + self.timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(AdapterError::Timeout(format!(
                    "no POST /decision received within {}s",
                    self.timeout.as_secs()
                )));
            }

            let accept_res = tokio::time::timeout(remaining, listener.accept()).await;
            let (mut stream, _) = match accept_res {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => return Err(AdapterError::Io(e)),
                Err(_) => {
                    return Err(AdapterError::Timeout(format!(
                        "no POST /decision received within {}s",
                        self.timeout.as_secs()
                    )));
                }
            };

            let read_remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if read_remaining.is_zero() {
                return Err(AdapterError::Timeout(format!(
                    "no POST /decision received within {}s",
                    self.timeout.as_secs()
                )));
            }
            let req = match tokio::time::timeout(read_remaining, read_http_request(&mut stream)).await
            {
                Ok(Ok(r)) => r,
                Ok(Err(HttpReadError::PayloadTooLarge)) => {
                    let _ = write_http_response(
                        &mut stream,
                        413,
                        "Payload Too Large",
                        r#"{"accepted":false,"error":"request body exceeds 4 MiB limit"}"#,
                    )
                    .await;
                    continue;
                }
                Ok(Err(HttpReadError::Malformed(reason))) => {
                    tracing::debug!(reason = %reason, "ignored malformed loopback HTTP request");
                    let _ = write_http_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        r#"{"accepted":false,"error":"malformed HTTP request"}"#,
                    )
                    .await;
                    continue;
                }
                Ok(Err(HttpReadError::Io(err))) => {
                    tracing::debug!(error = %err, "loopback HTTP read I/O error");
                    continue;
                }
                Err(_) => {
                    return Err(AdapterError::Timeout(format!(
                        "timed out reading loopback HTTP request within {}s",
                        self.timeout.as_secs()
                    )));
                }
            };

            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/health") => {
                    write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        r#"{"status":"ok","mode":"mcp_external"}"#,
                    )
                    .await?;
                }
                ("GET", "/context") => {
                    if let Err((code, reason, body)) =
                        validate_loopback_request_security(&req, &self.auth_token, false)
                    {
                        write_http_response(&mut stream, code, reason, body).await?;
                        continue;
                    }
                    write_http_response(&mut stream, 200, "OK", &context_json).await?;
                }
                ("POST", "/decision") => {
                    if let Err((code, reason, body)) =
                        validate_loopback_request_security(&req, &self.auth_token, true)
                    {
                        write_http_response(&mut stream, code, reason, body).await?;
                        continue;
                    }
                    match parse_adapter_decision_json(&req.body, ctx, "mcp_external") {
                        Ok(decision) => {
                            write_http_response(
                                &mut stream,
                                200,
                                "OK",
                                r#"{"accepted":true}"#,
                            )
                            .await?;
                            return Ok(decision);
                        }
                        Err(err) => {
                            let body = serde_json::json!({
                                "accepted": false,
                                "error": redact_secrets(&err.to_string(), &[&self.auth_token])
                            })
                            .to_string();
                            write_http_response(&mut stream, 400, "Bad Request", &body).await?;
                        }
                    }
                }
                _ => {
                    write_http_response(
                        &mut stream,
                        404,
                        "Not Found",
                        r#"{"error":"use GET /health, GET /context, or POST /decision"}"#,
                    )
                    .await?;
                }
            }
        }
    }

    fn name(&self) -> &'static str {
        "mcp_external"
    }
}

struct SimpleHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: String,
}

enum HttpReadError {
    PayloadTooLarge,
    Malformed(String),
    Io(std::io::Error),
}

impl From<std::io::Error> for HttpReadError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

async fn read_http_request<S: AsyncReadExt + Unpin>(
    stream: &mut S,
) -> Result<SimpleHttpRequest, HttpReadError> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(HttpReadError::Malformed(
                "unexpected EOF reading HTTP request".into(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(HttpReadError::PayloadTooLarge);
        }
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_text.lines();
    let request_line = lines
        .next()
        .ok_or_else(|| HttpReadError::Malformed("missing HTTP request line".into()))?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_uppercase();
    let path = parts
        .next()
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/")
        .to_string();

    let mut headers = BTreeMap::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let key_lower = key.to_ascii_lowercase();
            let val = v.trim().to_string();
            if key_lower == "content-length" {
                let len = val
                    .parse::<usize>()
                    .map_err(|_| HttpReadError::Malformed("invalid Content-Length".into()))?;
                if len > MAX_BODY_BYTES {
                    return Err(HttpReadError::PayloadTooLarge);
                }
                content_length = Some(len);
            } else if key_lower == "transfer-encoding"
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.insert(key_lower, val);
        }
    }

    let body = if is_chunked {
        let mut raw_body = buf[header_end..].to_vec();
        loop {
            if let Some(decoded) = try_decode_chunked(&raw_body)? {
                break String::from_utf8_lossy(&decoded).to_string();
            }
            if raw_body.len() > MAX_BODY_BYTES + 65_536 {
                return Err(HttpReadError::PayloadTooLarge);
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(HttpReadError::Malformed("truncated chunked body".into()));
            }
            raw_body.extend_from_slice(&chunk[..n]);
        }
    } else {
        let expected = content_length.unwrap_or(0);
        while buf.len() < header_end + expected {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.len().saturating_sub(header_end) > MAX_BODY_BYTES {
                return Err(HttpReadError::PayloadTooLarge);
            }
        }
        let body_end = (header_end + expected).min(buf.len());
        String::from_utf8_lossy(&buf[header_end..body_end]).to_string()
    };

    Ok(SimpleHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn try_decode_chunked(data: &[u8]) -> Result<Option<Vec<u8>>, HttpReadError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(crlf_rel) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_line = std::str::from_utf8(&data[pos..pos + crlf_rel])
            .map_err(|_| HttpReadError::Malformed("non-UTF8 chunk size".into()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpReadError::Malformed("invalid hex chunk size".into()))?;
        pos += crlf_rel + 2;
        if chunk_size == 0 {
            if data.len() < pos + 2 {
                return Ok(None);
            }
            return Ok(Some(out));
        }
        if out.len().saturating_add(chunk_size) > MAX_BODY_BYTES {
            return Err(HttpReadError::PayloadTooLarge);
        }
        if data.len() < pos + chunk_size + 2 {
            return Ok(None);
        }
        out.extend_from_slice(&data[pos..pos + chunk_size]);
        pos += chunk_size;
        if &data[pos..pos + 2] != b"\r\n" {
            return Err(HttpReadError::Malformed(
                "missing CRLF after chunk payload".into(),
            ));
        }
        pos += 2;
    }
}

async fn write_http_response<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    status: u16,
    reason: &str,
    body: &str,
) -> Result<(), std::io::Error> {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_loopback_bind_addresses() {
        assert!(McpExternalAdapter::validate_loopback_addr("127.0.0.1:8787").is_ok());
        assert!(McpExternalAdapter::validate_loopback_addr("[::1]:8787").is_ok());
        assert!(matches!(
            McpExternalAdapter::validate_loopback_addr("0.0.0.0:8787"),
            Err(AdapterError::NonLoopbackBind(_))
        ));
        assert!(matches!(
            McpExternalAdapter::validate_loopback_addr("192.168.1.50:8787"),
            Err(AdapterError::NonLoopbackBind(_))
        ));
    }

    #[tokio::test]
    async fn read_http_request_supports_chunked_and_rejects_oversized_bodies() {
        let raw_chunked = b"POST /decision HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\nA\r\n{\"orders\":\r\n3\r\n[]}\r\n0\r\n\r\n";
        let mut cursor = std::io::Cursor::new(&raw_chunked[..]);
        let req = read_http_request(&mut cursor).await.ok().unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/decision");
        assert_eq!(req.body, r#"{"orders":[]}"#);

        let huge_header =
            b"POST /decision HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999999\r\n\r\n";
        let mut huge_cursor = std::io::Cursor::new(&huge_header[..]);
        assert!(matches!(
            read_http_request(&mut huge_cursor).await,
            Err(HttpReadError::PayloadTooLarge)
        ));
    }

    #[test]
    fn p1_2_csrf_dns_rebinding_content_type_and_bearer_auth_guards() {
        let token = "test-secret-token-123456";
        let make_req = |headers: &[(&str, &str)]| SimpleHttpRequest {
            method: "POST".into(),
            path: "/decision".into(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), (*v).to_string()))
                .collect(),
            body: r#"{"orders":[]}"#.into(),
        };

        // Valid request passes
        let good = make_req(&[
            ("Host", "127.0.0.1:8787"),
            ("Authorization", "Bearer test-secret-token-123456"),
            ("Content-Type", "application/json"),
        ]);
        assert!(validate_loopback_request_security(&good, token, true).is_ok());

        // Cross-site Origin -> 403
        let with_origin = make_req(&[
            ("Host", "127.0.0.1:8787"),
            ("Origin", "https://evil.example"),
            ("Authorization", "Bearer test-secret-token-123456"),
            ("Content-Type", "application/json"),
        ]);
        assert_eq!(
            validate_loopback_request_security(&with_origin, token, true)
                .unwrap_err()
                .0,
            403
        );

        // Sec-Fetch-Site: cross-site -> 403
        let cross_site = make_req(&[
            ("Host", "127.0.0.1:8787"),
            ("Sec-Fetch-Site", "cross-site"),
            ("Authorization", "Bearer test-secret-token-123456"),
            ("Content-Type", "application/json"),
        ]);
        assert_eq!(
            validate_loopback_request_security(&cross_site, token, true)
                .unwrap_err()
                .0,
            403
        );

        // Content-Type: text/plain -> 403
        let text_plain = make_req(&[
            ("Host", "127.0.0.1:8787"),
            ("Authorization", "Bearer test-secret-token-123456"),
            ("Content-Type", "text/plain"),
        ]);
        assert_eq!(
            validate_loopback_request_security(&text_plain, token, true)
                .unwrap_err()
                .0,
            403
        );

        // DNS rebinding Host -> 403
        let bad_host = make_req(&[
            ("Host", "evil.example:8787"),
            ("Authorization", "Bearer test-secret-token-123456"),
            ("Content-Type", "application/json"),
        ]);
        assert_eq!(
            validate_loopback_request_security(&bad_host, token, true)
                .unwrap_err()
                .0,
            403
        );

        // Bad or missing Bearer token -> 401
        let bad_auth = make_req(&[
            ("Host", "127.0.0.1:8787"),
            ("Authorization", "Bearer wrong-token"),
            ("Content-Type", "application/json"),
        ]);
        assert_eq!(
            validate_loopback_request_security(&bad_auth, token, true)
                .unwrap_err()
                .0,
            401
        );
    }

    #[test]
    fn debug_redacts_mcp_external_auth_token() {
        let secret = "mcp-ext-canary-token-9988776655";
        let adapter = McpExternalAdapter::new("127.0.0.1:8787", None).with_auth_token(secret);
        let dbg = format!("{adapter:?}");
        assert!(
            !dbg.contains(secret),
            "McpExternalAdapter Debug leaked auth_token: {dbg}"
        );
        assert!(dbg.contains("[REDACTED]"));
    }
}
