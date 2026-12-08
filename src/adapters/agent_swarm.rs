use crate::adapters::codex::build_sanitized_child_env;
use crate::adapters::{
    compact_desk_cards_for_prompt, decision_output_contract_prompt, parse_adapter_decision_json,
    unprotected_holdings_prompt_banner, wash_sale_cooldown_prompt_banner, AdapterDecision,
    AdapterError, CycleContext, DecisionAdapter,
};
use crate::dlp::{redact_secrets, scan_text, DlpScanMode};
use crate::quantvibe_client::{
    assert_no_broker_headers, is_docker_internal_host, is_loopback_host, is_rfc1918_or_ula,
};
use async_trait::async_trait;
use prost::Message;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde_json::json;
use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};
use url::{Host, Url};

pub const PROTOBUF_CONTENT_TYPE: &str = "application/x-protobuf";
pub const DEFAULT_CODEX_SWARM_ENDPOINT: &str = "http://agent-codex:7778";
pub const DEFAULT_ACP_SWARM_ENDPOINT: &str = "http://agent-acp:7777";
const DEFAULT_SWARM_TIMEOUT_SECS: u64 = 180;
const DEFAULT_POLL_INTERVAL_MS: u64 = 250;
const RPC_SUBMIT_TASK_PATH: &str = "/agent_swarm.v1.AgentSwarmService/SubmitTask";
const RPC_GET_TASK_PATH: &str = "/agent_swarm.v1.AgentSwarmService/GetTask";
const RPC_CANCEL_TASK_PATH: &str = "/agent_swarm.v1.AgentSwarmService/CancelTask";
const RPC_CLOSE_SESSION_PATH: &str = "/agent_swarm.v1.AgentSwarmService/CloseSession";
const RPC_GET_POOL_STATUS_PATH: &str = "/agent_swarm.v1.AgentSwarmService/GetPoolStatus";

/// Wire-exact `agent_swarm.v1` Protobuf messages matching `agent-swarm/proto/agent_swarm/v1/swarm.proto`.
pub mod pb {
    use prost::{Enumeration, Message};
    use std::collections::BTreeMap;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
    #[repr(i32)]
    pub enum HarnessKind {
        Unspecified = 0,
        AcpV1 = 1,
        Codex = 2,
        ClaudeCode = 3,
        OpenCode = 4,
        Goose = 5,
        Custom = 6,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
    #[repr(i32)]
    pub enum SandboxTier {
        Unspecified = 0,
        LocalProcess = 1,
        OsSandbox = 2,
        Container = 3,
        MicroVm = 4,
        K8sSandbox = 5,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
    #[repr(i32)]
    pub enum WorkspaceIsolation {
        Unspecified = 0,
        EphemeralWorktree = 1,
        CleanScratch = 2,
        SharedReadOnly = 3,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
    #[repr(i32)]
    pub enum PayerMode {
        Unspecified = 0,
        ManagedApi = 1,
        ByokApi = 2,
        NativeSubscription = 3,
        Local = 4,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
    #[repr(i32)]
    pub enum OnMissing {
        Unspecified = 0,
        Fail = 1,
        ImportCapsuleToFresh = 2,
        StartFresh = 3,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
    #[repr(i32)]
    pub enum TaskStatus {
        Unspecified = 0,
        Completed = 1,
        Failed = 2,
        Cancelled = 3,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
    #[repr(i32)]
    pub enum TaskState {
        Unspecified = 0,
        Queued = 1,
        Running = 2,
        Completed = 3,
        Failed = 4,
        Cancelled = 5,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
    #[repr(i32)]
    pub enum TurnRole {
        Unspecified = 0,
        System = 1,
        User = 2,
        Assistant = 3,
        Tool = 4,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
    #[repr(i32)]
    pub enum ImportMode {
        Unspecified = 0,
        NativeResume = 1,
        PromptEnvelope = 2,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
    #[repr(i32)]
    pub enum SlotState {
        Unspecified = 0,
        Idle = 1,
        Busy = 2,
        Draining = 3,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Harness {
        #[prost(enumeration = "HarnessKind", tag = "1")]
        pub kind: i32,
        #[prost(string, tag = "2")]
        pub custom_name: String,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct HarnessCapabilities {
        #[prost(bool, tag = "1")]
        pub streaming: bool,
        #[prost(bool, tag = "2")]
        pub native_resume: bool,
        #[prost(bool, tag = "3")]
        pub persistent_process: bool,
        #[prost(bool, tag = "4")]
        pub cooperative_cancel: bool,
        #[prost(bool, tag = "5")]
        pub permission_requests: bool,
        #[prost(bool, tag = "6")]
        pub mcp_servers: bool,
        #[prost(bool, tag = "7")]
        pub native_capsule_import: bool,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct ReuseSession {
        #[prost(string, tag = "1")]
        pub session_id: String,
        #[prost(uint64, optional, tag = "2")]
        pub expected_fence: Option<u64>,
        #[prost(enumeration = "OnMissing", tag = "3")]
        pub on_missing: i32,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct FreshSession {
        #[prost(bool, optional, tag = "1")]
        pub reuse_warm_sandbox: Option<bool>,
        #[prost(enumeration = "WorkspaceIsolation", tag = "2")]
        pub workspace_mode: i32,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct FreshSandbox {
        #[prost(enumeration = "SandboxTier", tag = "1")]
        pub min_tier: i32,
        #[prost(bool, optional, tag = "2")]
        pub teardown_on_complete: Option<bool>,
    }

    pub mod session_policy {
        use super::{FreshSandbox, FreshSession, ReuseSession};
        use prost::Oneof;

        #[derive(Clone, PartialEq, Oneof)]
        pub enum Mode {
            #[prost(message, tag = "1")]
            ReuseSession(ReuseSession),
            #[prost(message, tag = "2")]
            FreshSession(FreshSession),
            #[prost(message, tag = "3")]
            FreshSandbox(FreshSandbox),
        }
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct SessionPolicy {
        #[prost(oneof = "session_policy::Mode", tags = "1, 2, 3")]
        pub mode: Option<session_policy::Mode>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct CapsuleTurn {
        #[prost(enumeration = "TurnRole", tag = "1")]
        pub role: i32,
        #[prost(string, tag = "2")]
        pub content: String,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct SessionCapsule {
        #[prost(uint32, tag = "1")]
        pub version: u32,
        #[prost(string, tag = "2")]
        pub session_id: String,
        #[prost(message, optional, tag = "3")]
        pub source_harness: Option<Harness>,
        #[prost(uint64, tag = "4")]
        pub fence: u64,
        #[prost(uint64, tag = "5")]
        pub exported_at_ms: u64,
        #[prost(message, repeated, tag = "6")]
        pub turns: Vec<CapsuleTurn>,
        #[prost(string, optional, tag = "7")]
        pub summary: Option<String>,
        #[prost(string, optional, tag = "8")]
        pub native_handle: Option<String>,
        #[prost(string, optional, tag = "9")]
        pub workspace_ref: Option<String>,
        #[prost(btree_map = "string, string", tag = "10")]
        pub metadata: BTreeMap<String, String>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct LossReport {
        #[prost(message, optional, tag = "1")]
        pub source_harness: Option<Harness>,
        #[prost(message, optional, tag = "2")]
        pub target_harness: Option<Harness>,
        #[prost(enumeration = "ImportMode", tag = "3")]
        pub mode: i32,
        #[prost(uint64, tag = "4")]
        pub turns_carried: u64,
        #[prost(uint64, tag = "5")]
        pub turns_dropped: u64,
        #[prost(bool, tag = "6")]
        pub native_state_dropped: bool,
        #[prost(string, repeated, tag = "7")]
        pub notes: Vec<String>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Usage {
        #[prost(uint64, tag = "1")]
        pub input_tokens: u64,
        #[prost(uint64, tag = "2")]
        pub output_tokens: u64,
        #[prost(uint64, tag = "3")]
        pub cached_input_tokens: u64,
        #[prost(uint64, tag = "4")]
        pub cost_micro_usd: u64,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct TaskRequest {
        #[prost(string, tag = "1")]
        pub task_id: String,
        #[prost(string, optional, tag = "2")]
        pub tenant_id: Option<String>,
        #[prost(message, optional, tag = "3")]
        pub harness: Option<Harness>,
        #[prost(message, repeated, tag = "4")]
        pub fallback_harnesses: Vec<Harness>,
        #[prost(string, tag = "5")]
        pub prompt: String,
        #[prost(message, optional, tag = "6")]
        pub policy: Option<SessionPolicy>,
        #[prost(bool, tag = "7")]
        pub multi_tenant: bool,
        #[prost(enumeration = "SandboxTier", optional, tag = "8")]
        pub min_tier: Option<i32>,
        #[prost(message, optional, tag = "9")]
        pub required_capabilities: Option<HarnessCapabilities>,
        #[prost(int32, tag = "10")]
        pub priority: i32,
        #[prost(string, optional, tag = "11")]
        pub model: Option<String>,
        #[prost(string, optional, tag = "12")]
        pub workspace: Option<String>,
        #[prost(btree_map = "string, string", tag = "13")]
        pub env: BTreeMap<String, String>,
        #[prost(uint64, optional, tag = "14")]
        pub timeout_ms: Option<u64>,
        #[prost(uint64, optional, tag = "15")]
        pub budget_micro_usd: Option<u64>,
        #[prost(enumeration = "PayerMode", tag = "16")]
        pub payer: i32,
        #[prost(message, optional, tag = "17")]
        pub capsule: Option<SessionCapsule>,
        #[prost(btree_map = "string, string", tag = "18")]
        pub metadata: BTreeMap<String, String>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct TaskResult {
        #[prost(string, tag = "1")]
        pub task_id: String,
        #[prost(string, tag = "2")]
        pub session_id: String,
        #[prost(string, tag = "3")]
        pub slot_id: String,
        #[prost(message, optional, tag = "4")]
        pub harness: Option<Harness>,
        #[prost(enumeration = "SandboxTier", tag = "5")]
        pub tier: i32,
        #[prost(enumeration = "TaskStatus", tag = "6")]
        pub status: i32,
        #[prost(string, tag = "7")]
        pub output: String,
        #[prost(string, optional, tag = "8")]
        pub error: Option<String>,
        #[prost(uint64, tag = "9")]
        pub fence: u64,
        #[prost(message, optional, tag = "10")]
        pub usage: Option<Usage>,
        #[prost(string, optional, tag = "11")]
        pub auth_slot: Option<String>,
        #[prost(message, optional, tag = "12")]
        pub loss_report: Option<LossReport>,
        #[prost(uint64, tag = "13")]
        pub last_event_seq: u64,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct ApiError {
        #[prost(string, tag = "1")]
        pub code: String,
        #[prost(string, tag = "2")]
        pub message: String,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct TaskStatusResponse {
        #[prost(string, tag = "1")]
        pub task_id: String,
        #[prost(enumeration = "TaskState", tag = "2")]
        pub state: i32,
        #[prost(message, optional, tag = "3")]
        pub result: Option<TaskResult>,
        #[prost(message, optional, tag = "4")]
        pub error: Option<ApiError>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct SubmitTaskRequest {
        #[prost(message, optional, tag = "1")]
        pub task: Option<TaskRequest>,
        #[prost(bool, tag = "2")]
        pub wait: bool,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct SubmitTaskResponse {
        #[prost(string, tag = "1")]
        pub task_id: String,
        #[prost(string, tag = "2")]
        pub events_url: String,
        #[prost(string, tag = "3")]
        pub status_url: String,
        #[prost(message, optional, tag = "4")]
        pub result: Option<TaskResult>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct GetTaskRequest {
        #[prost(string, tag = "1")]
        pub task_id: String,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct CancelTaskRequest {
        #[prost(string, tag = "1")]
        pub task_id: String,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct CancelResponse {
        #[prost(bool, tag = "1")]
        pub cancelled: bool,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct CloseSessionRequest {
        #[prost(string, tag = "1")]
        pub session_id: String,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct CloseSessionResponse {
        #[prost(bool, tag = "1")]
        pub closed: bool,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct GetPoolStatusRequest {}

    #[derive(Clone, PartialEq, Message)]
    pub struct SlotStatus {
        #[prost(string, tag = "1")]
        pub slot_id: String,
        #[prost(message, optional, tag = "2")]
        pub harness: Option<Harness>,
        #[prost(enumeration = "SandboxTier", tag = "3")]
        pub tier: i32,
        #[prost(enumeration = "SlotState", tag = "4")]
        pub state: i32,
        #[prost(string, optional, tag = "5")]
        pub session_id: Option<String>,
        #[prost(uint64, tag = "6")]
        pub tasks_served: u64,
        #[prost(bool, tag = "7")]
        pub dedicated: bool,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct PoolStatus {
        #[prost(message, repeated, tag = "1")]
        pub slots: Vec<SlotStatus>,
        #[prost(uint64, tag = "2")]
        pub queue_depth: u64,
        #[prost(uint64, tag = "3")]
        pub live_sessions: u64,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SwarmHarness {
    #[default]
    Auto,
    Codex,
    Acp,
    ClaudeCode,
    OpenCode,
    Goose,
    Custom(String),
}

impl SwarmHarness {
    pub fn parse(raw: &str) -> Result<Self, AdapterError> {
        let trimmed = raw.trim();
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "" | "auto" => Ok(Self::Auto),
            "codex" => Ok(Self::Codex),
            "acp" | "acp_v1" | "acp-v1" => Ok(Self::Acp),
            "claude_code" | "claude-code" => Ok(Self::ClaudeCode),
            "open_code" | "open-code" | "opencode" => Ok(Self::OpenCode),
            "goose" => Ok(Self::Goose),
            _ if lower.starts_with("custom:") => {
                let name = trimmed[7..].trim();
                if name.is_empty() {
                    return Err(AdapterError::Configuration(
                        "swarm_harness `custom:<name>` requires a non-empty name".into(),
                    ));
                }
                Ok(Self::Custom(name.to_string()))
            }
            other => Err(AdapterError::Configuration(format!(
                "unsupported swarm_harness `{other}`; expected one of auto, codex, acp, claude_code, open_code, goose, custom:<name>"
            ))),
        }
    }

    pub fn as_str(&self) -> String {
        match self {
            Self::Auto => "auto".to_string(),
            Self::Codex => "codex".to_string(),
            Self::Acp => "acp_v1".to_string(),
            Self::ClaudeCode => "claude_code".to_string(),
            Self::OpenCode => "open_code".to_string(),
            Self::Goose => "goose".to_string(),
            Self::Custom(name) => format!("custom:{name}"),
        }
    }

    pub fn to_pb_harness(&self) -> pb::Harness {
        match self {
            Self::Auto | Self::Codex => pb::Harness {
                kind: pb::HarnessKind::Codex as i32,
                custom_name: String::new(),
            },
            Self::Acp => pb::Harness {
                kind: pb::HarnessKind::AcpV1 as i32,
                custom_name: String::new(),
            },
            Self::ClaudeCode => pb::Harness {
                kind: pb::HarnessKind::ClaudeCode as i32,
                custom_name: String::new(),
            },
            Self::OpenCode => pb::Harness {
                kind: pb::HarnessKind::OpenCode as i32,
                custom_name: String::new(),
            },
            Self::Goose => pb::Harness {
                kind: pb::HarnessKind::Goose as i32,
                custom_name: String::new(),
            },
            Self::Custom(name) => pb::Harness {
                kind: pb::HarnessKind::Custom as i32,
                custom_name: name.clone(),
            },
        }
    }

    fn from_pb_harness(pb_h: &pb::Harness) -> Option<Self> {
        match pb::HarnessKind::try_from(pb_h.kind).ok()? {
            pb::HarnessKind::AcpV1 => Some(Self::Acp),
            pb::HarnessKind::Codex => Some(Self::Codex),
            pb::HarnessKind::ClaudeCode => Some(Self::ClaudeCode),
            pb::HarnessKind::OpenCode => Some(Self::OpenCode),
            pb::HarnessKind::Goose => Some(Self::Goose),
            pb::HarnessKind::Custom => {
                let name = pb_h.custom_name.trim();
                if name.is_empty() {
                    None
                } else {
                    Some(Self::Custom(name.to_string()))
                }
            }
            pb::HarnessKind::Unspecified => None,
        }
    }
}

fn is_allowed_ipv4(ip: Ipv4Addr) -> bool {
    if ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
    {
        return false;
    }
    ip.is_loopback() || ip.is_private()
}

/// Validates `swarm_endpoint` against local/private-network SSRF policy:
/// permits ONLY `http://` or `https://` to loopback (`127.0.0.1`, `::1`, `localhost`),
/// RFC1918 / IPv6 ULA subnets, or single-label Docker Compose / `host.docker.internal` hosts.
/// Public internet domains, link-local IMDS (`169.254.0.0/16`), unspecified (`0.0.0.0`),
/// embedded credentials, query strings, fragments, and non-root paths are rejected fail-closed.
pub fn validate_swarm_endpoint(raw_url: &str) -> Result<Url, AdapterError> {
    let trimmed = raw_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(AdapterError::Configuration(
            "swarm_endpoint is required for agent_swarm adapter".into(),
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|e| {
        AdapterError::Configuration(format!(
            "invalid swarm_endpoint: {}",
            redact_secrets(&e.to_string(), &[])
        ))
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AdapterError::Configuration(
            "swarm_endpoint must not contain embedded userinfo credentials".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(AdapterError::Configuration(
            "swarm_endpoint must not contain query or fragment".into(),
        ));
    }
    let path = parsed.path();
    if !path.is_empty() && path != "/" {
        return Err(AdapterError::Configuration(format!(
            "swarm_endpoint must not contain a base path (`{path}`)"
        )));
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(AdapterError::Configuration(format!(
            "unsupported swarm_endpoint scheme `{scheme}`"
        )));
    }

    let allowed = match parsed.host() {
        Some(Host::Ipv4(ip)) => is_allowed_ipv4(ip),
        Some(Host::Ipv6(ip)) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                is_allowed_ipv4(mapped)
            } else {
                let is_link_local = (ip.segments()[0] & 0xffc0) == 0xfe80;
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !is_link_local
                    && (ip.is_loopback() || is_rfc1918_or_ula(&parsed))
            }
        }
        Some(Host::Domain(_)) => is_loopback_host(&parsed) || is_docker_internal_host(&parsed),
        None => false,
    };

    if !allowed {
        let host_disp = parsed.host_str().unwrap_or("<missing>");
        return Err(AdapterError::Configuration(format!(
            "swarm_endpoint host `{host_disp}` rejected by SSRF guard (only loopback, RFC1918/ULA private IPs, and single-label Compose hosts are allowed)"
        )));
    }

    Ok(parsed)
}

/// Strictly sanitized environment forwarded inside `TaskRequest.env` to `agent-swarm` sidecars.
/// Uses `build_sanitized_child_env` first and additionally strips local OS paths and all API tokens/keys
/// so broker credentials (`ALPACA_*`, `APCA_*`, `*BROKER*`) and host secrets never cross container boundaries.
pub fn build_sanitized_swarm_env(parent_env: &[(String, String)]) -> BTreeMap<String, String> {
    let mut env_map = BTreeMap::new();
    for (k, v) in build_sanitized_child_env(parent_env) {
        let upper = k.to_ascii_uppercase();
        if upper != "QUANTVIBE_API_BASE_URL" && upper != "QUANTVIBE_MCP_BASE_URL" {
            continue;
        }
        let report = scan_text(&v, DlpScanMode::ConfigFile);
        if report.passed && !v.trim().is_empty() {
            env_map.insert(k, v);
        }
    }
    env_map
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmHealthReport {
    pub endpoint: String,
    pub configured_harness: String,
    pub healthz_status: String,
    pub slots_total: usize,
    pub idle_slots: usize,
    pub busy_slots: usize,
    pub queue_depth: u64,
    pub live_sessions: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SwarmIsolationPolicy {
    /// Warm sandbox pool reuse with clean scratch workspace (`FreshSession`).
    #[default]
    SharedSandbox,
    /// Ephemeral per-session MicroVM torn down on completion (`FreshSandbox` with `SandboxTier::MicroVm`).
    PerSessionMicroVm,
}

impl SwarmIsolationPolicy {
    pub fn parse(raw: &str) -> Result<Self, AdapterError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "shared_sandbox" | "shared-sandbox" | "shared" | "warm" | "fresh_session" => {
                Ok(Self::SharedSandbox)
            }
            "per_session_microvm"
            | "per-session-microvm"
            | "microvm"
            | "micro_vm"
            | "fresh_sandbox" => Ok(Self::PerSessionMicroVm),
            other => Err(AdapterError::Configuration(format!(
                "unsupported swarm_isolation_policy `{other}`; expected shared_sandbox or per_session_microvm"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SharedSandbox => "shared_sandbox",
            Self::PerSessionMicroVm => "per_session_microvm",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwarmAdapterMode {
    Swarm,
    Codex,
    Acp,
}

impl SwarmAdapterMode {
    pub fn adapter_name(self) -> &'static str {
        match self {
            Self::Swarm => "agent_swarm",
            Self::Codex => "agent_codex",
            Self::Acp => "agent_acp",
        }
    }
}

/// Local BYOA `agent-swarm` Protobuf orchestrator adapter talking to `agent-codex` and/or
/// `agent-acp` sidecars (or on-demand ephemeral sandboxes via `agent-swarm`) over HTTP
/// `application/x-protobuf` (`agent_swarm.v1.AgentSwarmService`).
/// Sidecar containers hold ZERO broker credentials (`ALPACA_*` / `APCA_*` never transmitted).
pub struct AgentSwarmAdapter {
    mode: SwarmAdapterMode,
    endpoint: String,
    harness: SwarmHarness,
    model: Option<String>,
    auth_token: Option<String>,
    agent_ai_api_key: Option<String>,
    api_base_url: Option<String>,
    mcp_base_url: Option<String>,
    isolation_policy: SwarmIsolationPolicy,
    timeout: Duration,
    poll_interval: Duration,
    http: reqwest::Client,
}

impl fmt::Debug for AgentSwarmAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentSwarmAdapter")
            .field("mode", &self.mode)
            .field("endpoint", &self.endpoint)
            .field("harness", &self.harness)
            .field("model", &self.model)
            .field("auth_token", &self.auth_token.as_ref().map(|_| "[REDACTED]"))
            .field(
                "agent_ai_api_key",
                &self.agent_ai_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl AgentSwarmAdapter {
    pub fn new(
        mode: SwarmAdapterMode,
        endpoint: impl Into<String>,
        harness: SwarmHarness,
        model: Option<String>,
        auth_token: Option<String>,
    ) -> Result<Self, AdapterError> {
        let raw_endpoint = endpoint.into();
        let parsed = validate_swarm_endpoint(&raw_endpoint)?;
        let normalized = parsed.as_str().trim_end_matches('/').to_string();
        let cleaned_model = model.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let cleaned_token = auth_token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let effective_harness = match (mode, harness) {
            (SwarmAdapterMode::Codex, SwarmHarness::Auto) => SwarmHarness::Codex,
            (SwarmAdapterMode::Acp, SwarmHarness::Auto) => SwarmHarness::Acp,
            (_, other) => other,
        };

        let timeout_secs = std::env::var("QUANTVIBE_SWARM_TIMEOUT_SECS")
            .ok()
            .or_else(|| std::env::var("QUANT_AGENT_SWARM_TIMEOUT_SECS").ok())
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_SWARM_TIMEOUT_SECS);

        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs.min(300)))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        Ok(Self {
            mode,
            endpoint: normalized,
            harness: effective_harness,
            model: cleaned_model,
            auth_token: cleaned_token,
            agent_ai_api_key: None,
            api_base_url: None,
            mcp_base_url: None,
            isolation_policy: SwarmIsolationPolicy::SharedSandbox,
            timeout: Duration::from_secs(timeout_secs),
            poll_interval: Duration::from_millis(DEFAULT_POLL_INTERVAL_MS),
            http,
        })
    }

    pub fn with_quantvibe_endpoints(
        mut self,
        api_base_url: impl Into<String>,
        mcp_base_url: impl Into<String>,
    ) -> Self {
        let api = api_base_url.into().trim().to_string();
        let mcp = mcp_base_url.into().trim().to_string();
        if !api.is_empty() {
            self.api_base_url = Some(api);
        }
        if !mcp.is_empty() {
            self.mcp_base_url = Some(mcp);
        }
        self
    }

    /// Attaches the user's write-only Agent AI API key to be forwarded strictly to the
    /// local/private `agent-swarm` orchestrator (which injects it into ephemeral `agent-acp` /
    /// `agent-codex` sandboxes). Never logged, never sent to QuantVibe Cloud or broker gateways.
    pub fn with_agent_ai_api_key(mut self, api_key: Option<String>) -> Self {
        self.agent_ai_api_key = api_key
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    /// Configures sandbox isolation policy (`shared_sandbox` vs `per_session_microvm`).
    pub fn with_isolation_policy(mut self, policy: SwarmIsolationPolicy) -> Self {
        self.isolation_policy = policy;
        self
    }

    pub fn isolation_policy(&self) -> SwarmIsolationPolicy {
        self.isolation_policy
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(50));
        self
    }

    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval.max(Duration::from_millis(5));
        self
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn configured_harness(&self) -> &SwarmHarness {
        &self.harness
    }

    fn extra_secrets(&self) -> Vec<&str> {
        let mut out = Vec::with_capacity(2);
        if let Some(ref tok) = self.auth_token {
            out.push(tok.as_str());
        }
        if let Some(ref key) = self.agent_ai_api_key {
            out.push(key.as_str());
        }
        out
    }

    fn build_rpc_headers(&self) -> Result<HeaderMap, AdapterError> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(PROTOBUF_CONTENT_TYPE));
        headers.insert(ACCEPT, HeaderValue::from_static(PROTOBUF_CONTENT_TYPE));
        if let Some(ref token) = self.auth_token {
            let mut val = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|e| {
                AdapterError::Configuration(format!("invalid swarm auth token header: {e}"))
            })?;
            val.set_sensitive(true);
            headers.insert(AUTHORIZATION, val);
        }
        if let Some(ref ai_key) = self.agent_ai_api_key {
            let mut val = HeaderValue::from_str(ai_key).map_err(|e| {
                AdapterError::Configuration(format!("invalid agent AI API key header: {e}"))
            })?;
            val.set_sensitive(true);
            headers.insert("x-agent-ai-api-key", val);
        }
        assert_no_broker_headers(&headers)
            .map_err(|e| AdapterError::Configuration(e.to_string()))?;
        Ok(headers)
    }

    async fn call_protobuf<Req: Message, Resp: Message + Default>(
        &self,
        rpc_path: &str,
        req_msg: &Req,
    ) -> Result<Resp, AdapterError> {
        let url = format!("{}{}", self.endpoint, rpc_path);
        let headers = self.build_rpc_headers()?;
        let body_bytes = req_msg.encode_to_vec();
        let req = self
            .http
            .post(&url)
            .headers(headers)
            .body(body_bytes)
            .build()?;
        assert_no_broker_headers(req.headers())
            .map_err(|e| AdapterError::Configuration(e.to_string()))?;

        let resp = self
            .http
            .execute(req)
            .await
            .map_err(|e| AdapterError::Transport(e.without_url()))?;
        let status = resp.status();
        let is_pb = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| {
                ct.to_ascii_lowercase().starts_with(PROTOBUF_CONTENT_TYPE)
                    || ct.to_ascii_lowercase().starts_with("application/protobuf")
            });
        let raw_bytes = resp.bytes().await.unwrap_or_default();

        if !status.is_success() {
            let extra = self.extra_secrets();
            if is_pb {
                if let Ok(api_err) = pb::ApiError::decode(raw_bytes.as_ref()) {
                    let msg = redact_secrets(
                        &format!("{}: {}", api_err.code, api_err.message),
                        &extra,
                    );
                    return Err(AdapterError::HttpStatus {
                        status: status.as_u16(),
                        body: msg,
                    });
                }
            }
            let text = String::from_utf8_lossy(&raw_bytes);
            return Err(AdapterError::HttpStatus {
                status: status.as_u16(),
                body: redact_secrets(&text, &extra),
            });
        }

        Resp::decode(raw_bytes.as_ref()).map_err(|e| {
            AdapterError::Parse(format!("failed to decode protobuf `{rpc_path}` response: {e}"))
        })
    }

    pub async fn get_pool_status(&self) -> Result<pb::PoolStatus, AdapterError> {
        self.call_protobuf(RPC_GET_POOL_STATUS_PATH, &pb::GetPoolStatusRequest {})
            .await
    }

    /// Probes `/healthz` AND `/agent_swarm.v1.AgentSwarmService/GetPoolStatus` for `quant-agent doctor`.
    pub async fn probe_health(&self) -> Result<SwarmHealthReport, AdapterError> {
        let healthz_url = format!("{}/healthz", self.endpoint);
        let mut req_builder = self.http.get(&healthz_url);
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        assert_no_broker_headers(&headers)
            .map_err(|e| AdapterError::Configuration(e.to_string()))?;
        req_builder = req_builder.headers(headers);
        let resp = req_builder
            .send()
            .await
            .map_err(|e| AdapterError::Transport(e.without_url()))?;
        let status = resp.status();
        let body_text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            let extra = self.extra_secrets();
            return Err(AdapterError::HttpStatus {
                status: status.as_u16(),
                body: redact_secrets(&body_text, &extra),
            });
        }
        let healthz_status = serde_json::from_str::<serde_json::Value>(&body_text)
            .ok()
            .and_then(|v| {
                v.get("status")
                    .and_then(|s| s.as_str())
                    .map(ToString::to_string)
            })
            .unwrap_or_else(|| "ok".to_string());

        let pool = self.get_pool_status().await?;
        let slots_total = pool.slots.len();
        let idle_slots = pool
            .slots
            .iter()
            .filter(|s| s.state == pb::SlotState::Idle as i32)
            .count();
        let busy_slots = pool
            .slots
            .iter()
            .filter(|s| s.state == pb::SlotState::Busy as i32)
            .count();

        Ok(SwarmHealthReport {
            endpoint: self.endpoint.clone(),
            configured_harness: self.harness.as_str(),
            healthz_status,
            slots_total,
            idle_slots,
            busy_slots,
            queue_depth: pool.queue_depth,
            live_sessions: pool.live_sessions,
        })
    }

    async fn resolve_effective_harness(&self) -> (pb::Harness, Vec<pb::Harness>) {
        if self.harness != SwarmHarness::Auto {
            return (self.harness.to_pb_harness(), Vec::new());
        }
        if let Ok(pool) = self.get_pool_status().await {
            if let Some(idle_h) = pool
                .slots
                .iter()
                .filter(|s| s.state == pb::SlotState::Idle as i32)
                .filter_map(|s| s.harness.as_ref())
                .filter_map(SwarmHarness::from_pb_harness)
                .next()
            {
                return (idle_h.to_pb_harness(), Vec::new());
            }
            if let Some(any_h) = pool
                .slots
                .iter()
                .filter_map(|s| s.harness.as_ref())
                .filter_map(SwarmHarness::from_pb_harness)
                .next()
            {
                return (any_h.to_pb_harness(), Vec::new());
            }
        }
        let lower_ep = self.endpoint.to_ascii_lowercase();
        if lower_ep.contains("acp") {
            (
                SwarmHarness::Acp.to_pb_harness(),
                vec![SwarmHarness::Codex.to_pb_harness()],
            )
        } else {
            (
                SwarmHarness::Codex.to_pb_harness(),
                vec![SwarmHarness::Acp.to_pb_harness()],
            )
        }
    }

    async fn best_effort_close_session(&self, session_id: &str) {
        if session_id.trim().is_empty() {
            return;
        }
        let req = pb::CloseSessionRequest {
            session_id: session_id.to_string(),
        };
        if let Err(err) = self
            .call_protobuf::<_, pb::CloseSessionResponse>(RPC_CLOSE_SESSION_PATH, &req)
            .await
        {
            let extra = self.extra_secrets();
            let cleaned = redact_secrets(&err.to_string(), &extra);
            tracing::debug!(
                session_id = session_id,
                error = %cleaned,
                "best-effort agent-swarm CloseSession failed"
            );
        }
    }

    async fn best_effort_cancel_task(&self, task_id: &str) {
        if task_id.trim().is_empty() {
            return;
        }
        let req = pb::CancelTaskRequest {
            task_id: task_id.to_string(),
        };
        let _ = self
            .call_protobuf::<_, pb::CancelResponse>(RPC_CANCEL_TASK_PATH, &req)
            .await;
    }

    async fn await_task_completion(
        &self,
        task_id: &str,
        initial_result: Option<pb::TaskResult>,
    ) -> Result<pb::TaskResult, AdapterError> {
        if let Some(res) = initial_result {
            return Ok(res);
        }
        let deadline = Instant::now() + self.timeout;
        loop {
            let status_resp: pb::TaskStatusResponse = self
                .call_protobuf(
                    RPC_GET_TASK_PATH,
                    &pb::GetTaskRequest {
                        task_id: task_id.to_string(),
                    },
                )
                .await?;
            let state = pb::TaskState::try_from(status_resp.state).unwrap_or(pb::TaskState::Unspecified);
            match state {
                pb::TaskState::Completed => {
                    return status_resp.result.ok_or_else(|| {
                        AdapterError::Parse(format!(
                            "agent-swarm task `{task_id}` completed without result payload"
                        ))
                    });
                }
                pb::TaskState::Failed | pb::TaskState::Cancelled => {
                    if let Some(ref res) = status_resp.result {
                        self.best_effort_close_session(&res.session_id).await;
                    }
                    let extra = self.extra_secrets();
                    let detail = status_resp
                        .error
                        .map(|e| format!("{}: {}", e.code, e.message))
                        .or_else(|| status_resp.result.and_then(|r| r.error))
                        .unwrap_or_else(|| format!("task entered terminal state `{state:?}`"));
                    return Err(AdapterError::Process(format!(
                        "agent-swarm task `{task_id}` failed: {}",
                        redact_secrets(&detail, &extra)
                    )));
                }
                pb::TaskState::Queued | pb::TaskState::Running | pb::TaskState::Unspecified => {}
            }

            if Instant::now() >= deadline {
                self.best_effort_cancel_task(task_id).await;
                return Err(AdapterError::Timeout(format!(
                    "agent-swarm task `{task_id}` exceeded {:?}",
                    self.timeout
                )));
            }
            tokio::time::sleep(self.poll_interval).await;
        }
    }
}

pub fn build_swarm_prompt(ctx: &CycleContext, decision_mode: &str) -> Result<String, AdapterError> {
    let compact_cards = compact_desk_cards_for_prompt(&ctx.desk_cards);
    let context_json = serde_json::to_string(&json!({
        "run_id": ctx.run_id,
        "agent_id": ctx.agent_id,
        "symbols": ctx.symbols,
        "account": ctx.account,
        "open_orders": ctx.open_orders,
        "unprotected_holdings": ctx.unprotected_holdings,
        "wash_sale_cooldowns": ctx.wash_sale_cooldowns,
        "market_session": ctx.market_session,
        "risk_policy": ctx.risk_policy,
        "permission_summary": ctx.permission_summary,
        "permission_feedback": ctx.permission_feedback,
        "quotes": ctx.quotes,
        "ground_truth": ctx.ground_truth,
        "desk_cards": compact_cards,
    }))
    .map_err(|e| AdapterError::Parse(e.to_string()))?;

    let session_block = ctx
        .market_session
        .as_ref()
        .map(|ms| {
            format!(
                "{}\n\n",
                ms.prompt_guidance_with_bracket(
                    ctx.risk_policy.allow_extended_hours,
                    ctx.risk_policy.require_bracket_on_entry,
                )
            )
        })
        .unwrap_or_default();

    let unprotected_block = unprotected_holdings_prompt_banner(&ctx.unprotected_holdings)
        .map(|b| format!("{b}\n\n"))
        .unwrap_or_default();
    let wash_sale_block = wash_sale_cooldown_prompt_banner(
        ctx.risk_policy.wash_sale_policy,
        &ctx.wash_sale_cooldowns,
    )
    .map(|b| format!("{b}\n\n"))
    .unwrap_or_default();
    let prompt = format!(
        "You are running inside an isolated BYOA `agent-swarm` sidecar orchestrated by `quant-agent`.\n\
         This worker container has ZERO broker credentials or execution access.\n\
         All required portfolio, quote, ground-truth, desk-card, and market-session data is already provided inline below. Do NOT execute shell commands, read local files, or invoke tools — analyze the inline JSON directly and reply in a single turn with ONLY the single JSON decision object.\n\n\
         Strategy template (`{}`):\n{}\n\n\
         {}\
         {}\
         {}\
         {}\n\n\
         Read-only cycle context JSON:\n{}",
        ctx.template.slug,
        ctx.template.body_markdown,
        session_block,
        unprotected_block,
        wash_sale_block,
        decision_output_contract_prompt(decision_mode),
        context_json
    );

    let report = scan_text(&prompt, DlpScanMode::ConfigFile);
    if !report.passed {
        return Err(AdapterError::Configuration(format!(
            "pre-flight DLP scan blocked agent-swarm prompt ({} secret violation(s))",
            report.violations.len()
        )));
    }

    Ok(prompt)
}

#[async_trait]
impl DecisionAdapter for AgentSwarmAdapter {
    fn name(&self) -> &'static str {
        self.mode.adapter_name()
    }

    async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
        let prompt = build_swarm_prompt(ctx, self.name())?;
        let parent_env: Vec<(String, String)> = std::env::vars().collect();
        let mut child_env = build_sanitized_swarm_env(&parent_env);
        if let Some(ref api_url) = self.api_base_url {
            if scan_text(api_url, DlpScanMode::ConfigFile).passed {
                child_env
                    .entry("QUANTVIBE_API_BASE_URL".to_string())
                    .or_insert_with(|| api_url.clone());
            }
        }
        if let Some(ref mcp_url) = self.mcp_base_url {
            if scan_text(mcp_url, DlpScanMode::ConfigFile).passed {
                child_env
                    .entry("QUANTVIBE_MCP_BASE_URL".to_string())
                    .or_insert_with(|| mcp_url.clone());
            }
        }

        let (primary_harness, fallback_harnesses) = self.resolve_effective_harness().await;
        let timeout_ms = self.timeout.as_millis().clamp(1_000, u64::MAX as u128) as u64;
        let mut metadata = BTreeMap::new();
        metadata.insert("run_id".to_string(), ctx.run_id.clone());
        metadata.insert("agent_id".to_string(), ctx.agent_id.clone());
        metadata.insert("adapter".to_string(), self.name().to_string());
        metadata.insert(
            "isolation_policy".to_string(),
            self.isolation_policy.as_str().to_string(),
        );
        if let Some(ref ms) = ctx.market_session {
            metadata.insert("market_session".to_string(), ms.session_phase.clone());
            metadata.insert("schedule_mode".to_string(), ms.schedule_mode.clone());
        }

        let (session_policy, min_tier) = match self.isolation_policy {
            SwarmIsolationPolicy::SharedSandbox => (
                pb::SessionPolicy {
                    mode: Some(pb::session_policy::Mode::FreshSession(pb::FreshSession {
                        reuse_warm_sandbox: Some(true),
                        workspace_mode: pb::WorkspaceIsolation::CleanScratch as i32,
                    })),
                },
                None,
            ),
            SwarmIsolationPolicy::PerSessionMicroVm => (
                pb::SessionPolicy {
                    mode: Some(pb::session_policy::Mode::FreshSandbox(pb::FreshSandbox {
                        min_tier: pb::SandboxTier::MicroVm as i32,
                        teardown_on_complete: Some(true),
                    })),
                },
                Some(pb::SandboxTier::MicroVm as i32),
            ),
        };

        let submit_req = pb::SubmitTaskRequest {
            task: Some(pb::TaskRequest {
                task_id: String::new(),
                tenant_id: Some(ctx.agent_id.clone()),
                harness: Some(primary_harness),
                fallback_harnesses,
                prompt,
                policy: Some(session_policy),
                multi_tenant: false,
                min_tier,
                required_capabilities: None,
                priority: 0,
                model: self.model.clone(),
                workspace: None,
                env: child_env,
                timeout_ms: Some(timeout_ms),
                budget_micro_usd: None,
                payer: pb::PayerMode::ByokApi as i32,
                capsule: None,
                metadata,
            }),
            wait: false,
        };

        let submitted: pb::SubmitTaskResponse =
            self.call_protobuf(RPC_SUBMIT_TASK_PATH, &submit_req).await?;
        let task_result = self
            .await_task_completion(&submitted.task_id, submitted.result)
            .await?;
        let session_id = task_result.session_id.clone();

        let status =
            pb::TaskStatus::try_from(task_result.status).unwrap_or(pb::TaskStatus::Unspecified);
        let parsed_result = if status != pb::TaskStatus::Completed {
            let extra = self.extra_secrets();
            let err_msg = task_result
                .error
                .unwrap_or_else(|| format!("task finished with status `{status:?}`"));
            Err(AdapterError::Process(format!(
                "agent-swarm task `{}` failed: {}",
                submitted.task_id,
                redact_secrets(&err_msg, &extra)
            )))
        } else {
            parse_adapter_decision_json(&task_result.output, ctx, self.name())
        };

        self.best_effort_close_session(&session_id).await;
        parsed_result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decimal::FixedDecimal;
    use crate::risk::{AccountSnapshot, RiskPolicy};
    use crate::templates::parse_template_markdown;

    #[test]
    fn swarm_endpoint_ssrf_guard_allows_local_private_and_compose_hosts_only() {
        for ok in [
            "http://agent-codex:7778",
            "http://agent-acp:7777",
            "http://quant-codex:7778",
            "http://localhost:7778",
            "http://127.0.0.1:7777",
            "http://[::1]:7777",
            "http://10.42.0.18:7778",
            "http://172.18.0.5:7777",
            "http://192.168.1.42:7778",
            "http://host.docker.internal:7778",
            "https://agent-swarm:8443/",
        ] {
            assert!(
                validate_swarm_endpoint(ok).is_ok(),
                "expected valid swarm_endpoint `{ok}`"
            );
        }

        for bad in [
            "",
            "http://169.254.169.254:80",
            "http://0.0.0.0:7778",
            "http://[fe80::1]:7778",
            "https://evil.example.com:7778",
            "https://api.openai.com/v1",
            "http://user:pass@agent-codex:7778",
            "http://agent-codex:7778/some/path",
            "http://agent-codex:7778?x=1",
            "ftp://agent-codex:7778",
        ] {
            assert!(
                validate_swarm_endpoint(bad).is_err(),
                "expected swarm_endpoint `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn sanitized_swarm_env_strips_broker_and_api_keys() {
        let dirty = vec![
            ("ALPACA_API_KEY".to_string(), "PK1234567890ABCDEFGH".to_string()),
            (
                "ALPACA_SECRET_KEY".to_string(),
                "super_secret_broker_key_1234567890".to_string(),
            ),
            ("APCA_API_KEY_ID".to_string(), "PK999".to_string()),
            ("BROKER_AUTH".to_string(), "secret".to_string()),
            (
                "OPENAI_API_KEY".to_string(),
                "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456".to_string(),
            ),
            (
                "QUANTVIBE_API_KEY".to_string(),
                "qv_live_SecretTokenValue987654321".to_string(),
            ),
            (
                "QUANTVIBE_API_BASE_URL".to_string(),
                "https://api.quantvibe.app".to_string(),
            ),
            (
                "QUANTVIBE_MCP_BASE_URL".to_string(),
                "http://quant-agent:8788".to_string(),
            ),
        ];

        let sanitized = build_sanitized_swarm_env(&dirty);
        assert_eq!(
            sanitized.get("QUANTVIBE_API_BASE_URL").map(String::as_str),
            Some("https://api.quantvibe.app")
        );
        assert_eq!(
            sanitized.get("QUANTVIBE_MCP_BASE_URL").map(String::as_str),
            Some("http://quant-agent:8788")
        );
        for forbidden in [
            "ALPACA_API_KEY",
            "ALPACA_SECRET_KEY",
            "APCA_API_KEY_ID",
            "BROKER_AUTH",
            "OPENAI_API_KEY",
            "QUANTVIBE_API_KEY",
        ] {
            assert!(!sanitized.contains_key(forbidden), "leaked {forbidden}");
        }
    }

    #[test]
    fn protobuf_roundtrip_matches_swarm_proto_wire_tags() {
        let req = pb::SubmitTaskRequest {
            task: Some(pb::TaskRequest {
                task_id: "tsk_1".to_string(),
                tenant_id: Some("ag_1".to_string()),
                harness: Some(SwarmHarness::Acp.to_pb_harness()),
                fallback_harnesses: vec![],
                prompt: "decide".to_string(),
                policy: Some(pb::SessionPolicy {
                    mode: Some(pb::session_policy::Mode::FreshSession(pb::FreshSession {
                        reuse_warm_sandbox: Some(true),
                        workspace_mode: pb::WorkspaceIsolation::CleanScratch as i32,
                    })),
                }),
                multi_tenant: false,
                min_tier: None,
                required_capabilities: None,
                priority: 0,
                model: None,
                workspace: None,
                env: BTreeMap::new(),
                timeout_ms: Some(120_000),
                budget_micro_usd: None,
                payer: pb::PayerMode::ByokApi as i32,
                capsule: None,
                metadata: BTreeMap::new(),
            }),
            wait: false,
        };
        let encoded = req.encode_to_vec();
        let decoded = pb::SubmitTaskRequest::decode(encoded.as_slice()).unwrap();
        assert_eq!(req, decoded);
        assert_eq!(
            decoded.task.unwrap().harness.unwrap().kind,
            pb::HarnessKind::AcpV1 as i32
        );
    }

    #[test]
    fn debug_formatting_redacts_swarm_auth_token() {
        let adapter = AgentSwarmAdapter::new(
            SwarmAdapterMode::Codex,
            "http://agent-codex:7778",
            SwarmHarness::Codex,
            Some("gpt-5".to_string()),
            Some("swarm_secret_token_0123456789".to_string()),
        )
        .unwrap();
        let dbg = format!("{adapter:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("swarm_secret_token_0123456789"));
    }

    #[test]
    fn agent_ai_api_key_is_redacted_in_debug_and_forwarded_as_sensitive_swarm_header_only() {
        let ai_canary = "sk-proj-SwarmOnlyAiKeyCanary9876543210";
        let adapter = AgentSwarmAdapter::new(
            SwarmAdapterMode::Acp,
            "http://agent-acp:7777",
            SwarmHarness::Acp,
            None,
            Some("swarm_tok_12345".to_string()),
        )
        .unwrap()
        .with_agent_ai_api_key(Some(ai_canary.to_string()));

        let dbg = format!("{adapter:?}");
        assert!(!dbg.contains(ai_canary));
        assert!(!dbg.contains("3210"));

        let hdrs = adapter.build_rpc_headers().unwrap();
        let val = hdrs.get("x-agent-ai-api-key").expect("header present");
        assert!(val.is_sensitive());
        assert_eq!(val.to_str().unwrap(), ai_canary);
        // QuantVibe Cloud header guard MUST block x-agent-ai-api-key!
        assert!(crate::quantvibe_client::assert_no_platform_forbidden_headers(&hdrs).is_err());
    }

    #[test]
    fn build_swarm_prompt_blocks_embedded_secret_via_dlp() {
        let tpl = parse_template_markdown(
            "---\nname: Secret Test\nslug: secret-test\n---\nNever leak PK1234567890ABCDEFGH into prompt.",
        )
        .unwrap();
        let ctx = CycleContext {
            run_id: "run-1".into(),
            agent_id: "ag-1".into(),
            template: tpl,
            account: AccountSnapshot {
                equity_nav: FixedDecimal::from_f64_checked(100_000.0).unwrap(),
                cash: FixedDecimal::from_f64_checked(100_000.0).unwrap(),
                buying_power: FixedDecimal::from_f64_checked(100_000.0).unwrap(),
                ..AccountSnapshot::default()
            },
            open_orders: vec![],
            quotes: BTreeMap::new(),
            ground_truth: BTreeMap::new(),
            desk_cards: BTreeMap::new(),
            symbols: vec!["NVDA".into()],
            benchmark_symbol: "SPY".into(),
            risk_policy: RiskPolicy::default(),
            market_session: None,
            permission_summary: None,
            permission_feedback: vec![],
            unprotected_holdings: vec![],
            wash_sale_cooldowns: vec![],
        };
        let err = build_swarm_prompt(&ctx, "agent_codex").unwrap_err();
        assert!(matches!(err, AdapterError::Configuration(_)));
    }

    #[test]
    fn build_swarm_prompt_compacts_desk_cards_and_places_contract_before_context() {
        let tpl = parse_template_markdown(
            "---\nname: Compact Test\nslug: compact-test\n---\nEvaluate holdings cleanly.",
        )
        .unwrap();
        let mut desk_cards = BTreeMap::new();
        let mut symbols = Vec::new();
        let big_pad = "x".repeat(4000);
        for i in 0..20 {
            let sym = format!("SYM{i:02}");
            symbols.push(sym.clone());
            desk_cards.insert(
                sym.clone(),
                json!({
                    "symbol": sym,
                    "verdict": "BUY",
                    "headline": "High-conviction setup",
                    "price": { "last_close": 125.5 },
                    "valuation": { "margin_of_safety_pct": 22.0, "card_blob": { "dup": big_pad } },
                    "position_plan": { "target_weight_pct": 5.0 },
                    "why": ["w1", "w2", "w3", "w4", "w5", "w6"],
                    "risks": ["r1", "r2", "r3", "r4"],
                    "signals": ["s1", "s2", "s3", "s4", "s5", "s6"],
                    "card_blob": { "giant": big_pad },
                    "evidence_coverage": [{ "note": big_pad }],
                    "checklist": [{ "item": big_pad }],
                    "research_refs": [{ "url": big_pad }],
                    "qualitative": { "prose": big_pad },
                    "policy": { "raw": big_pad },
                    "scope": { "raw": big_pad },
                    "council": { "notes": big_pad },
                    "data_quality": { "notes": big_pad },
                    "thesis_ref": { "notes": big_pad },
                    "what_would_change_our_mind": [big_pad],
                    "kill_criteria": [big_pad]
                }),
            );
        }
        let ctx = CycleContext {
            run_id: "run-compact".into(),
            agent_id: "ag-compact".into(),
            template: tpl,
            account: AccountSnapshot {
                equity_nav: FixedDecimal::from_f64_checked(100_000.0).unwrap(),
                cash: FixedDecimal::from_f64_checked(100_000.0).unwrap(),
                buying_power: FixedDecimal::from_f64_checked(100_000.0).unwrap(),
                ..AccountSnapshot::default()
            },
            open_orders: vec![],
            quotes: BTreeMap::new(),
            ground_truth: BTreeMap::new(),
            desk_cards,
            symbols,
            benchmark_symbol: "SPY".into(),
            risk_policy: RiskPolicy::default(),
            market_session: None,
            permission_summary: None,
            permission_feedback: vec![],
            unprotected_holdings: vec![],
            wash_sale_cooldowns: vec![],
        };

        let prompt = build_swarm_prompt(&ctx, "agent_acp").unwrap();
        assert!(
            prompt.len() < 64_000,
            "expected compact prompt < 64KB, got {} bytes",
            prompt.len()
        );
        let contract_idx = prompt
            .find("reviewed_investments")
            .expect("output contract missing");
        let context_idx = prompt
            .find("Read-only cycle context JSON:")
            .expect("context marker missing");
        assert!(
            contract_idx < context_idx,
            "output contract must appear before inline context JSON"
        );
        for stripped in [
            "\"card_blob\"",
            "\"evidence_coverage\"",
            "\"checklist\"",
            "\"research_refs\"",
            "\"qualitative\"",
            "\"kill_criteria\"",
        ] {
            assert!(
                !prompt.contains(stripped),
                "expected bloated key {stripped} to be stripped"
            );
        }
        assert!(prompt.contains("\"verdict\":\"BUY\""));
        assert!(prompt.contains("\"headline\":\"High-conviction setup\""));
        assert!(prompt.contains("\"target_weight_pct\":5.0"));
        assert!(prompt.contains("\"w4\"") && !prompt.contains("\"w5\""));
        assert!(prompt.contains("\"r3\"") && !prompt.contains("\"r4\""));
        assert!(prompt.contains("\"s5\"") && !prompt.contains("\"s6\""));
    }
}
