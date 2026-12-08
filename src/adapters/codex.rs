use crate::adapters::{
    compact_desk_cards_for_prompt, decision_output_contract_prompt, parse_adapter_decision_json,
    unprotected_holdings_prompt_banner, wash_sale_cooldown_prompt_banner, AdapterDecision,
    AdapterError, CycleContext, DecisionAdapter,
};
use crate::dlp::redact_secrets;
use async_trait::async_trait;
use serde_json::json;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

const DEFAULT_CODEX_TIMEOUT_SECS: u64 = 180;

/// Explicit safe environment allowlist forwarded to Codex CLI child processes.
/// Broker credentials (`ALPACA_*`, `APCA_*`, `*BROKER*`) are NEVER permitted.
pub const CHILD_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_MODEL",
    "QUANTVIBE_API_KEY",
    "QUANTVIBE_API_BASE_URL",
    "QUANTVIBE_MCP_BASE_URL",
];

/// Constructs a strictly sanitized environment map for child CLI processes.
/// Uses an explicit allowlist AND unconditionally strips any key containing
/// `ALPACA`, `APCA`, or `BROKER` (case-insensitive).
pub fn build_sanitized_child_env(parent_env: &[(String, String)]) -> Vec<(String, String)> {
    parent_env
        .iter()
        .filter(|(k, _)| {
            let upper = k.to_ascii_uppercase();
            if upper.contains("ALPACA")
                || upper.contains("APCA")
                || upper.contains("BROKER")
                || upper.contains("GATEWAY")
            {
                return false;
            }
            CHILD_ENV_ALLOWLIST.contains(&k.as_str())
        })
        .cloned()
        .collect()
}

/// Local Codex CLI adapter wired to `quant-agent mcp-serve` with strict broker
/// environment stripping (`Command::env_clear()` + explicit allowlist).
#[derive(Debug, Clone)]
pub struct CodexCliAdapter {
    codex_bin: String,
    model: Option<String>,
    api_base_url: Option<String>,
    mcp_base_url: Option<String>,
    timeout: Duration,
}

impl CodexCliAdapter {
    pub fn new(codex_bin: Option<String>, model: Option<String>) -> Self {
        let bin = codex_bin
            .filter(|s| !s.trim().is_empty())
            .or_else(|| std::env::var("CODEX_BIN").ok().filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| "codex".to_string());
        let cleaned_model = model.filter(|s| !s.trim().is_empty());
        let timeout_secs = std::env::var("QUANT_AGENT_CODEX_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_CODEX_TIMEOUT_SECS);
        Self {
            codex_bin: bin,
            model: cleaned_model,
            api_base_url: None,
            mcp_base_url: None,
            timeout: Duration::from_secs(timeout_secs),
        }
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

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn codex_bin(&self) -> &str {
        &self.codex_bin
    }
}

pub fn build_codex_prompt(ctx: &CycleContext) -> Result<String, AdapterError> {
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
    Ok(format!(
        "You are running inside the local `quant-agent` zero-custody runtime.\n\
         Read-only MCP research bridge: `quant-agent mcp-serve` (configured as MCP server `quantvibe`).\n\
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
        decision_output_contract_prompt("codex_cli"),
        context_json
    ))
}

#[async_trait]
impl DecisionAdapter for CodexCliAdapter {
    async fn decide(&self, ctx: &CycleContext) -> Result<AdapterDecision, AdapterError> {
        let parent_env: Vec<(String, String)> = std::env::vars().collect();
        let mut sanitized = build_sanitized_child_env(&parent_env);
        if let Some(ref api_url) = self.api_base_url {
            if !sanitized.iter().any(|(k, _)| k == "QUANTVIBE_API_BASE_URL") {
                sanitized.push(("QUANTVIBE_API_BASE_URL".to_string(), api_url.clone()));
            }
        }
        if let Some(ref mcp_url) = self.mcp_base_url {
            if !sanitized.iter().any(|(k, _)| k == "QUANTVIBE_MCP_BASE_URL") {
                sanitized.push(("QUANTVIBE_MCP_BASE_URL".to_string(), mcp_url.clone()));
            }
        }

        let prompt = build_codex_prompt(ctx)?;

        let quant_agent_cmd = resolve_quant_agent_bin();
        let mcp_cmd_cfg = format!(
            "mcp_servers.quantvibe.command={}",
            serde_json::to_string(&quant_agent_cmd).unwrap_or_else(|_| "\"quant-agent\"".into())
        );

        // P1-3: Spawn Codex CLI in an isolated empty temp dir with `--sandbox read-only`
        // so it can NEVER read `./.env` (containing ALPACA_SECRET_KEY) from the parent working dir.
        let isolated_dir = tempfile::Builder::new()
            .prefix("quant-agent-codex-")
            .tempdir()?;

        let mut cmd = Command::new(&self.codex_bin);
        cmd.env_clear()
            .envs(sanitized)
            .current_dir(isolated_dir.path())
            .kill_on_drop(true);
        cmd.arg("exec")
            .arg("--sandbox")
            .arg("read-only")
            .arg("--skip-git-repo-check")
            .arg("-c")
            .arg(&mcp_cmd_cfg)
            .arg("-c")
            .arg(r#"mcp_servers.quantvibe.args=["mcp-serve"]"#);
        if let Some(ref model) = self.model {
            cmd.arg("--model").arg(model);
        }
        cmd.arg("-");
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            AdapterError::Process(format!(
                "failed to spawn Codex CLI `{}`: {e}",
                self.codex_bin
            ))
        })?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(prompt.as_bytes()).await?;
            stdin.shutdown().await?;
        }

        let output = match tokio::time::timeout(self.timeout, child.wait_with_output()).await {
            Ok(res) => res?,
            Err(_) => {
                return Err(AdapterError::Timeout(format!(
                    "codex CLI `{}` exceeded {}s timeout",
                    self.codex_bin,
                    self.timeout.as_secs()
                )));
            }
        };
        drop(isolated_dir);

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AdapterError::Process(format!(
                "codex CLI exited with status {}: {}",
                output.status,
                redact_secrets(stderr.trim(), &[])
            )));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_adapter_decision_json(&stdout, ctx, "codex_cli")
    }

    fn name(&self) -> &'static str {
        "codex_cli"
    }
}

fn resolve_quant_agent_bin() -> String {
    if let Ok(exe) = std::env::current_exe() {
        if exe
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n == "quant-agent")
        {
            return exe.to_string_lossy().to_string();
        }
    }
    "quant-agent".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitized_child_env_strips_all_broker_vars_and_preserves_safe_allowlist() {
        let parent = vec![
            ("PATH".into(), "/usr/bin".into()),
            ("HOME".into(), "/home/trader".into()),
            ("OPENAI_API_KEY".into(), "sk-test-allowed".into()),
            ("QUANTVIBE_API_KEY".into(), "qv_test_allowed".into()),
            ("ALPACA_API_KEY".into(), "PK1234567890SECRET".into()),
            ("ALPACA_SECRET_KEY".into(), "super-secret-alpaca".into()),
            ("APCA_API_KEY_ID".into(), "PK0000000000".into()),
            ("APCA_API_SECRET_KEY".into(), "secret-apca".into()),
            ("ALPACA_PAPER".into(), "true".into()),
            ("MY_BROKER_TOKEN".into(), "broker-secret".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "not-allowlisted".into()),
        ];

        let sanitized = build_sanitized_child_env(&parent);
        let keys: Vec<&str> = sanitized.iter().map(|(k, _)| k.as_str()).collect();

        assert!(keys.contains(&"PATH"));
        assert!(keys.contains(&"HOME"));
        assert!(keys.contains(&"OPENAI_API_KEY"));
        assert!(keys.contains(&"QUANTVIBE_API_KEY"));

        for forbidden in [
            "ALPACA_API_KEY",
            "ALPACA_SECRET_KEY",
            "APCA_API_KEY_ID",
            "APCA_API_SECRET_KEY",
            "ALPACA_PAPER",
            "MY_BROKER_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
        ] {
            assert!(
                !keys.contains(&forbidden),
                "forbidden env var `{forbidden}` leaked into sanitized child env"
            );
        }
    }
}
