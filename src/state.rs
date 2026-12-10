//! Local persistent agent state: `(agent_id, execution_env)`-scoped state file paths,
//! advisory exclusive file locks, atomic `0600` JSON persistence, and the small runtime
//! state file that survives restarts (fill-sync cursor, resting-order intent commits, and
//! auto-demote streak counters).

use crate::broker::BrokerFill;
use crate::config::{AgentConfig, ExecutionEnv};
use crate::decimal::FixedDecimal;
use crate::dlp::mask_sensitive_for_persistence;
use crate::risk::{AccountSnapshot, AssetType, OrderSide};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use chrono_tz::America::New_York;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

/// Maximum time any caller waits for an advisory state-file lock before failing closed.
pub const STATE_LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const STATE_LOCK_POLL: Duration = Duration::from_millis(10);

/// Upper bound on remembered synced / permanently-unverifiable fill ids (oldest evicted first).
pub const MAX_TRACKED_FILL_IDS: usize = 4_096;
/// Resting-order intent-commit records older than this are pruned.
pub const PENDING_ORDER_RETENTION_SECONDS: i64 = 7 * 86_400;
/// Upper bound on remembered resting-order records.
pub const MAX_PENDING_ORDER_RECORDS: usize = 1_024;

/// Filesystem-safe, collision-resistant scope tag for `(agent_id, execution_env)`.
///
/// Characters outside `[A-Za-z0-9_-]` are replaced with `_`; when any replacement happened
/// (or the id is empty) a short SHA-256 suffix of the raw id keeps distinct agents apart.
pub fn agent_state_scope(agent_id: &str, env: ExecutionEnv) -> String {
    let raw = agent_id.trim();
    let mut clean: String = raw
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || clean != raw {
        let mut h = Sha256::new();
        h.update(raw.as_bytes());
        let digest = hex::encode(h.finalize());
        if clean.is_empty() {
            clean = "agent".to_string();
        }
        clean.push('-');
        clean.push_str(&digest[..8]);
    }
    format!("{clean}_{}", env.as_str().to_ascii_lowercase())
}

/// Resolves the persistent state directory in priority order:
/// 1. `QUANTVIBE_STATE_DIR` or `QUANT_AGENT_STATE_DIR` (explicit override)
/// 2. `/var/lib/quant-agent` if present and writable (Docker Compose persistent volume)
/// 3. `$HOME/.local/state/quant-agent`
pub fn default_state_dir() -> Option<PathBuf> {
    for env_key in ["QUANTVIBE_STATE_DIR", "QUANT_AGENT_STATE_DIR"] {
        if let Ok(raw) = std::env::var(env_key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed));
            }
        }
    }
    let container_dir = Path::new("/var/lib/quant-agent");
    if container_dir.is_dir() && probe_state_path_writable(&container_dir.join(".probe")).is_ok() {
        return Some(container_dir.to_path_buf());
    }
    let home = std::env::var("HOME").ok()?;
    let trimmed = home.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(
        PathBuf::from(trimmed)
            .join(".local")
            .join("state")
            .join("quant-agent"),
    )
}

fn scoped_default_path(config: &AgentConfig, stem: &str) -> PathBuf {
    let scope = agent_state_scope(&config.agent_id, config.execution_env);
    match default_state_dir() {
        Some(dir) => dir.join(format!("{stem}_{scope}.json")),
        None => PathBuf::from(format!("./.quant-agent-{stem}_{scope}.json")),
    }
}

fn non_empty(opt: Option<&String>) -> Option<&str> {
    opt.map(|s| s.trim()).filter(|s| !s.is_empty())
}

/// Resolves the local human-approval queue path. An explicit `approval_queue_path` is honored
/// verbatim; the default is scoped per `(agent_id, execution_env)` so PAPER and LIVE queues
/// (and different agents) NEVER share a file.
pub fn resolve_approval_queue_path(config: &AgentConfig) -> PathBuf {
    if let Some(custom) = non_empty(config.approval_queue_path.as_ref()) {
        return PathBuf::from(custom);
    }
    scoped_default_path(config, "pending_approvals")
}

/// Resolves the persistent sliding-window velocity ledger path. This single helper is used by
/// BOTH the trading engine and the approval executor so they always read/write the same ledger.
///
/// Priority: explicit `velocity_ledger_path` > `QUANT_AGENT_VELOCITY_LEDGER_PATH` > scoped
/// sibling of an explicit `approval_queue_path` > scoped default state directory.
pub fn resolve_velocity_ledger_path(config: &AgentConfig) -> PathBuf {
    if let Some(custom) = non_empty(config.velocity_ledger_path.as_ref()) {
        return PathBuf::from(custom);
    }
    if let Ok(env_p) = std::env::var("QUANT_AGENT_VELOCITY_LEDGER_PATH") {
        let trimmed = env_p.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let scope = agent_state_scope(&config.agent_id, config.execution_env);
    if let Some(appr) = non_empty(config.approval_queue_path.as_ref()) {
        if let Some(parent) = Path::new(appr).parent() {
            return parent.join(format!("velocity_ledger_{scope}.json"));
        }
    }
    scoped_default_path(config, "velocity_ledger")
}

/// Resolves the small persistent runtime state file (sibling of the velocity ledger).
pub fn resolve_runtime_state_path(config: &AgentConfig) -> PathBuf {
    let scope = agent_state_scope(&config.agent_id, config.execution_env);
    let ledger = resolve_velocity_ledger_path(config);
    match ledger.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => parent.join(format!("agent_state_{scope}.json")),
        None => PathBuf::from(format!("agent_state_{scope}.json")),
    }
}

/// Resolves the sentinel path used by CLI commands (`kill-switch on`, `turbo revoke`):
/// explicit config field > env var > `(agent_id, execution_env)`-scoped default.
pub fn resolve_sentinel_path(
    config: &AgentConfig,
    configured: Option<&str>,
    env_key: &str,
    stem: &str,
) -> PathBuf {
    if let Some(p) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    if let Ok(p) = std::env::var(env_key) {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let scope = agent_state_scope(&config.agent_id, config.execution_env);
    match default_state_dir() {
        Some(dir) => dir.join(format!("{stem}_{scope}")),
        None => PathBuf::from(format!("./.quant-agent-{stem}_{scope}")),
    }
}

/// Returns every sentinel path checked at runtime (configured, env var, and scoped default) so
/// toggling via CLI, config, or environment always engages immediately.
pub fn candidate_sentinel_paths(
    config: &AgentConfig,
    configured: Option<&str>,
    env_key: &str,
    stem: &str,
) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(3);
    if let Some(p) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        out.push(PathBuf::from(p));
    }
    if let Ok(p) = std::env::var(env_key) {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            let pb = PathBuf::from(trimmed);
            if !out.contains(&pb) {
                out.push(pb);
            }
        }
    }
    let scope = agent_state_scope(&config.agent_id, config.execution_env);
    let scoped = match default_state_dir() {
        Some(dir) => dir.join(format!("{stem}_{scope}")),
        None => PathBuf::from(format!("./.quant-agent-{stem}_{scope}")),
    };
    if !out.contains(&scoped) {
        out.push(scoped);
    }
    out
}

/// True when `path` appears to live on an ephemeral/tmpfs filesystem (`/tmp`, `/var/tmp`,
/// `/dev/shm`, `/run`, or a relative `./` path).
pub fn path_looks_ephemeral(path: &Path) -> bool {
    if !path.is_absolute() {
        return true;
    }
    let s = path.to_string_lossy();
    s.starts_with("/tmp/")
        || s == "/tmp"
        || s.starts_with("/var/tmp/")
        || s.starts_with("/dev/shm/")
        || s.starts_with("/run/")
}

/// Probes that the parent directory of `data_path` exists (or can be created) and supports
/// atomic `0600` tempfile creation + `sync_all`, without modifying `data_path` itself.
pub fn probe_state_path_writable(data_path: &Path) -> std::io::Result<()> {
    let parent = ensure_private_parent(data_path)?;
    let mut tmp = NamedTempFile::new_in(&parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(b"probe")?;
    tmp.as_file().sync_all()?;
    Ok(())
}

fn ensure_private_parent(path: &Path) -> std::io::Result<PathBuf> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    if !parent.exists() {
        fs::create_dir_all(&parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(parent)
}

/// RAII guard for an exclusive advisory lock on `<data_path>.lock`. The lock is released when
/// the guard (and its file descriptor) is dropped.
#[derive(Debug)]
pub struct StateLockGuard {
    file: File,
    path: PathBuf,
}

impl StateLockGuard {
    pub fn lock_path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StateLockGuard {
    fn drop(&mut self) {
        if let Err(err) = self.file.unlock() {
            tracing::warn!(lock = %self.path.display(), error = %err, "failed to release state lock");
        }
    }
}

pub fn lock_path_for(data_path: &Path) -> PathBuf {
    let mut os = data_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Acquires an exclusive advisory lock (std `File::try_lock`, `flock`/`LockFileEx`) on a sidecar
/// `<data_path>.lock` file. A sidecar is required because atomic tempfile-rename persistence
/// replaces the data file's inode. Fails closed with `TimedOut` after `timeout`.
pub fn acquire_exclusive_lock(data_path: &Path, timeout: Duration) -> std::io::Result<StateLockGuard> {
    ensure_private_parent(data_path)?;
    let lock_path = lock_path_for(data_path);
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path)?;
    let deadline = Instant::now() + timeout;
    loop {
        match file.try_lock() {
            Ok(()) => {
                return Ok(StateLockGuard {
                    file,
                    path: lock_path,
                })
            }
            Err(TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "timed out after {}ms waiting for exclusive lock {}",
                            timeout.as_millis(),
                            lock_path.display()
                        ),
                    ));
                }
                std::thread::sleep(STATE_LOCK_POLL);
            }
            Err(TryLockError::Error(err)) => return Err(err),
        }
    }
}

/// Reads a JSON state file. Missing or whitespace-only files yield `T::default()`; malformed
/// JSON is a hard `InvalidData` error (never silently treated as empty).
pub fn read_json_or_default<T: DeserializeOwned + Default>(path: &Path) -> std::io::Result<T> {
    if !path.exists() {
        return Ok(T::default());
    }
    let raw = fs::read_to_string(path)?;
    if raw.trim().is_empty() {
        return Ok(T::default());
    }
    serde_json::from_str(&raw).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Atomically persists pretty JSON (tempfile + `sync_all` + rename) with `0600` permissions and
/// a `0700` parent directory on Unix.
pub fn atomic_write_json_0600<T: Serialize>(path: &Path, data: &T) -> std::io::Result<()> {
    let parent = ensure_private_parent(path)?;
    let mut tmp = NamedTempFile::new_in(&parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600))?;
    }
    let serialized = serde_json::to_string_pretty(data)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    tmp.write_all(serialized.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Persistent runtime state (fill-sync cursor, resting-order commits, streaks)
// ---------------------------------------------------------------------------

/// A resting (non-terminal) agent order submitted in an earlier cycle. Keyed by broker order id
/// so a delayed fill picked up by `list_recent_fills` can reveal the exact pre-trade commit and
/// update the realized-loss streak exactly once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOrderRecord {
    pub client_order_id: String,
    pub symbol: String,
    pub side: OrderSide,
    #[serde(default)]
    pub intent_commit_id: String,
    #[serde(default)]
    pub intent_reveal_nonce: String,
    /// Average cost of the position this order closes (only set for RISK_REDUCING exits).
    #[serde(default)]
    pub close_avg_cost: Option<FixedDecimal>,
    pub created_at_utc: String,
    #[serde(default)]
    pub streak_applied: bool,
    #[serde(default)]
    pub rationale: String,
    #[serde(default)]
    pub run_id: String,
    /// True once at least one delayed fill for this order was revealed/completed.
    /// Commit/reveal fields are cleared on completion while `rationale` and `close_avg_cost`
    /// remain retained until normal 7-day pruning so later partial fills still hydrate reasoning.
    #[serde(default)]
    pub completed: bool,
}

/// Lifecycle status of a durable [`PendingExitPlan`] attached to an opening equity/option order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PendingExitPlanStatus {
    #[default]
    AwaitingEntryFill,
    /// Partial entry fill armed; keep monitoring for additional fills to upsize the resting exit.
    PartiallyProtected,
    ProtectedByNativeBracket,
    ExitOrderPlaced,
    Closed,
    Canceled,
}

impl PendingExitPlanStatus {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Closed | Self::Canceled)
    }

    pub fn is_protected(self) -> bool {
        matches!(self, Self::ProtectedByNativeBracket | Self::ExitOrderPlaced)
    }

    pub fn needs_entry_fill_monitoring(self) -> bool {
        matches!(self, Self::AwaitingEntryFill | Self::PartiallyProtected)
    }
}

/// Durable exit plan persisted when an opening BUY/entry order (equity or option) is submitted.
/// Keyed by `entry_order_id` (and indexed by `client_order_id`) so real-time signed fill callbacks,
/// the 60s background fill monitor, and the cycle-start reconciler can immediately attach resting
/// exit orders and allow AI target adjustments without duplicate sells.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingExitPlan {
    pub entry_order_id: String,
    pub client_order_id: String,
    pub symbol: String,
    pub asset_type: AssetType,
    pub side: OrderSide,
    pub qty: FixedDecimal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub take_profit_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_loss_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_loss_limit_price: Option<FixedDecimal>,
    #[serde(default)]
    pub bracket_attached_natively: bool,
    #[serde(default)]
    pub exit_order_ids: Vec<String>,
    #[serde(default)]
    pub status: PendingExitPlanStatus,
    pub created_at_utc: String,
    #[serde(default)]
    pub updated_at_utc: String,
}

/// Persistent cash-flow-adjusted funding baseline and investment performance ledger.
///
/// Tracks actual user funding separately from investment gains/losses so deposits and
/// withdrawals never fabricate bogus ROI spikes (e.g. `+150.19%` on a `$3k` wire-in) or
/// fake drawdowns (`-40%` on a wire-out):
/// - `cumulative_funded_usd = initial_funding + sum(CF_t for CF_t > 0)` (never shrinks on withdrawal)
/// - `net_funded_usd = initial_funding + sum(CF_t)`
/// - `investment_pnl_usd = equity_nav - net_funded_usd` (preserved across sales and withdrawals)
/// - `funded_return_pct = (investment_pnl_usd / cumulative_funded_usd) * 100.0`
/// - `wealth_index` chains `(NAV_t - CF_t) / NAV_{t-1}` for cash-flow-immune drawdown tracking.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FundingPerformanceLedger {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_funding_nanos: Option<i128>,
    #[serde(default)]
    pub cumulative_funded_nanos: i128,
    #[serde(default)]
    pub net_funded_nanos: i128,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_equity_nanos: Option<i128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_cash_nanos: Option<i128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_total_pnl_nanos: Option<i128>,
    #[serde(default)]
    pub wealth_index_nanos: i128,
    #[serde(default)]
    pub peak_wealth_index_nanos: i128,
    /// US Eastern (`America/New_York`) trading date (`YYYY-MM-DD`) of `intraday_net_cash_flow_nanos`
    /// so same-day broker `last_equity` adjustments persist across repeat cycles until the broker
    /// rolls `last_equity` next session.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub intraday_cash_flow_date: String,
    #[serde(default)]
    pub intraday_net_cash_flow_nanos: i128,
    /// Explicitly confirmed same-ET-day external cash flows (separate from heuristically inferred
    /// withdrawals so unverified heuristic drops can NEVER disarm Stage A/B drawdown breakers).
    #[serde(default)]
    pub intraday_explicit_cash_flow_nanos: i128,
}

/// Result of observing an account snapshot against [`FundingPerformanceLedger`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FundingObservation {
    pub detected_cash_flow_usd: f64,
    pub intraday_net_cash_flow_usd: f64,
    pub cumulative_funded_usd: f64,
    pub net_funded_usd: f64,
    pub investment_pnl_usd: f64,
    pub funded_return_pct: f64,
    pub time_weighted_return_pct: f64,
    pub drawdown_pct: f64,
}

/// Deterministically infers an external cash deposit (`> 0`) or withdrawal (`< 0`) between
/// consecutive positive equity snapshots when an explicit `net_cash_flow_usd` is absent/zero.
///
/// Uses the accounting identity `residual = delta_nav - delta_pnl` guarded by:
/// 1. `|residual| >= max($25.00, 1% * prev_equity)`
/// 2. `delta_cash` moves in the same sign as `residual` with `|delta_cash| >= 0.5 * threshold`
/// 3. `delta_nav` moves in the same sign as `residual` with `|delta_nav| >= 0.5 * |residual|`
/// 4. `|delta_cash| <= 1.10 * |residual| + $1.00` and no vanishing-P&L position-closure signature
///    (prevents false deposits/withdrawals when closing a high-gain stock/option or buying a
///    losing position with lagging/unreported broker P&L, where `delta_cash = cost_basis + residual > residual`)
/// 5. Valid adjusted NAV (`(curr_equity - residual) > 1e-6` or `(prev_equity + residual) > 1e-6`).
pub fn detect_external_cash_flow(
    prev_equity: f64,
    prev_cash: f64,
    prev_total_pnl: f64,
    curr_equity: f64,
    curr_cash: f64,
    curr_total_pnl: f64,
    explicit_net_cash_flow: Option<f64>,
) -> f64 {
    if let Some(cf) = explicit_net_cash_flow {
        if cf.is_finite()
            && cf.abs() > 1e-9
            && ((curr_equity - cf) > 1e-6 || (prev_equity + cf) > 1e-6)
        {
            return cf;
        }
    }
    if !prev_equity.is_finite()
        || prev_equity <= 0.0
        || !curr_equity.is_finite()
        || curr_equity <= 0.0
    {
        return 0.0;
    }
    let delta_nav = curr_equity - prev_equity;
    let delta_cash = curr_cash - prev_cash;
    let delta_pnl = curr_total_pnl - prev_total_pnl;
    let residual = delta_nav - delta_pnl;
    let delta_pos_mv = delta_nav - delta_cash;
    if !residual.is_finite() || !delta_cash.is_finite() || !delta_nav.is_finite() {
        return 0.0;
    }
    let threshold = 25.0_f64.max(0.01 * prev_equity);
    let vanishing_pnl_trade_close = delta_cash * delta_pos_mv < 0.0
        && delta_cash.abs() > residual.abs() + 1.0
        && delta_pnl * delta_nav < 0.0;
    if residual.abs() >= threshold
        && !vanishing_pnl_trade_close
        && delta_cash * residual > 0.0
        && delta_cash.abs() >= 0.5 * threshold
        && delta_cash.abs() <= residual.abs() * 1.10 + 1.0
        && delta_nav * residual > 0.0
        && delta_nav.abs() >= 0.5 * residual.abs()
        && ((curr_equity - residual) > 1e-6 || (prev_equity + residual) > 1e-6)
    {
        residual
    } else {
        0.0
    }
}

/// US Eastern (`America/New_York`) calendar day key (`YYYY-MM-DD`) so same-day broker
/// `last_equity` cash-flow adjustments align with US market trading-day rollovers rather than
/// resetting prematurely at 00:00 UTC (19:00/20:00 ET evening session).
fn trading_day_key_et(as_of_utc: &str) -> String {
    let trimmed = as_of_utc.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return dt.with_timezone(&New_York).format("%Y-%m-%d").to_string();
    }
    trimmed.get(..10).unwrap_or("").to_string()
}

fn f64_to_nanos_sat(v: f64) -> i128 {
    if !v.is_finite() {
        return 0;
    }
    FixedDecimal::from_f64_checked(v)
        .map(FixedDecimal::scaled_nanos)
        .unwrap_or_else(|_| (v * 1_000_000_000.0).round() as i128)
}

fn nanos_to_f64(n: i128) -> f64 {
    FixedDecimal::from_scaled_nanos(n).to_f64()
}

impl FundingPerformanceLedger {
    /// Observes a broker account snapshot, updates cumulative/net funded capital and the
    /// cash-flow-adjusted wealth index, and returns the resulting funded ROI and drawdown.
    pub fn observe_snapshot(
        &mut self,
        as_of_utc: &str,
        equity_nav: FixedDecimal,
        cash: FixedDecimal,
        realized_pnl: FixedDecimal,
        unrealized_pnl: FixedDecimal,
        explicit_net_cash_flow: Option<FixedDecimal>,
    ) -> Option<FundingObservation> {
        let eq = equity_nav.to_f64();
        if !eq.is_finite() || eq <= 0.0 {
            return None;
        }
        let cash_usd = cash.to_f64();
        let total_pnl = realized_pnl.to_f64() + unrealized_pnl.to_f64();
        let explicit_cf = explicit_net_cash_flow.map(FixedDecimal::to_f64);
        let day_key = trading_day_key_et(as_of_utc);

        if self.initial_funding_nanos.is_none() || self.cumulative_funded_nanos <= 0 {
            let implied_initial = eq - total_pnl;
            let initial = if implied_initial.is_finite() && implied_initial > 1e-6 {
                implied_initial
            } else {
                eq
            };
            let wealth = (eq / initial).max(1e-9);
            let peak_wealth = wealth.max(1.0);
            let drawdown_pct = if peak_wealth > 0.0 && wealth < peak_wealth {
                ((peak_wealth - wealth) / peak_wealth) * 100.0
            } else {
                0.0
            };
            let investment_pnl_usd = eq - initial;
            let funded_return_pct = (investment_pnl_usd / initial) * 100.0;
            let time_weighted_return_pct = (wealth - 1.0) * 100.0;

            self.initial_funding_nanos = Some(f64_to_nanos_sat(initial));
            self.cumulative_funded_nanos = f64_to_nanos_sat(initial);
            self.net_funded_nanos = f64_to_nanos_sat(initial);
            self.last_equity_nanos = Some(equity_nav.scaled_nanos());
            self.last_cash_nanos = Some(cash.scaled_nanos());
            self.last_total_pnl_nanos = Some(f64_to_nanos_sat(total_pnl));
            self.wealth_index_nanos = f64_to_nanos_sat(wealth);
            self.peak_wealth_index_nanos = f64_to_nanos_sat(peak_wealth);
            self.intraday_cash_flow_date = day_key;
            self.intraday_net_cash_flow_nanos = 0;
            self.intraday_explicit_cash_flow_nanos = 0;

            return Some(FundingObservation {
                detected_cash_flow_usd: 0.0,
                intraday_net_cash_flow_usd: 0.0,
                cumulative_funded_usd: initial,
                net_funded_usd: initial,
                investment_pnl_usd,
                funded_return_pct,
                time_weighted_return_pct,
                drawdown_pct,
            });
        }

        let prev_eq = self.last_equity_nanos.map(nanos_to_f64).unwrap_or(eq);
        let prev_cash = self.last_cash_nanos.map(nanos_to_f64).unwrap_or(cash_usd);
        let prev_total_pnl = self
            .last_total_pnl_nanos
            .map(nanos_to_f64)
            .unwrap_or(total_pnl);

        let cf = detect_external_cash_flow(
            prev_eq,
            prev_cash,
            prev_total_pnl,
            eq,
            cash_usd,
            total_pnl,
            explicit_cf,
        );

        let mut cum_funded = nanos_to_f64(self.cumulative_funded_nanos);
        let mut net_funded = nanos_to_f64(self.net_funded_nanos);
        if cf > 0.0 {
            cum_funded += cf;
        }
        net_funded += cf;

        let is_explicit_cf = explicit_cf.is_some_and(|e| e.is_finite() && (e - cf).abs() <= 1e-6 && e.abs() > 1e-9);
        let (intraday_cf, intraday_explicit_cf) =
            if !day_key.is_empty() && self.intraday_cash_flow_date == day_key {
                (
                    nanos_to_f64(self.intraday_net_cash_flow_nanos) + cf,
                    nanos_to_f64(self.intraday_explicit_cash_flow_nanos)
                        + if is_explicit_cf { cf } else { 0.0 },
                )
            } else {
                self.intraday_cash_flow_date = day_key;
                (cf, if is_explicit_cf { cf } else { 0.0 })
            };
        self.intraday_net_cash_flow_nanos = f64_to_nanos_sat(intraday_cf);
        self.intraday_explicit_cash_flow_nanos = f64_to_nanos_sat(intraday_explicit_cf);

        let mut wealth = if self.wealth_index_nanos > 0 {
            nanos_to_f64(self.wealth_index_nanos)
        } else {
            1.0
        };
        let mut peak_wealth = if self.peak_wealth_index_nanos > 0 {
            nanos_to_f64(self.peak_wealth_index_nanos)
        } else {
            wealth.max(1.0)
        };

        let adj_nav = eq - cf;
        let factor_opt = if prev_eq > 0.0 && adj_nav > 1e-6 {
            Some(adj_nav / prev_eq)
        } else if (prev_eq + cf) > 1e-6 {
            Some(eq / (prev_eq + cf))
        } else {
            None
        };
        if let Some(factor) = factor_opt {
            if factor.is_finite() && factor > 0.0 {
                wealth = (wealth * factor).max(1e-9);
                if wealth > peak_wealth {
                    peak_wealth = wealth;
                }
            }
        }
        let drawdown_pct = if peak_wealth > 0.0 && wealth < peak_wealth {
            ((peak_wealth - wealth) / peak_wealth) * 100.0
        } else {
            0.0
        };

        let investment_pnl_usd = eq - net_funded;
        let funded_return_pct = if cum_funded > 1e-6 {
            (investment_pnl_usd / cum_funded) * 100.0
        } else {
            0.0
        };
        let time_weighted_return_pct = (wealth - 1.0) * 100.0;

        self.cumulative_funded_nanos = f64_to_nanos_sat(cum_funded);
        self.net_funded_nanos = f64_to_nanos_sat(net_funded);
        self.last_equity_nanos = Some(equity_nav.scaled_nanos());
        self.last_cash_nanos = Some(cash.scaled_nanos());
        self.last_total_pnl_nanos = Some(f64_to_nanos_sat(total_pnl));
        self.wealth_index_nanos = f64_to_nanos_sat(wealth);
        self.peak_wealth_index_nanos = f64_to_nanos_sat(peak_wealth);

        Some(FundingObservation {
            detected_cash_flow_usd: cf,
            intraday_net_cash_flow_usd: intraday_cf,
            cumulative_funded_usd: cum_funded,
            net_funded_usd: net_funded,
            investment_pnl_usd,
            funded_return_pct,
            time_weighted_return_pct,
            drawdown_pct,
        })
    }

    /// Pure, idempotent projection of this ledger onto a freshly fetched pre-trade broker
    /// `AccountSnapshot` (safe to re-apply after every mid-cycle `broker.get_account_snapshot()`
    /// refresh without double-counting cash flows):
    /// 1. Hydrates `realized_pnl` from `cumulative_realized_pnl` when broker omits it (`0`).
    /// 2. Sets `roi_pct` unconditionally to the funding-baseline return
    ///    `(equity_nav - net_funded_usd) / cumulative_funded_usd * 100`.
    /// 3. Adjusts `last_equity` by same-day ET `intraday_net_cash_flow_usd` and recomputes
    ///    cash-flow-adjusted **intraday** `drawdown_pct` from `adj_last` so Stage A risk gates and
    ///    Stage B `intraday_drawdown_ratio` never trip on withdrawals or confuse cumulative
    ///    multi-day peak-to-trough drawdown with intraday drawdown.
    pub fn apply_to_pre_snapshot(
        &self,
        snap: &mut AccountSnapshot,
        cumulative_realized_pnl: FixedDecimal,
    ) {
        if snap.realized_pnl.is_zero() && !cumulative_realized_pnl.is_zero() {
            snap.realized_pnl = cumulative_realized_pnl;
        }
        if self.initial_funding_nanos.is_none() || self.cumulative_funded_nanos <= 0 {
            return;
        }
        let eq = snap.equity_nav.to_f64();
        if !eq.is_finite() || eq <= 0.0 {
            return;
        }
        let cum_funded = nanos_to_f64(self.cumulative_funded_nanos);
        let net_funded = nanos_to_f64(self.net_funded_nanos);
        if cum_funded > 1e-6 {
            let funded_return_pct = ((eq - net_funded) / cum_funded) * 100.0;
            if let Ok(roi_dec) = FixedDecimal::from_f64_checked(funded_return_pct) {
                snap.roi_pct = roi_dec;
            }
        }
        let day_key = trading_day_key_et(&snap.as_of_utc);
        let (intraday_cf, intraday_explicit_cf) =
            if !day_key.is_empty() && self.intraday_cash_flow_date == day_key {
                (
                    nanos_to_f64(self.intraday_net_cash_flow_nanos),
                    nanos_to_f64(self.intraday_explicit_cash_flow_nanos),
                )
            } else {
                (0.0, 0.0)
            };
        // Fail-safe drawdown protection:
        // - Always apply deposits (explicit or heuristic positive flows) upward to `last_equity` (strictly tighter).
        // - Only apply withdrawals (`< 0`) downward to `last_equity` when EXPLICITLY confirmed,
        //   so an unverified heuristic drop (e.g., closed trading loss with lagging broker rpnl)
        //   can NEVER disarm Stage A `max_daily_drawdown_pct` or Stage B `auto_demote_drawdown_pct`.
        let intraday_heuristic_cf = intraday_cf - intraday_explicit_cf;
        let safe_last_equity_cf = intraday_explicit_cf + intraday_heuristic_cf.max(0.0);
        if safe_last_equity_cf.abs() > 1e-6 && snap.last_equity.is_positive() {
            if let Ok(cf_dec) = FixedDecimal::from_f64_checked(safe_last_equity_cf) {
                if let Ok(adj_last) = snap.last_equity.checked_add(cf_dec) {
                    if adj_last.is_positive() {
                        snap.last_equity = adj_last;
                        snap.drawdown_pct = if snap.equity_nav < adj_last {
                            adj_last
                                .checked_sub(snap.equity_nav)
                                .and_then(|loss| FixedDecimal::pct_points(loss, adj_last))
                                .unwrap_or(FixedDecimal::ZERO)
                        } else {
                            FixedDecimal::ZERO
                        };
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedStrategyPoolItem {
    pub symbol: String,
    #[serde(default)]
    pub strategy_slug: String,
    #[serde(default)]
    pub strategy_version: String,
    #[serde(default)]
    pub strategy_name: String,
    /// Fixed-point score in hundredths (`score * 100`) so `Eq` holds cleanly.
    #[serde(default)]
    pub score_hundredths: i64,
    #[serde(default)]
    pub signal_reason: String,
    #[serde(default)]
    pub as_of_utc: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedWatchlistPool {
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub symbols: Vec<String>,
    #[serde(default)]
    pub manual_symbols: Vec<String>,
    #[serde(default)]
    pub strategy_pool_items: Vec<CachedStrategyPoolItem>,
    #[serde(default)]
    pub bound_strategies: Vec<crate::quantvibe_client::BoundStrategySummary>,
    #[serde(default)]
    pub focus_categories: Vec<String>,
    #[serde(default)]
    pub focus_strategy: String,
    #[serde(default)]
    pub synced_at_utc: String,
}

impl CachedWatchlistPool {
    pub fn from_synced(
        agent_id: String,
        wl: &crate::quantvibe_client::AgentWatchlistAndFocus,
        synced_at_utc: String,
    ) -> Self {
        Self {
            agent_id,
            symbols: wl.symbols.clone(),
            manual_symbols: wl.manual_symbols.clone(),
            strategy_pool_items: wl
                .strategy_pool_items
                .iter()
                .map(|i| CachedStrategyPoolItem {
                    symbol: i.symbol.clone(),
                    strategy_slug: i.strategy_slug.clone(),
                    strategy_version: i.strategy_version.clone(),
                    strategy_name: i.strategy_name.clone(),
                    score_hundredths: if i.score.is_finite() {
                        (i.score * 100.0).round() as i64
                    } else {
                        0
                    },
                    signal_reason: i.signal_reason.clone(),
                    as_of_utc: i.as_of_utc.clone(),
                })
                .collect(),
            bound_strategies: wl.bound_strategies.clone(),
            focus_categories: wl.focus_categories.clone(),
            focus_strategy: wl.focus_strategy.clone(),
            synced_at_utc,
        }
    }

    pub fn matches_agent_id(&self, current_agent_id: &str) -> bool {
        let cached = self.agent_id.trim();
        let cur = current_agent_id.trim();
        cached.is_empty() || cur.is_empty() || cached == cur
    }

    pub fn to_watchlist_and_focus(&self) -> crate::quantvibe_client::AgentWatchlistAndFocus {
        crate::quantvibe_client::AgentWatchlistAndFocus {
            symbols: self.symbols.clone(),
            manual_symbols: self.manual_symbols.clone(),
            strategy_pool_items: self
                .strategy_pool_items
                .iter()
                .map(|i| crate::quantvibe_client::StrategyPoolItem {
                    symbol: i.symbol.clone(),
                    strategy_slug: i.strategy_slug.clone(),
                    strategy_version: i.strategy_version.clone(),
                    strategy_name: i.strategy_name.clone(),
                    score: (i.score_hundredths as f64) / 100.0,
                    signal_reason: i.signal_reason.clone(),
                    as_of_utc: i.as_of_utc.clone(),
                })
                .collect(),
            bound_strategies: self.bound_strategies.clone(),
            focus_categories: self.focus_categories.clone(),
            focus_strategy: self.focus_strategy.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRuntimeState {
    #[serde(default = "default_runtime_schema")]
    pub schema_version: u32,
    /// Fill ids accepted by telemetry (oldest first, bounded).
    #[serde(default)]
    pub synced_fill_ids: Vec<String>,
    /// Fill ids the server permanently rejected with HTTP 422 (e.g. outside the price band).
    #[serde(default)]
    pub unverifiable_fill_ids: Vec<String>,
    /// Fill ids already accounted locally (realized P&L, streak, UI history) even when telemetry
    /// is disabled, preventing double-counting on subsequent cycles without blocking future sync.
    #[serde(default)]
    pub locally_recorded_fill_ids: Vec<String>,
    #[serde(default)]
    pub pending_orders: BTreeMap<String, PendingOrderRecord>,
    /// Durable post-fill exit plans keyed by `entry_order_id`.
    #[serde(default)]
    pub pending_exit_plans: BTreeMap<String, PendingExitPlan>,
    /// Idempotent deduplication ledger for fill callback / monitor `fill_id`s (bounded).
    #[serde(default)]
    pub processed_callback_fill_ids: Vec<String>,
    /// Durable realized-loss closes over the trailing 35 days for IRS 30-day wash-sale checks
    /// (merged with live broker fill history on every cycle so recovery survives wipes).
    #[serde(default)]
    pub wash_sale_losses: Vec<crate::wash_sale::WashSaleLossRecord>,
    #[serde(default)]
    pub consecutive_losses: u32,
    #[serde(default)]
    pub consecutive_grounding_failures: u32,
    /// Cumulative realized P&L across synced/executed fills in fixed-point `10^-9` nanos.
    #[serde(default)]
    pub cumulative_realized_pnl_nanos: i128,
    /// Persistent funding baseline & cash-flow-adjusted performance ledger.
    #[serde(default)]
    pub funding_ledger: FundingPerformanceLedger,
    /// Last synced Cloud watchlist & bound quant strategy pool for offline/standalone resilience.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_watchlist_pool: Option<CachedWatchlistPool>,
    #[serde(default)]
    pub updated_at_utc: String,
}

fn default_runtime_schema() -> u32 {
    1
}

fn push_bounded_unique(list: &mut Vec<String>, ids: &[String]) {
    let mut existing: BTreeSet<String> = list.iter().cloned().collect();
    for id in ids {
        let trimmed = id.trim();
        if trimmed.is_empty() || existing.contains(trimmed) {
            continue;
        }
        existing.insert(trimmed.to_string());
        list.push(trimmed.to_string());
    }
    if list.len() > MAX_TRACKED_FILL_IDS {
        let excess = list.len() - MAX_TRACKED_FILL_IDS;
        list.drain(..excess);
    }
}

/// Outcome of applying a fill to the realized-loss streak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillOutcome {
    Loss,
    NonLoss,
    /// Opening fill or no cost basis available: streak unchanged.
    Neutral,
}

/// Classifies a closing fill as a realized loss or non-loss. A non-zero broker `realized_pnl`
/// wins; otherwise a SELL below (or BUY-to-cover above) the closed position's average cost is
/// a loss.
pub fn classify_fill_outcome(fill: &BrokerFill, close_avg_cost: Option<FixedDecimal>) -> FillOutcome {
    if fill.realized_pnl.is_negative() {
        return FillOutcome::Loss;
    }
    if fill.realized_pnl.is_positive() {
        return FillOutcome::NonLoss;
    }
    let Some(avg) = close_avg_cost.filter(|a| a.is_positive()) else {
        return FillOutcome::Neutral;
    };
    if !fill.fill_price.is_positive() {
        return FillOutcome::Neutral;
    }
    let loss = match fill.side {
        OrderSide::Sell => fill.fill_price < avg,
        OrderSide::Buy => fill.fill_price > avg,
    };
    if loss {
        FillOutcome::Loss
    } else {
        FillOutcome::NonLoss
    }
}

impl AgentRuntimeState {
    pub fn is_fill_known(&self, client_fill_id: &str) -> bool {
        self.synced_fill_ids.iter().any(|f| f == client_fill_id)
            || self.unverifiable_fill_ids.iter().any(|f| f == client_fill_id)
    }

    pub fn mark_synced(&mut self, ids: &[String]) {
        push_bounded_unique(&mut self.synced_fill_ids, ids);
    }

    pub fn mark_unverifiable(&mut self, ids: &[String]) {
        push_bounded_unique(&mut self.unverifiable_fill_ids, ids);
    }

    pub fn is_fill_locally_recorded(&self, client_fill_id: &str) -> bool {
        self.locally_recorded_fill_ids
            .iter()
            .any(|f| f == client_fill_id)
    }

    pub fn mark_locally_recorded(&mut self, ids: &[String]) {
        push_bounded_unique(&mut self.locally_recorded_fill_ids, ids);
    }

    pub fn has_active_pending_orders(&self) -> bool {
        self.pending_orders.values().any(|rec| !rec.completed)
    }

    pub fn is_callback_fill_processed(&self, fill_id: &str) -> bool {
        let clean = fill_id.trim();
        !clean.is_empty() && self.processed_callback_fill_ids.iter().any(|f| f == clean)
    }

    pub fn mark_callback_fill_processed(&mut self, fill_id: &str) {
        let clean = fill_id.trim();
        if !clean.is_empty() {
            push_bounded_unique(&mut self.processed_callback_fill_ids, &[clean.to_string()]);
        }
    }

    pub fn record_pending_exit_plan(&mut self, plan: PendingExitPlan) {
        let key = if !plan.entry_order_id.trim().is_empty() {
            plan.entry_order_id.trim().to_string()
        } else {
            plan.client_order_id.trim().to_string()
        };
        if key.is_empty() {
            return;
        }
        self.pending_exit_plans.insert(key, plan);
        while self.pending_exit_plans.len() > MAX_PENDING_ORDER_RECORDS {
            let oldest = self
                .pending_exit_plans
                .iter()
                .filter(|(_, p)| p.status.is_terminal())
                .min_by(|a, b| a.1.created_at_utc.cmp(&b.1.created_at_utc))
                .or_else(|| {
                    self.pending_exit_plans
                        .iter()
                        .min_by(|a, b| a.1.created_at_utc.cmp(&b.1.created_at_utc))
                })
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.pending_exit_plans.remove(&k);
                }
                None => break,
            }
        }
    }

    pub fn find_exit_plan_key(
        &self,
        order_id: &str,
        client_order_id: &str,
    ) -> Option<String> {
        let oid = order_id.trim();
        if !oid.is_empty() && self.pending_exit_plans.contains_key(oid) {
            return Some(oid.to_string());
        }
        let cid = client_order_id.trim();
        if !cid.is_empty() {
            if self.pending_exit_plans.contains_key(cid) {
                return Some(cid.to_string());
            }
            if let Some((k, _)) = self
                .pending_exit_plans
                .iter()
                .find(|(_, p)| p.client_order_id == cid || p.entry_order_id == oid)
            {
                return Some(k.clone());
            }
        }
        None
    }

    pub fn has_awaiting_exit_plans(&self) -> bool {
        self.pending_exit_plans
            .values()
            .any(|p| p.status.needs_entry_fill_monitoring())
    }

    /// Merge newly discovered realized-loss closes into the bounded 35-day wash-sale loss ledger.
    pub fn record_wash_sale_losses(
        &mut self,
        incoming: &[crate::wash_sale::WashSaleLossRecord],
        now_utc: DateTime<Utc>,
    ) {
        if !incoming.is_empty() {
            let mut seen: BTreeSet<String> = self
                .wash_sale_losses
                .iter()
                .map(|r| r.fill_id.clone())
                .collect();
            for rec in incoming {
                let fid = rec.fill_id.trim();
                if fid.is_empty() || !rec.realized_pnl.is_negative() || seen.contains(fid) {
                    continue;
                }
                seen.insert(fid.to_string());
                self.wash_sale_losses.push(rec.clone());
            }
        }
        let cutoff = now_utc - ChronoDuration::days(35);
        self.wash_sale_losses.retain(|rec| {
            DateTime::parse_from_rfc3339(rec.loss_executed_at_utc.trim())
                .map(|dt| dt.with_timezone(&Utc) >= cutoff)
                .unwrap_or(false)
        });
        if self.wash_sale_losses.len() > MAX_TRACKED_FILL_IDS {
            self.wash_sale_losses
                .sort_by(|a, b| a.loss_executed_at_utc.cmp(&b.loss_executed_at_utc));
            let excess = self.wash_sale_losses.len() - MAX_TRACKED_FILL_IDS;
            self.wash_sale_losses.drain(..excess);
        }
    }

    /// Merges out-of-band `pending_orders`, `pending_exit_plans`, and `processed_callback_fill_ids`
    /// persisted on disk (for example from a concurrent manual approval, real-time fill callback,
    /// or 60s background exit monitor) without clobbering more advanced lifecycle states.
    pub fn merge_external_pending_orders(
        &mut self,
        disk: &AgentRuntimeState,
        completed_in_cycle: &BTreeSet<String>,
    ) {
        for (broker_ref, rec) in &disk.pending_orders {
            let key = broker_ref.trim();
            if key.is_empty()
                || self.pending_orders.contains_key(key)
                || completed_in_cycle.contains(key)
            {
                continue;
            }
            self.record_pending_order(key, rec.clone());
        }
        push_bounded_unique(
            &mut self.processed_callback_fill_ids,
            &disk.processed_callback_fill_ids,
        );
        self.record_wash_sale_losses(&disk.wash_sale_losses, Utc::now());
        for (plan_key, disk_plan) in &disk.pending_exit_plans {
            match self.pending_exit_plans.get_mut(plan_key) {
                None => {
                    self.pending_exit_plans
                        .insert(plan_key.clone(), disk_plan.clone());
                }
                Some(cur) => {
                    // Preserve whichever side advanced the plan further (e.g. callback placed exit
                    // while the AI turn was running).
                    let disk_rank = exit_plan_status_rank(disk_plan.status);
                    let cur_rank = exit_plan_status_rank(cur.status);
                    if disk_rank > cur_rank
                        || (disk_rank == cur_rank && disk_plan.updated_at_utc > cur.updated_at_utc)
                    {
                        cur.status = disk_plan.status;
                        cur.updated_at_utc = disk_plan.updated_at_utc.clone();
                        if disk_plan.take_profit_price.is_some() {
                            cur.take_profit_price = disk_plan.take_profit_price;
                        }
                        if disk_plan.stop_loss_price.is_some() {
                            cur.stop_loss_price = disk_plan.stop_loss_price;
                        }
                        if disk_plan.stop_loss_limit_price.is_some() {
                            cur.stop_loss_limit_price = disk_plan.stop_loss_limit_price;
                        }
                    }
                    for eid in &disk_plan.exit_order_ids {
                        if !eid.trim().is_empty() && !cur.exit_order_ids.contains(eid) {
                            cur.exit_order_ids.push(eid.clone());
                        }
                    }
                }
            }
        }
    }

    pub fn record_pending_order(&mut self, broker_order_ref: &str, record: PendingOrderRecord) {
        let key = broker_order_ref.trim();
        if key.is_empty() {
            return;
        }
        self.pending_orders.insert(key.to_string(), record);
        while self.pending_orders.len() > MAX_PENDING_ORDER_RECORDS {
            let oldest = self
                .pending_orders
                .iter()
                .min_by(|a, b| a.1.created_at_utc.cmp(&b.1.created_at_utc))
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.pending_orders.remove(&k);
                }
                None => break,
            }
        }
    }

    /// Returns `(intent_commit_id, intent_reveal_nonce)` for a delayed fill when a matching
    /// resting-order record exists (same canonical symbol and side) and carries a commit.
    pub fn commit_for_fill(&self, fill: &BrokerFill) -> Option<(String, String)> {
        let rec = self.pending_orders.get(fill.broker_order_ref.trim())?;
        if !crate::symbols::symbols_equal(&rec.symbol, &fill.symbol) || rec.side != fill.side {
            return None;
        }
        if rec.intent_commit_id.is_empty() || rec.intent_reveal_nonce.is_empty() {
            return None;
        }
        Some((rec.intent_commit_id.clone(), rec.intent_reveal_nonce.clone()))
    }

    /// Returns the stored `close_avg_cost` for a delayed closing fill when a matching
    /// resting-order record exists.
    pub fn close_avg_cost_for_fill(&self, fill: &BrokerFill) -> Option<FixedDecimal> {
        let rec = self.pending_orders.get(fill.broker_order_ref.trim())?;
        if !crate::symbols::symbols_equal(&rec.symbol, &fill.symbol) || rec.side != fill.side {
            return None;
        }
        rec.close_avg_cost.filter(|c| c.is_positive())
    }

    /// Returns the saved AI order rationale for a delayed fill when a matching resting-order
    /// record exists (`broker_order_ref`, canonical symbol via `symbols_equal`, and `side`)
    /// and carries a non-empty rationale.
    pub fn rationale_for_fill(&self, fill: &BrokerFill) -> Option<String> {
        let rec = self.pending_orders.get(fill.broker_order_ref.trim())?;
        if !crate::symbols::symbols_equal(&rec.symbol, &fill.symbol) || rec.side != fill.side {
            return None;
        }
        let trimmed = rec.rationale.trim();
        if trimmed.is_empty() {
            return None;
        }
        Some(trimmed.to_string())
    }

    /// Accumulates realized P&L into the persistent fixed-point nanos counter.
    pub fn add_realized_pnl(&mut self, delta: FixedDecimal) {
        if delta.is_zero() {
            return;
        }
        let cur = FixedDecimal::from_scaled_nanos(self.cumulative_realized_pnl_nanos);
        if let Ok(sum) = cur.checked_add(delta) {
            self.cumulative_realized_pnl_nanos = sum.scaled_nanos();
        }
    }

    pub fn cumulative_realized_pnl(&self) -> FixedDecimal {
        FixedDecimal::from_scaled_nanos(self.cumulative_realized_pnl_nanos)
    }

    /// Applies a realized fill to the consecutive-loss streak.
    pub fn apply_fill_outcome(&mut self, outcome: FillOutcome) {
        match outcome {
            FillOutcome::Loss => {
                self.consecutive_losses = self.consecutive_losses.saturating_add(1);
            }
            FillOutcome::NonLoss => self.consecutive_losses = 0,
            FillOutcome::Neutral => {}
        }
    }

    /// Applies a delayed fill of a previously-resting order to the streak exactly once.
    pub fn apply_delayed_fill_streak(&mut self, fill: &BrokerFill) {
        let key = fill.broker_order_ref.trim().to_string();
        let Some(rec) = self.pending_orders.get(&key).cloned() else {
            return;
        };
        if rec.streak_applied {
            return;
        }
        self.apply_fill_outcome(classify_fill_outcome(fill, rec.close_avg_cost));
        if let Some(r) = self.pending_orders.get_mut(&key) {
            r.streak_applied = true;
        }
    }

    /// Marks a resting-order record's commit as revealed/completed. Clears secret commit/reveal
    /// fields so commits are never revealed twice, while retaining `rationale` and
    /// `close_avg_cost` until normal 7-day pruning so later partial fills for the same
    /// `broker_order_ref` still hydrate AI reasoning and closing P&L.
    pub fn complete_pending_order(&mut self, broker_order_ref: &str) {
        let key = broker_order_ref.trim();
        let should_remove = match self.pending_orders.get_mut(key) {
            Some(rec) => {
                rec.intent_commit_id.clear();
                rec.intent_reveal_nonce.clear();
                rec.completed = true;
                rec.rationale.trim().is_empty() && rec.close_avg_cost.is_none()
            }
            None => false,
        };
        if should_remove {
            self.pending_orders.remove(key);
        }
    }

    /// Records the Dexter outcome of a cycle that actually gated orders on grounding.
    pub fn record_grounding_outcome(&mut self, passed: bool) {
        if passed {
            self.consecutive_grounding_failures = 0;
        } else {
            self.consecutive_grounding_failures =
                self.consecutive_grounding_failures.saturating_add(1);
        }
    }

    pub fn prune(&mut self, now_utc: DateTime<Utc>) {
        let cutoff = now_utc - ChronoDuration::seconds(PENDING_ORDER_RETENTION_SECONDS);
        self.pending_orders.retain(|_, rec| {
            DateTime::parse_from_rfc3339(rec.created_at_utc.trim())
                .map(|dt| dt.with_timezone(&Utc) >= cutoff)
                .unwrap_or(false)
        });
        self.pending_exit_plans.retain(|_, plan| {
            if !plan.status.is_terminal() {
                return true;
            }
            DateTime::parse_from_rfc3339(plan.created_at_utc.trim())
                .map(|dt| dt.with_timezone(&Utc) >= cutoff)
                .unwrap_or(false)
        });
        self.record_wash_sale_losses(&[], now_utc);
    }

    /// Mask any accidental secret/token patterns in string fields prior to disk persistence.
    pub fn sanitize_for_persistence(&mut self) {
        for id in &mut self.synced_fill_ids {
            *id = mask_sensitive_for_persistence(id, &[]);
        }
        for id in &mut self.unverifiable_fill_ids {
            *id = mask_sensitive_for_persistence(id, &[]);
        }
        for id in &mut self.locally_recorded_fill_ids {
            *id = mask_sensitive_for_persistence(id, &[]);
        }
        for id in &mut self.processed_callback_fill_ids {
            *id = mask_sensitive_for_persistence(id, &[]);
        }
        for rec in self.pending_orders.values_mut() {
            rec.client_order_id = mask_sensitive_for_persistence(&rec.client_order_id, &[]);
            rec.symbol = mask_sensitive_for_persistence(&rec.symbol, &[]);
            rec.intent_commit_id = mask_sensitive_for_persistence(&rec.intent_commit_id, &[]);
            rec.intent_reveal_nonce = mask_sensitive_for_persistence(&rec.intent_reveal_nonce, &[]);
            rec.rationale = mask_sensitive_for_persistence(&rec.rationale, &[]);
            rec.run_id = mask_sensitive_for_persistence(&rec.run_id, &[]);
        }
        for plan in self.pending_exit_plans.values_mut() {
            plan.entry_order_id = mask_sensitive_for_persistence(&plan.entry_order_id, &[]);
            plan.client_order_id = mask_sensitive_for_persistence(&plan.client_order_id, &[]);
            plan.symbol = mask_sensitive_for_persistence(&plan.symbol, &[]);
            for eid in &mut plan.exit_order_ids {
                *eid = mask_sensitive_for_persistence(eid, &[]);
            }
        }
        for loss in &mut self.wash_sale_losses {
            loss.symbol = mask_sensitive_for_persistence(&loss.symbol, &[]);
            loss.underlying = mask_sensitive_for_persistence(&loss.underlying, &[]);
            loss.fill_id = mask_sensitive_for_persistence(&loss.fill_id, &[]);
        }
    }
}

fn exit_plan_status_rank(status: PendingExitPlanStatus) -> u8 {
    match status {
        PendingExitPlanStatus::AwaitingEntryFill => 0,
        PendingExitPlanStatus::PartiallyProtected => 1,
        PendingExitPlanStatus::ProtectedByNativeBracket => 2,
        PendingExitPlanStatus::ExitOrderPlaced => 2,
        PendingExitPlanStatus::Closed => 3,
        PendingExitPlanStatus::Canceled => 3,
    }
}

/// Atomically quarantines a corrupted/truncated state file to `<file>.corrupt.<YYYYMMDDTHHMMSSZ>`
/// so the agent recovers cleanly without crash-looping or losing forensic evidence.
pub fn quarantine_corrupt_state_file(path: &Path) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let parent = path.parent()?;
    let base = path.file_name()?.to_string_lossy();
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let mut candidate = parent.join(format!("{base}.corrupt.{ts}"));
    let mut suffix = 1u32;
    while candidate.exists() {
        candidate = parent.join(format!("{base}.corrupt.{ts}.{suffix}"));
        suffix = suffix.saturating_add(1);
    }
    match fs::rename(path, &candidate) {
        Ok(()) => Some(candidate),
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "failed quarantining corrupt runtime state file"
            );
            None
        }
    }
}

/// Lock-protected persistent store for [`AgentRuntimeState`].
#[derive(Debug, Clone)]
pub struct RuntimeStateStore {
    path: PathBuf,
}

impl RuntimeStateStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn from_config(config: &AgentConfig) -> Self {
        Self::new(resolve_runtime_state_path(config))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads the state; a corrupt file is an `InvalidData` error (never silently reset here).
    pub fn load(&self) -> std::io::Result<AgentRuntimeState> {
        read_json_or_default(&self.path)
    }

    /// Atomically quarantines a corrupted/truncated state file to
    /// `<file>.corrupt.<YYYYMMDDTHHMMSSZ>` and returns clean default state so the agent
    /// never crash-loops and can re-hydrate live positions & open orders 100% from the broker.
    ///
    /// Returns `(state, Some(quarantined_path))` when corruption was detected & quarantined.
    pub fn load_or_quarantine(&self) -> (AgentRuntimeState, Option<PathBuf>) {
        match self.load() {
            Ok(st) => (st, None),
            Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
                tracing::error!(
                    path = %self.path.display(),
                    error = %err,
                    "corrupted runtime state file detected; quarantining and re-hydrating from broker truth"
                );
                let q = quarantine_corrupt_state_file(&self.path);
                (AgentRuntimeState::default(), q)
            }
            Err(err) => {
                tracing::warn!(
                    path = %self.path.display(),
                    error = %err,
                    "failed reading runtime state file; falling back to empty state for broker re-hydration"
                );
                (AgentRuntimeState::default(), None)
            }
        }
    }

    /// Persists the state atomically under the exclusive advisory lock.
    pub fn save(&self, state: &AgentRuntimeState) -> std::io::Result<()> {
        let _guard = acquire_exclusive_lock(&self.path, STATE_LOCK_TIMEOUT)?;
        let mut copy = state.clone();
        copy.sanitize_for_persistence();
        copy.updated_at_utc = Utc::now().to_rfc3339();
        atomic_write_json_0600(&self.path, &copy)
    }

    /// Atomically loads, mutates, sanitizes, and persists state while holding a single
    /// exclusive advisory lock so concurrent writers (e.g. engine cycle + manual approval)
    /// cannot suffer TOCTOU clobber races.
    pub fn update<F>(&self, mutate: F) -> std::io::Result<AgentRuntimeState>
    where
        F: FnOnce(&mut AgentRuntimeState),
    {
        let _guard = acquire_exclusive_lock(&self.path, STATE_LOCK_TIMEOUT)?;
        let mut state: AgentRuntimeState = read_json_or_default(&self.path)?;
        mutate(&mut state);
        state.sanitize_for_persistence();
        state.updated_at_utc = Utc::now().to_rfc3339();
        atomic_write_json_0600(&self.path, &state)?;
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::risk::{AssetType, OrderType};

    fn fd(s: &str) -> FixedDecimal {
        FixedDecimal::from_str_exact(s).unwrap()
    }

    fn fill(side: OrderSide, px: &str, pnl: &str, order_ref: &str) -> BrokerFill {
        BrokerFill {
            client_fill_id: format!("alpaca-{order_ref}"),
            broker_order_ref: order_ref.into(),
            symbol: "NVDA".into(),
            asset_type: AssetType::Equity,
            side,
            order_type: OrderType::Limit,
            quantity: fd("1"),
            fill_price: fd(px),
            notional: fd(px),
            fee: FixedDecimal::ZERO,
            realized_pnl: fd(pnl),
            option_type: None,
            strike: None,
            expiration: None,
            executed_at_utc: Utc::now().to_rfc3339(),
            rationale: String::new(),
        }
    }

    fn cfg(agent: &str, env: ExecutionEnv) -> AgentConfig {
        AgentConfig {
            agent_id: agent.into(),
            execution_env: env,
            ..AgentConfig::default()
        }
    }

    #[test]
    fn default_state_paths_are_scoped_per_agent_and_env_and_never_shared() {
        let paper = cfg("bot-a", ExecutionEnv::Paper);
        let live = cfg("bot-a", ExecutionEnv::Live);
        let other = cfg("bot-b", ExecutionEnv::Paper);
        assert_ne!(resolve_approval_queue_path(&paper), resolve_approval_queue_path(&live));
        assert_ne!(resolve_approval_queue_path(&paper), resolve_approval_queue_path(&other));
        if std::env::var("QUANT_AGENT_VELOCITY_LEDGER_PATH").is_err() {
            assert_ne!(resolve_velocity_ledger_path(&paper), resolve_velocity_ledger_path(&live));
            assert_ne!(resolve_velocity_ledger_path(&paper), resolve_velocity_ledger_path(&other));
        }
        assert_ne!(resolve_runtime_state_path(&paper), resolve_runtime_state_path(&live));
        let name = resolve_approval_queue_path(&paper)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        assert!(name.contains("bot-a_paper"), "{name}");
    }

    #[test]
    fn scope_sanitizes_path_traversal_and_keeps_distinct_ids_apart() {
        let a = agent_state_scope("../../etc/passwd", ExecutionEnv::Live);
        let b = agent_state_scope("__.._etc_passwd", ExecutionEnv::Live);
        assert!(!a.contains('/') && !a.contains(".."), "{a}");
        assert_ne!(a, b);
        assert!(a.ends_with("_live"));
    }

    #[test]
    fn explicit_queue_path_gets_scoped_sibling_ledger_shared_by_engine_and_approvals() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = cfg("bot-a", ExecutionEnv::Live);
        c.approval_queue_path = Some(dir.path().join("q.json").to_string_lossy().to_string());
        if std::env::var("QUANT_AGENT_VELOCITY_LEDGER_PATH").is_err() {
            let ledger = resolve_velocity_ledger_path(&c);
            assert_eq!(ledger.parent().unwrap(), dir.path());
            assert!(ledger.to_string_lossy().ends_with("velocity_ledger_bot-a_live.json"));
            let state = resolve_runtime_state_path(&c);
            assert_eq!(state.parent().unwrap(), dir.path());
        }
    }

    #[test]
    fn exclusive_lock_blocks_second_holder_until_released() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("ledger.json");
        let g1 = acquire_exclusive_lock(&data, STATE_LOCK_TIMEOUT).unwrap();
        let err = acquire_exclusive_lock(&data, Duration::from_millis(50)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        drop(g1);
        let _g2 = acquire_exclusive_lock(&data, Duration::from_millis(500)).unwrap();
    }

    #[test]
    fn corrupt_state_file_is_hard_error_not_silent_default() {
        let dir = tempfile::tempdir().unwrap();
        let store = RuntimeStateStore::new(dir.path().join("s.json"));
        fs::write(store.path(), "{ not json").unwrap();
        let err = store.load().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn runtime_state_persists_synced_ids_pending_commits_and_streaks_with_0600() {
        let dir = tempfile::tempdir().unwrap();
        let store = RuntimeStateStore::new(dir.path().join("nested").join("s.json"));
        let mut st = store.load().unwrap();
        st.mark_synced(&["alpaca-1".into(), "alpaca-1".into()]);
        st.mark_unverifiable(&["alpaca-old".into()]);
        st.record_pending_order(
            "ord-9",
            PendingOrderRecord {
                client_order_id: "qv-x".into(),
                symbol: "NVDA".into(),
                side: OrderSide::Sell,
                intent_commit_id: "commit-1".into(),
                intent_reveal_nonce: "nonce-1".into(),
                close_avg_cost: Some(fd("130")),
                created_at_utc: Utc::now().to_rfc3339(),
                streak_applied: false,
                rationale: "Trim into resistance at 130 avg cost".into(),
                run_id: "run-9".into(),
                completed: false,
            },
        );
        st.record_grounding_outcome(false);
        st.record_grounding_outcome(false);
        store.save(&st).unwrap();

        let reloaded = store.load().unwrap();
        assert!(reloaded.is_fill_known("alpaca-1"));
        assert!(reloaded.is_fill_known("alpaca-old"));
        assert!(!reloaded.is_fill_known("alpaca-2"));
        assert_eq!(reloaded.synced_fill_ids.len(), 1);
        assert_eq!(reloaded.consecutive_grounding_failures, 2);
        let delayed = fill(OrderSide::Sell, "120", "0", "ord-9");
        assert_eq!(
            reloaded.commit_for_fill(&delayed),
            Some(("commit-1".to_string(), "nonce-1".to_string()))
        );
        let mut wrong_side = delayed.clone();
        wrong_side.side = OrderSide::Buy;
        assert_eq!(reloaded.commit_for_fill(&wrong_side), None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn fill_id_tracking_is_bounded_lru() {
        let mut st = AgentRuntimeState::default();
        let ids: Vec<String> = (0..(MAX_TRACKED_FILL_IDS + 10)).map(|i| format!("f-{i}")).collect();
        st.mark_synced(&ids);
        assert_eq!(st.synced_fill_ids.len(), MAX_TRACKED_FILL_IDS);
        assert!(!st.is_fill_known("f-0"));
        assert!(st.is_fill_known(&format!("f-{}", MAX_TRACKED_FILL_IDS + 9)));
    }

    #[test]
    fn consecutive_loss_streak_counts_losses_resets_on_win_and_applies_delayed_fill_once() {
        let mut st = AgentRuntimeState::default();
        st.apply_fill_outcome(classify_fill_outcome(&fill(OrderSide::Sell, "90", "0", "a"), Some(fd("100"))));
        st.apply_fill_outcome(classify_fill_outcome(&fill(OrderSide::Sell, "50", "-3", "b"), None));
        assert_eq!(st.consecutive_losses, 2);
        // Opening buy without cost basis: neutral
        st.apply_fill_outcome(classify_fill_outcome(&fill(OrderSide::Buy, "50", "0", "c"), None));
        assert_eq!(st.consecutive_losses, 2);
        st.record_pending_order(
            "ord-d",
            PendingOrderRecord {
                client_order_id: "qv-d".into(),
                symbol: "NVDA".into(),
                side: OrderSide::Sell,
                intent_commit_id: String::new(),
                intent_reveal_nonce: String::new(),
                close_avg_cost: Some(fd("100")),
                created_at_utc: Utc::now().to_rfc3339(),
                streak_applied: false,
                rationale: String::new(),
                run_id: String::new(),
                completed: false,
            },
        );
        let delayed_loss = fill(OrderSide::Sell, "95", "0", "ord-d");
        st.apply_delayed_fill_streak(&delayed_loss);
        st.apply_delayed_fill_streak(&delayed_loss);
        assert_eq!(st.consecutive_losses, 3, "delayed fill must count exactly once");
        st.apply_fill_outcome(classify_fill_outcome(&fill(OrderSide::Sell, "110", "0", "e"), Some(fd("100"))));
        assert_eq!(st.consecutive_losses, 0);
    }

    #[test]
    fn stale_pending_order_records_are_pruned() {
        let mut st = AgentRuntimeState::default();
        st.record_pending_order(
            "old",
            PendingOrderRecord {
                client_order_id: "qv-old".into(),
                symbol: "NVDA".into(),
                side: OrderSide::Buy,
                intent_commit_id: "c".into(),
                intent_reveal_nonce: "n".into(),
                close_avg_cost: None,
                created_at_utc: (Utc::now() - ChronoDuration::days(8)).to_rfc3339(),
                streak_applied: false,
                rationale: String::new(),
                run_id: String::new(),
                completed: false,
            },
        );
        st.prune(Utc::now());
        assert!(st.pending_orders.is_empty());
    }

    #[test]
    fn runtime_state_save_masks_accidental_tokens_before_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let store = RuntimeStateStore::new(dir.path().join("masked_state.json"));
        let mut st = AgentRuntimeState::default();
        st.mark_synced(&["fill-sk-proj-CanaryLeakToken1234567890".into()]);
        st.record_pending_order(
            "ord-mask",
            PendingOrderRecord {
                client_order_id: "qv-mask".into(),
                symbol: "NVDA".into(),
                side: OrderSide::Buy,
                intent_commit_id: String::new(),
                intent_reveal_nonce: String::new(),
                close_avg_cost: None,
                created_at_utc: Utc::now().to_rfc3339(),
                streak_applied: false,
                rationale: "Buy NVDA using sk-proj-RationaleSecretLeak9876543210".into(),
                run_id: "run-sk-proj-RunIdSecretLeak111122223333".into(),
                completed: false,
            },
        );
        store.save(&st).unwrap();
        let raw = fs::read_to_string(store.path()).unwrap();
        assert!(
            !raw.contains("CanaryLeakToken1234567890"),
            "persisted state leaked raw token: {raw}"
        );
        assert!(
            !raw.contains("RationaleSecretLeak9876543210"),
            "persisted rationale leaked raw token: {raw}"
        );
        assert!(
            !raw.contains("RunIdSecretLeak111122223333"),
            "persisted run_id leaked raw token: {raw}"
        );
        assert!(raw.contains("***7890"), "expected ***tail masking: {raw}");
    }

    #[test]
    fn pending_order_record_deserializes_legacy_json_without_rationale_or_run_id() {
        let legacy_json = r#"{
            "schema_version": 1,
            "synced_fill_ids": ["alpaca-old-1"],
            "unverifiable_fill_ids": [],
            "pending_orders": {
                "ord-legacy-1": {
                    "client_order_id": "qv-legacy",
                    "symbol": "BRK.B",
                    "side": "BUY",
                    "intent_commit_id": "c-legacy",
                    "intent_reveal_nonce": "n-legacy",
                    "close_avg_cost": null,
                    "created_at_utc": "2026-04-17T12:00:00Z",
                    "streak_applied": false
                }
            },
            "consecutive_losses": 0,
            "consecutive_grounding_failures": 0,
            "cumulative_realized_pnl_nanos": 0,
            "updated_at_utc": "2026-04-17T12:00:00Z"
        }"#;
        let state: AgentRuntimeState = serde_json::from_str(legacy_json).unwrap();
        let rec = state.pending_orders.get("ord-legacy-1").unwrap();
        assert_eq!(rec.client_order_id, "qv-legacy");
        assert_eq!(rec.symbol, "BRK.B");
        assert!(rec.rationale.is_empty());
        assert!(rec.run_id.is_empty());

        let mut f = fill(OrderSide::Buy, "480", "0", "ord-legacy-1");
        f.symbol = "BRK-B".into();
        assert_eq!(state.rationale_for_fill(&f), None);
    }

    #[test]
    fn rationale_for_fill_matches_symbol_parity_side_and_trims_non_empty() {
        let mut st = AgentRuntimeState::default();
        st.record_pending_order(
            "ord-brk",
            PendingOrderRecord {
                client_order_id: "qv-brk".into(),
                symbol: "BRK-B".into(),
                side: OrderSide::Buy,
                intent_commit_id: "c-brk".into(),
                intent_reveal_nonce: "n-brk".into(),
                close_avg_cost: None,
                created_at_utc: Utc::now().to_rfc3339(),
                streak_applied: false,
                rationale: "  Wide-moat compounder trading below intrinsic value.  ".into(),
                run_id: "run-brk-1".into(),
                completed: false,
            },
        );
        st.record_pending_order(
            "ord-blank",
            PendingOrderRecord {
                client_order_id: "qv-blank".into(),
                symbol: "NVDA".into(),
                side: OrderSide::Buy,
                intent_commit_id: String::new(),
                intent_reveal_nonce: String::new(),
                close_avg_cost: None,
                created_at_utc: Utc::now().to_rfc3339(),
                streak_applied: false,
                rationale: "   ".into(),
                run_id: "run-blank".into(),
                completed: false,
            },
        );

        // Dotted broker fill matches dashed pending record via symbols_equal.
        let mut brk_fill = fill(OrderSide::Buy, "485", "0", " ord-brk ");
        brk_fill.symbol = "BRK.B".into();
        assert_eq!(
            st.rationale_for_fill(&brk_fill).as_deref(),
            Some("Wide-moat compounder trading below intrinsic value.")
        );

        // Wrong side must not match.
        let mut wrong_side = brk_fill.clone();
        wrong_side.side = OrderSide::Sell;
        assert_eq!(st.rationale_for_fill(&wrong_side), None);

        // Wrong symbol must not match.
        let mut wrong_sym = brk_fill.clone();
        wrong_sym.symbol = "BRK.A".into();
        assert_eq!(st.rationale_for_fill(&wrong_sym), None);

        // Blank rationale returns None.
        let blank_fill = fill(OrderSide::Buy, "130", "0", "ord-blank");
        assert_eq!(st.rationale_for_fill(&blank_fill), None);

        // Unknown broker_order_ref returns None.
        let missing = fill(OrderSide::Buy, "485", "0", "ord-unknown");
        assert_eq!(st.rationale_for_fill(&missing), None);
    }

    #[test]
    fn complete_pending_order_clears_commit_but_retains_rationale_for_partial_fills() {
        let mut st = AgentRuntimeState::default();
        st.record_pending_order(
            "ord-part",
            PendingOrderRecord {
                client_order_id: "qv-part".into(),
                symbol: "BRK-B".into(),
                side: OrderSide::Sell,
                intent_commit_id: "c-part".into(),
                intent_reveal_nonce: "n-part".into(),
                close_avg_cost: Some(fd("500")),
                created_at_utc: Utc::now().to_rfc3339(),
                streak_applied: false,
                rationale: "Trim Berkshire into valuation stretch.".into(),
                run_id: "run-part".into(),
                completed: false,
            },
        );
        st.record_pending_order(
            "ord-empty",
            PendingOrderRecord {
                client_order_id: "qv-empty".into(),
                symbol: "NVDA".into(),
                side: OrderSide::Buy,
                intent_commit_id: "c-e".into(),
                intent_reveal_nonce: "n-e".into(),
                close_avg_cost: None,
                created_at_utc: Utc::now().to_rfc3339(),
                streak_applied: false,
                rationale: String::new(),
                run_id: "run-e".into(),
                completed: false,
            },
        );
        assert!(st.has_active_pending_orders());
        let mut part_fill = fill(OrderSide::Sell, "490", "0", "ord-part");
        part_fill.symbol = "BRK.B".into();
        assert_eq!(
            st.commit_for_fill(&part_fill),
            Some(("c-part".into(), "n-part".into()))
        );

        st.complete_pending_order("ord-part");
        st.complete_pending_order("ord-empty");
        assert!(!st.has_active_pending_orders());
        assert!(!st.pending_orders.contains_key("ord-empty"));
        // Commit is cleared so a second partial fill never reveals twice.
        assert_eq!(st.commit_for_fill(&part_fill), None);
        // Rationale & close_avg_cost remain available for subsequent partial fills until 7d prune.
        assert_eq!(
            st.rationale_for_fill(&part_fill).as_deref(),
            Some("Trim Berkshire into valuation stretch.")
        );
        assert_eq!(st.close_avg_cost_for_fill(&part_fill), Some(fd("500")));
    }

    #[test]
    fn runtime_state_store_update_and_merge_preserve_concurrent_pending_orders() {
        let dir = tempfile::tempdir().unwrap();
        let store = RuntimeStateStore::new(dir.path().join("state.json"));
        store
            .update(|st| {
                st.record_pending_order(
                    "ord-approved",
                    PendingOrderRecord {
                        client_order_id: "qv-appr".into(),
                        symbol: "MSFT".into(),
                        side: OrderSide::Buy,
                        intent_commit_id: String::new(),
                        intent_reveal_nonce: String::new(),
                        close_avg_cost: None,
                        created_at_utc: Utc::now().to_rfc3339(),
                        streak_applied: false,
                        rationale: "Approved MSFT thesis".into(),
                        run_id: "appr-1".into(),
                        completed: false,
                    },
                );
            })
            .unwrap();

        let disk = store.load().unwrap();
        let mut stale_cycle = AgentRuntimeState::default();
        let completed = BTreeSet::new();
        stale_cycle.merge_external_pending_orders(&disk, &completed);
        let mut msft_fill = fill(OrderSide::Buy, "400", "0", "ord-approved");
        msft_fill.symbol = "MSFT".into();
        assert_eq!(
            stale_cycle.rationale_for_fill(&msft_fill).as_deref(),
            Some("Approved MSFT thesis")
        );
    }

    #[test]
    fn funding_ledger_replays_live_personal_deposit_without_fake_roi_spike() {
        let mut ledger = FundingPerformanceLedger::default();
        // 1. Initial live funding: $2,000.00 (all cash)
        let o0 = ledger
            .observe_snapshot(
                "2026-12-07T08:09:35Z",
                fd("2000.00"),
                fd("2000.00"),
                fd("0"),
                fd("0"),
                None,
            )
            .unwrap();
        assert!((o0.cumulative_funded_usd - 2000.0).abs() < 1e-6);
        assert!((o0.funded_return_pct - 0.0).abs() < 1e-6);
        assert!((o0.drawdown_pct - 0.0).abs() < 1e-6);

        // 2. Normal stock buy + Day 1 close: $2,005.05 (+$5.05 unrealized)
        let o1 = ledger
            .observe_snapshot(
                "2026-12-07T20:00:00Z",
                fd("2005.05"),
                fd("1112.10"),
                fd("0"),
                fd("5.05"),
                None,
            )
            .unwrap();
        assert!((o1.detected_cash_flow_usd - 0.0).abs() < 1e-6);
        assert!((o1.cumulative_funded_usd - 2000.0).abs() < 1e-6);
        assert!((o1.investment_pnl_usd - 5.05).abs() < 1e-4);

        // 3. Day 2 pre-deposit [51]: $2,006.27 (+$6.27 unrealized)
        let o2 = ledger
            .observe_snapshot(
                "2026-12-08T06:48:00Z",
                fd("2006.27"),
                fd("1112.10"),
                fd("0"),
                fd("6.27"),
                None,
            )
            .unwrap();
        assert!((o2.detected_cash_flow_usd - 0.0).abs() < 1e-6);

        // 4. Day 2 post-wire [52]: +$3,000.00 cash deposit ($1,112.10 -> $4,112.10), equity $5,006.18
        let o3 = ledger
            .observe_snapshot(
                "2026-12-08T07:07:00Z",
                fd("5006.18"),
                fd("4112.10"),
                fd("0"),
                fd("6.18"),
                None,
            )
            .unwrap();
        assert!((o3.detected_cash_flow_usd - 3000.0).abs() < 0.02);
        assert!((o3.cumulative_funded_usd - 5000.0).abs() < 0.02);
        assert!((o3.net_funded_usd - 5000.0).abs() < 0.02);
        assert!((o3.investment_pnl_usd - 6.18).abs() < 0.02);
        assert!(
            (o3.funded_return_pct - 0.1236).abs() < 0.02,
            "deposit must NEVER fabricate +150% ROI, got {}",
            o3.funded_return_pct
        );
        assert!(o3.drawdown_pct < 0.1, "got {}", o3.drawdown_pct);

        // 5. Day 2 latest: deployed cash into stocks ($4,112.10 -> $1,625.98), equity $5,014.46
        let o4 = ledger
            .observe_snapshot(
                "2026-12-08T22:13:00Z",
                fd("5014.46"),
                fd("1625.98"),
                fd("0"),
                fd("14.49"),
                None,
            )
            .unwrap();
        assert!((o4.detected_cash_flow_usd - 0.0).abs() < 1e-6);
        assert!((o4.cumulative_funded_usd - 5000.0).abs() < 0.02);
        assert!((o4.net_funded_usd - 5000.0).abs() < 0.02);
        assert!((o4.investment_pnl_usd - 14.46).abs() < 0.02);
        // True funded return = +$14.46 / $5,000.00 = +0.2892% (~+0.29%)
        assert!(
            (o4.funded_return_pct - 0.2892).abs() < 0.02,
            "expected ~+0.29% ROI, got {}",
            o4.funded_return_pct
        );
        assert!(
            (o4.time_weighted_return_pct - 0.475).abs() < 0.05,
            "expected ~+0.48% TWRR, got {}",
            o4.time_weighted_return_pct
        );
        assert!(o4.drawdown_pct < 0.1, "got {}", o4.drawdown_pct);
        // Same-day cumulative cash flow persists for repeat cycles on 2026-12-08
        assert!((o4.intraday_net_cash_flow_usd - 3000.0).abs() < 0.02);
    }

    #[test]
    fn funding_ledger_preserves_gain_across_position_sale_and_withdrawal() {
        let mut ledger = FundingPerformanceLedger::default();
        // Start with $5,000 funded
        ledger
            .observe_snapshot(
                "2026-12-01T15:00:00Z",
                fd("5000.00"),
                fd("5000.00"),
                fd("0"),
                fd("0"),
                None,
            )
            .unwrap();
        // Buy $4,000 stock -> gains +$500 unrealized ($5,500 NAV)
        let o_gain = ledger
            .observe_snapshot(
                "2026-12-02T15:00:00Z",
                fd("5500.00"),
                fd("1000.00"),
                fd("0"),
                fd("500.00"),
                None,
            )
            .unwrap();
        assert!((o_gain.investment_pnl_usd - 500.0).abs() < 0.01);
        assert!((o_gain.funded_return_pct - 10.0).abs() < 0.01);

        // Sell winning position completely to cash — EVEN IF broker lags realized_pnl at 0!
        let o_sold = ledger
            .observe_snapshot(
                "2026-12-03T15:00:00Z",
                fd("5500.00"),
                fd("5500.00"),
                fd("0"),
                fd("0"),
                None,
            )
            .unwrap();
        assert!(
            (o_sold.detected_cash_flow_usd - 0.0).abs() < 1e-6,
            "selling a winner to cash must NEVER be misclassified as a deposit"
        );
        assert!((o_sold.cumulative_funded_usd - 5000.0).abs() < 0.01);
        assert!((o_sold.investment_pnl_usd - 500.0).abs() < 0.01);
        assert!((o_sold.funded_return_pct - 10.0).abs() < 0.01);
        assert!((o_sold.drawdown_pct - 0.0).abs() < 1e-6);

        // Wire $2,000 OUT ($5,500 -> $3,500)
        let o_withdraw = ledger
            .observe_snapshot(
                "2026-12-04T15:00:00Z",
                fd("3500.00"),
                fd("3500.00"),
                fd("0"),
                fd("0"),
                None,
            )
            .unwrap();
        assert!((o_withdraw.detected_cash_flow_usd - (-2000.0)).abs() < 0.01);
        assert!(
            (o_withdraw.cumulative_funded_usd - 5000.0).abs() < 0.01,
            "withdrawal must NOT reduce cumulative funded baseline"
        );
        assert!((o_withdraw.net_funded_usd - 3000.0).abs() < 0.01);
        assert!(
            (o_withdraw.investment_pnl_usd - 500.0).abs() < 0.01,
            "investment P&L must remain +$500 after withdrawal"
        );
        assert!(
            (o_withdraw.funded_return_pct - 10.0).abs() < 0.01,
            "return must remain +10.00% after withdrawal"
        );
        assert!(
            (o_withdraw.drawdown_pct - 0.0).abs() < 1e-6,
            "withdrawal must NEVER fabricate fake drawdown"
        );
    }

    #[test]
    fn funding_ledger_rejects_lagging_pnl_trade_false_positives_and_keeps_et_intraday_adjustment() {
        let mut ledger = FundingPerformanceLedger::default();
        // Start with $5,000 funded: $1,000 cash + $4,000 stock
        ledger
            .observe_snapshot(
                "2026-12-01T15:00:00Z",
                fd("5000.00"),
                fd("1000.00"),
                fd("0"),
                fd("0"),
                None,
            )
            .unwrap();
        // 1. Stock rallies +$200 AND is sold to cash while broker lags realized_pnl at 0
        let o_win_sell = ledger
            .observe_snapshot(
                "2026-12-02T15:00:00Z",
                fd("5200.00"),
                fd("5200.00"),
                fd("0"),
                fd("0"),
                None,
            )
            .unwrap();
        assert!(
            o_win_sell.detected_cash_flow_usd.abs() < 1e-6,
            "winning sale with lagging realized_pnl must NOT look like a deposit, got {}",
            o_win_sell.detected_cash_flow_usd
        );
        assert!((o_win_sell.cumulative_funded_usd - 5000.0).abs() < 0.01);
        assert!((o_win_sell.funded_return_pct - 4.0).abs() < 0.01);

        // 2. Buy $4,000 stock that immediately drops -$200 while broker lags unrealized_pnl at 0
        let o_lose_buy = ledger
            .observe_snapshot(
                "2026-12-03T15:00:00Z",
                fd("5000.00"),
                fd("1200.00"),
                fd("0"),
                fd("0"),
                None,
            )
            .unwrap();
        assert!(
            o_lose_buy.detected_cash_flow_usd.abs() < 1e-6,
            "losing buy with lagging unrealized_pnl must NOT look like a withdrawal, got {}",
            o_lose_buy.detected_cash_flow_usd
        );
        assert!((o_lose_buy.cumulative_funded_usd - 5000.0).abs() < 0.01);
        assert!((o_lose_buy.funded_return_pct - 0.0).abs() < 0.01);
        // Cumulative peak-to-trough drawdown is now 3.85% ($5,200 -> $5,000)
        assert!((o_lose_buy.drawdown_pct - 3.846).abs() < 0.05);

        // 3. On a subsequent GREEN day (last_equity=$5,000, equity=$5,050) with an afternoon
        //    EXPLICIT $1,000 withdrawal at 15:00 ET (20:00 UTC) and evening check at 19:30 ET (00:30 UTC next day):
        //    - ET trading day stays 2026-12-08 across 00:00 UTC rollover!
        //    - Explicit withdrawal adjusts last_equity ($5,000 -> $4,000) and keeps INTRADAY
        //      drawdown_pct == 0 (never leaking prior-day cumulative drawdown onto a green day!).
        let o_wd = ledger
            .observe_snapshot(
                "2026-12-08T20:00:00Z", // 15:00 EST
                fd("4050.00"),
                fd("200.00"),
                fd("0"),
                fd("50.00"),
                Some(fd("-1000.00")),
            )
            .unwrap();
        assert!((o_wd.detected_cash_flow_usd - (-1000.0)).abs() < 0.05);
        assert!((o_wd.intraday_net_cash_flow_usd - (-1000.0)).abs() < 0.05);

        let mut evening_snap = AccountSnapshot {
            as_of_utc: "2026-12-09T00:30:00Z".to_string(), // 19:30 EST (SAME ET trading day!)
            equity_nav: fd("4050.00"),
            cash: fd("200.00"),
            last_equity: fd("5000.00"),
            roi_pct: fd("-19.00"),
            drawdown_pct: fd("19.00"),
            ..Default::default()
        };
        ledger.apply_to_pre_snapshot(&mut evening_snap, FixedDecimal::ZERO);
        assert!(
            (evening_snap.last_equity.to_f64() - 4000.0).abs() < 0.05,
            "evening ET session must retain same-ET-day explicit withdrawal last_equity adjustment, got {}",
            evening_snap.last_equity
        );
        assert!(
            evening_snap.drawdown_pct.is_zero(),
            "green day after explicit withdrawal must have 0% intraday drawdown, got {}",
            evening_snap.drawdown_pct
        );
        assert!(
            (evening_snap.roi_pct.to_f64() - 1.0).abs() < 0.05,
            "funded roi_pct must be +$50/$5,000 = +1.00%, got {}",
            evening_snap.roi_pct
        );

        // 3b. Unverified HEURISTIC drop (-3% cash drop with no explicit transfer confirmation)
        //     must NEVER lower `last_equity` (fail-closed safety so Stage A/B drawdown breakers stay armed!).
        let mut guard_ledger = FundingPerformanceLedger::default();
        guard_ledger
            .observe_snapshot(
                "2026-12-10T15:00:00Z",
                fd("100000.00"),
                fd("100000.00"),
                fd("0"),
                fd("0"),
                None,
            )
            .unwrap();
        guard_ledger
            .observe_snapshot(
                "2026-12-10T15:15:00Z",
                fd("97000.00"),
                fd("97000.00"),
                fd("0"),
                fd("0"),
                None,
            )
            .unwrap();
        let mut dd_snap = AccountSnapshot {
            as_of_utc: "2026-12-10T15:15:00Z".to_string(),
            equity_nav: fd("97000.00"),
            cash: fd("97000.00"),
            last_equity: fd("100000.00"),
            roi_pct: fd("-3.00"),
            drawdown_pct: fd("3.00"),
            ..Default::default()
        };
        guard_ledger.apply_to_pre_snapshot(&mut dd_snap, FixedDecimal::ZERO);
        assert_eq!(
            dd_snap.last_equity,
            fd("100000.00"),
            "heuristic withdrawal must NEVER lower last_equity and disarm drawdown safety gates"
        );
        assert_eq!(dd_snap.drawdown_pct, fd("3.00"));

        // 4. Large explicit deposit into small account ($100 + $3,000 -> $2,950 after -$150 loss)
        let mut small = FundingPerformanceLedger::default();
        small
            .observe_snapshot(
                "2026-12-01T15:00:00Z",
                fd("100.00"),
                fd("100.00"),
                fd("0"),
                fd("0"),
                None,
            )
            .unwrap();
        let o_big = small
            .observe_snapshot(
                "2026-12-02T15:00:00Z",
                fd("2950.00"),
                fd("100.00"),
                fd("0"),
                fd("-150.00"),
                Some(fd("3000.00")),
            )
            .unwrap();
        assert!((o_big.detected_cash_flow_usd - 3000.0).abs() < 1e-6);
        assert!((o_big.cumulative_funded_usd - 3100.0).abs() < 0.01);
        assert!((o_big.investment_pnl_usd - (-150.0)).abs() < 0.01);
        assert!((o_big.funded_return_pct - (-4.8387)).abs() < 0.05);
        assert!((o_big.time_weighted_return_pct - (-4.8387)).abs() < 0.05);
    }

    #[test]
    fn funding_ledger_blocks_high_gain_option_sale_false_deposit_and_handles_house_money() {
        // 1. 3x option sale with lagging broker realized_pnl=0:
        //    $500 option -> $1,000 (+$500 upnl) -> sold for $1,500 with rpnl=0
        //    (delta_nav=+500, delta_cash=+1500, delta_pnl=-500, residual=+1000).
        //    MUST NOT fabricate a +$1,000 external cash deposit!
        let mut opt = FundingPerformanceLedger::default();
        opt.observe_snapshot(
            "2026-12-01T15:00:00Z",
            fd("4500.00"),
            fd("4500.00"),
            fd("0"),
            fd("0"),
            None,
        )
        .unwrap();
        opt.observe_snapshot(
            "2026-12-02T15:00:00Z",
            fd("5000.00"),
            fd("4000.00"),
            fd("0"),
            fd("500.00"),
            None,
        )
        .unwrap();
        let o_sell = opt
            .observe_snapshot(
                "2026-12-03T15:00:00Z",
                fd("5500.00"),
                fd("5500.00"),
                fd("0"),
                fd("0"),
                None,
            )
            .unwrap();
        assert!(
            o_sell.detected_cash_flow_usd.abs() < 1e-6,
            "3x option sale with lagging rpnl must NOT fabricate deposit, got {}",
            o_sell.detected_cash_flow_usd
        );
        assert!((o_sell.cumulative_funded_usd - 4500.0).abs() < 0.01);
        assert!((o_sell.investment_pnl_usd - 1000.0).abs() < 0.01);
        assert!((o_sell.funded_return_pct - (1000.0 / 4500.0 * 100.0)).abs() < 0.05);

        // 2. 10x option sale ($100 cost, $400 prev_upnl -> sold for $1,000 with lagging rpnl=0)
        let mut tenx = FundingPerformanceLedger::default();
        tenx.observe_snapshot(
            "2026-12-01T15:00:00Z",
            fd("5000.00"),
            fd("5000.00"),
            fd("0"),
            fd("0"),
            None,
        )
        .unwrap();
        tenx.observe_snapshot(
            "2026-12-02T15:00:00Z",
            fd("5400.00"),
            fd("4900.00"),
            fd("0"),
            fd("400.00"),
            None,
        )
        .unwrap();
        let o_10x = tenx
            .observe_snapshot(
                "2026-12-03T15:00:00Z",
                fd("5900.00"),
                fd("5900.00"),
                fd("0"),
                fd("0"),
                None,
            )
            .unwrap();
        assert!(
            o_10x.detected_cash_flow_usd.abs() < 1e-6,
            "10x option sale with lagging rpnl must NOT fabricate deposit, got {}",
            o_10x.detected_cash_flow_usd
        );
        assert!((o_10x.investment_pnl_usd - 900.0).abs() < 0.01);
        assert!((o_10x.funded_return_pct - 18.0).abs() < 0.05);

        // 3. House-money withdrawal exceeding initial principal ($2k -> $6k -> withdraw $3k -> $3k)
        let mut hm = FundingPerformanceLedger::default();
        hm.observe_snapshot(
            "2026-12-01T15:00:00Z",
            fd("2000.00"),
            fd("2000.00"),
            fd("0"),
            fd("0"),
            None,
        )
        .unwrap();
        hm.observe_snapshot(
            "2026-12-02T15:00:00Z",
            fd("6000.00"),
            fd("6000.00"),
            fd("4000.00"),
            fd("0"),
            None,
        )
        .unwrap();
        let o_hm = hm
            .observe_snapshot(
                "2026-12-03T15:00:00Z",
                fd("3000.00"),
                fd("3000.00"),
                fd("4000.00"),
                fd("0"),
                None,
            )
            .unwrap();
        assert!((o_hm.detected_cash_flow_usd - (-3000.0)).abs() < 0.01);
        assert!((o_hm.cumulative_funded_usd - 2000.0).abs() < 0.01);
        assert!((o_hm.net_funded_usd - (-1000.0)).abs() < 0.01);
        assert!((o_hm.investment_pnl_usd - 4000.0).abs() < 0.01);
        assert!((o_hm.funded_return_pct - 200.0).abs() < 0.05);
        assert_eq!(o_hm.drawdown_pct, 0.0);

        // 4. Same-ET-day explicit withdrawal (-$1,000) + heuristic deposit (+$500) -> net -$500 on last_equity
        let mut mixed = FundingPerformanceLedger::default();
        mixed
            .observe_snapshot(
                "2026-12-08T15:00:00Z",
                fd("5000.00"),
                fd("5000.00"),
                fd("0"),
                fd("0"),
                None,
            )
            .unwrap();
        mixed
            .observe_snapshot(
                "2026-12-08T16:00:00Z",
                fd("4000.00"),
                fd("4000.00"),
                fd("0"),
                fd("0"),
                Some(fd("-1000.00")),
            )
            .unwrap();
        mixed
            .observe_snapshot(
                "2026-12-08T17:00:00Z",
                fd("4500.00"),
                fd("4500.00"),
                fd("0"),
                fd("0"),
                None,
            )
            .unwrap();
        let mut mixed_snap = AccountSnapshot {
            as_of_utc: "2026-12-08T18:00:00Z".to_string(),
            equity_nav: fd("4500.00"),
            cash: fd("4500.00"),
            last_equity: fd("5000.00"),
            roi_pct: fd("-10.00"),
            drawdown_pct: fd("10.00"),
            ..Default::default()
        };
        mixed.apply_to_pre_snapshot(&mut mixed_snap, FixedDecimal::ZERO);
        assert!(
            (mixed_snap.last_equity.to_f64() - 4500.0).abs() < 0.05,
            "mixed explicit withdrawal + heuristic deposit should adjust last_equity by -$500 to $4,500, got {}",
            mixed_snap.last_equity
        );
        assert!(mixed_snap.drawdown_pct.is_zero());
    }

    #[test]
    fn runtime_state_persists_and_reloads_cached_watchlist_pool_for_offline_resilience() {
        let dir = tempfile::tempdir().unwrap();
        let store = RuntimeStateStore::new(dir.path().join("runtime_state.json"));
        let wl = crate::quantvibe_client::AgentWatchlistAndFocus {
            symbols: vec!["AAPL".to_string(), "NVDA".to_string()],
            manual_symbols: vec!["AAPL".to_string()],
            strategy_pool_items: vec![
                crate::quantvibe_client::StrategyPoolItem {
                    symbol: "NVDA".to_string(),
                    strategy_slug: "system-quant-momentum-leaders".to_string(),
                    strategy_version: "1.0.0".to_string(),
                    strategy_name: "Quant Momentum Leaders".to_string(),
                    score: 91.25,
                    signal_reason: "3M +38.0%, RSI 62.0".to_string(),
                    as_of_utc: "2026-12-09T18:00:00Z".to_string(),
                },
                crate::quantvibe_client::StrategyPoolItem {
                    symbol: "AVGO".to_string(),
                    strategy_slug: "system-quant-momentum-leaders".to_string(),
                    strategy_version: "1.0.0".to_string(),
                    strategy_name: "Quant Momentum Leaders".to_string(),
                    score: f64::NAN,
                    signal_reason: "non-finite score guard".to_string(),
                    as_of_utc: "2026-12-09T18:00:00Z".to_string(),
                },
            ],
            bound_strategies: vec![crate::quantvibe_client::BoundStrategySummary {
                template_slug: "system-quant-momentum-leaders".to_string(),
                name: "Quant Momentum Leaders".to_string(),
                is_system: true,
                pinned_version: String::new(),
                max_symbols: 10,
                enabled: true,
            }],
            focus_categories: vec!["semiconductors_ai".to_string()],
            focus_strategy: "momentum".to_string(),
        };
        let cached = CachedWatchlistPool::from_synced(
            "ag_offline_1".to_string(),
            &wl,
            "2026-12-09T18:05:00Z".to_string(),
        );
        store
            .update(|st| {
                st.cached_watchlist_pool = Some(cached);
            })
            .unwrap();

        let (reloaded, quarantined) = store.load_or_quarantine();
        assert!(quarantined.is_none());
        let pool = reloaded
            .cached_watchlist_pool
            .expect("cached_watchlist_pool persisted");
        assert!(pool.matches_agent_id("ag_offline_1"));
        assert!(!pool.matches_agent_id("ag_other"));
        let restored = pool.to_watchlist_and_focus();
        assert_eq!(restored.symbols, vec!["AAPL", "NVDA"]);
        assert_eq!(restored.manual_symbols, vec!["AAPL"]);
        assert_eq!(restored.strategy_pool_items.len(), 2);
        assert!((restored.strategy_pool_items[0].score - 91.25).abs() < 1e-6);
        assert_eq!(restored.strategy_pool_items[1].score, 0.0);
    }
}
