use crate::adapters::extract_quote_price;
use crate::broker::{AssetSpec, Broker, BrokerError, OrderSubmission};
use crate::config::{AgentConfig, ExecutionEnv};
use crate::decimal::FixedDecimal;
use crate::dlp::{mask_sensitive_for_persistence, redact_secrets, scan_json, DlpScanMode};
use crate::exit_manager::{ExitOrderManager, OrderFillCallbackEvent};
use crate::permission::{
    build_order_permission_input, build_sector_by_symbol, evaluate_permission,
    extract_market_regime_and_vix, extract_symbol_sector_industry,
    infer_us_market_session_with_mode, ledger_required_for_effect,
    resolve_effective_schedule_mode, velocity_ledger_enforced, PermissionInputContext,
    PermissionOutcome, PermissionRiskEffect, ProFormaBook, VelocityEntry, VelocityLedger,
};
use crate::quantvibe_client::{is_loopback_host, QuantVibeClient};
use crate::risk::{
    compute_order_exposure_notional, evaluate_order_batch_with_context, symbol_underlying_root,
    AssetType, OrderClass, OrderIntent, OrderSide, RiskEvalContext, RiskPolicy,
};
use crate::state::{
    acquire_exclusive_lock, atomic_write_json_0600, read_json_or_default, PendingExitPlan,
    PendingExitPlanStatus, PendingOrderRecord, RuntimeStateStore, STATE_LOCK_TIMEOUT,
};
use crate::symbols::{canonicalize_symbol, symbols_equal};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use chrono_tz::America::New_York;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::Mutex as TokioMutex;

const MAX_TERMINAL_APPROVAL_RECORDS: usize = 500;
const TERMINAL_APPROVAL_RETENTION_DAYS: i64 = 30;

fn approval_exec_mutex_for_path(path: &Path) -> Arc<TokioMutex<()>> {
    static LOCKS: OnceLock<StdMutex<BTreeMap<PathBuf, Arc<TokioMutex<()>>>>> = OnceLock::new();
    let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut guard = LOCKS
        .get_or_init(|| StdMutex::new(BTreeMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    Arc::clone(guard.entry(key).or_insert_with(|| Arc::new(TokioMutex::new(()))))
}

/// Drops terminal (`status != Pending`) approval records older than 30 days and caps remaining
/// terminal records at `MAX_TERMINAL_APPROVAL_RECORDS` oldest-first. `Pending` records are kept.
fn prune_terminal_records(records: &mut Vec<PendingApprovalRecord>, now_utc: DateTime<Utc>) -> bool {
    let cutoff = now_utc - ChronoDuration::days(TERMINAL_APPROVAL_RETENTION_DAYS);
    let before = records.len();
    records.retain(|rec| {
        if rec.status == PendingApprovalStatus::Pending {
            return true;
        }
        let ts_raw = rec.resolved_at_utc.as_deref().unwrap_or(&rec.created_at_utc);
        DateTime::parse_from_rfc3339(ts_raw)
            .map(|dt| dt.with_timezone(&Utc) >= cutoff)
            .unwrap_or(false)
    });
    let mut terminal_indices: Vec<(String, usize)> = records
        .iter()
        .enumerate()
        .filter(|(_, r)| r.status != PendingApprovalStatus::Pending)
        .map(|(idx, r)| {
            let ts = r
                .resolved_at_utc
                .as_deref()
                .unwrap_or(&r.created_at_utc)
                .to_string();
            (ts, idx)
        })
        .collect();
    if terminal_indices.len() > MAX_TERMINAL_APPROVAL_RECORDS {
        terminal_indices.sort();
        let excess = terminal_indices.len() - MAX_TERMINAL_APPROVAL_RECORDS;
        let drop_set: BTreeSet<usize> = terminal_indices
            .into_iter()
            .take(excess)
            .map(|(_, idx)| idx)
            .collect();
        let mut idx = 0usize;
        records.retain(|_| {
            let keep = !drop_set.contains(&idx);
            idx += 1;
            keep
        });
    }
    records.len() != before
}
use thiserror::Error;
use url::Url;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum ApprovalError {
    #[error("approval intent `{0}` not found")]
    NotFound(String),
    #[error("approval intent `{id}` is not pending (current status: {status:?})")]
    NotPending {
        id: String,
        status: PendingApprovalStatus,
    },
    #[error("approval intent SHA-256 verification failed: {0}")]
    Sha256Mismatch(String),
    #[error("approval intent `{0}` expired before approval")]
    Expired(String),
    #[error("live real-money approval requires explicit `--confirm-live` flag and live broker")]
    LiveConfirmationRequired,
    #[error("cannot verify live spot price for `{0}` at approval time")]
    MissingLiveSpot(String),
    #[error("live spot price drifted beyond collar since review ({0})")]
    QuoteDriftedBeyondCollar(String),
    #[error("Stage A hard risk check rejected intent at approval time ({code}): {reason}")]
    StageARejected { code: String, reason: String },
    #[error("broker error during approval execution: {0}")]
    Broker(#[from] BrokerError),
    #[error("approval queue I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("approval queue JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("approval scope mismatch (cross-agent / cross-env / broker-env): {0}")]
    ScopeMismatch(String),
    #[error("VELOCITY_LEDGER_IO_ERROR: {0}")]
    VelocityLedgerIo(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PendingApprovalStatus {
    Pending,
    Approved,
    Submitted,
    Rejected,
    Expired,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApprovalRecord {
    pub intent_id: String,
    pub intent_sha256: String,
    pub agent_id: String,
    pub execution_env: ExecutionEnv,
    pub order: OrderIntent,
    pub observed_spot_price: FixedDecimal,
    pub notional_usd: FixedDecimal,
    pub matched_rule_ids: Vec<String>,
    pub explanation: String,
    pub created_at_utc: String,
    pub expires_at_utc: String,
    pub status: PendingApprovalStatus,
    #[serde(default)]
    pub broker_order_ref: Option<String>,
    #[serde(default)]
    pub resolved_at_utc: Option<String>,
    #[serde(default)]
    pub resolution_note: Option<String>,
    /// Sector captured at enqueue time (fallback for the approve-time policy re-check).
    #[serde(default)]
    pub sector: Option<String>,
    /// Industry captured at enqueue time (fallback for the approve-time policy re-check).
    #[serde(default)]
    pub industry: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ApprovalQueueFile {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    records: Vec<PendingApprovalRecord>,
}

fn default_schema_version() -> u32 {
    1
}

/// Computes canonical deterministic SHA-256 over the exact order intent fields to prevent
/// on-disk tampering or accidental approval of a different order.
pub fn compute_intent_sha256(
    agent_id: &str,
    execution_env: ExecutionEnv,
    order: &OrderIntent,
) -> String {
    let mut canonical = format!(
        "v2|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        agent_id.trim(),
        execution_env.as_str(),
        order.client_order_id.trim(),
        order
            .position_intent
            .map(crate::risk::PositionIntentKind::as_wire_str)
            .unwrap_or(""),
        canonicalize_symbol(&order.symbol),
        order.asset_type.as_wire_str(),
        order.side.as_wire_str(),
        order.order_type.as_wire_str(),
        order.quantity,
        order
            .limit_price
            .map(|p| p.to_string())
            .unwrap_or_default(),
        order.stop_price.map(|p| p.to_string()).unwrap_or_default(),
        order.option_type.as_deref().unwrap_or(""),
        order.strike.map(|s| s.to_string()).unwrap_or_default(),
        order.expiration.as_deref().unwrap_or(""),
        order.extended_hours,
        order.time_in_force.as_deref().unwrap_or("day"),
    );
    if order.order_class.is_some()
        || order.take_profit_price.is_some()
        || order.stop_loss_price.is_some()
        || order.stop_loss_limit_price.is_some()
    {
        canonical.push_str(&format!(
            "|{}|{}|{}|{}",
            order
                .order_class
                .map(crate::risk::OrderClass::as_wire_str)
                .unwrap_or(""),
            order
                .take_profit_price
                .map(|p| p.to_string())
                .unwrap_or_default(),
            order
                .stop_loss_price
                .map(|p| p.to_string())
                .unwrap_or_default(),
            order
                .stop_loss_limit_price
                .map(|p| p.to_string())
                .unwrap_or_default(),
        ));
    }
    let mut h = Sha256::new();
    h.update(canonical.as_bytes());
    hex::encode(h.finalize())
}

/// Resolves the local approval queue path (scoped per `(agent_id, execution_env)` by default).
pub fn resolve_approval_queue_path(config: &AgentConfig) -> PathBuf {
    crate::state::resolve_approval_queue_path(config)
}

/// Optional symbol metadata captured at enqueue time so the approve-time policy re-check can
/// still match sector/industry rules when fresh metadata is unavailable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApprovalMetadata {
    pub sector: Option<String>,
    pub industry: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ApprovalQueue {
    path: PathBuf,
}

const CLAIM_NOTE_PREFIX: &str = "Approval claimed by operator";

impl ApprovalQueue {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn from_config(config: &AgentConfig) -> Self {
        Self::new(resolve_approval_queue_path(config))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load_file(&self) -> Result<ApprovalQueueFile, ApprovalError> {
        Ok(read_json_or_default(&self.path)?)
    }

    fn save_file(&self, data: &ApprovalQueueFile) -> Result<(), ApprovalError> {
        Ok(atomic_write_json_0600(&self.path, data)?)
    }

    /// Runs `f` under the queue's exclusive advisory lock with a FRESH load (load -> mutate ->
    /// atomic save), so concurrent daemon enqueues and CLI approve/reject/list calls can never
    /// lose updates or double-approve. `f` returns `(result, changed)`; the file is saved only
    /// when `changed` is true, and is saved even when `result` is an error.
    fn with_locked<T>(
        &self,
        f: impl FnOnce(&mut ApprovalQueueFile) -> (Result<T, ApprovalError>, bool),
    ) -> Result<T, ApprovalError> {
        let _guard = acquire_exclusive_lock(&self.path, STATE_LOCK_TIMEOUT)?;
        let mut data = self.load_file()?;
        let (result, changed) = f(&mut data);
        if changed {
            self.save_file(&data)?;
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &self,
        agent_id: &str,
        execution_env: ExecutionEnv,
        order: OrderIntent,
        observed_spot_price: FixedDecimal,
        notional_usd: FixedDecimal,
        matched_rule_ids: Vec<String>,
        explanation: String,
        ttl_seconds: u64,
        now_utc: DateTime<Utc>,
    ) -> Result<PendingApprovalRecord, ApprovalError> {
        self.enqueue_with_metadata(
            agent_id,
            execution_env,
            order,
            observed_spot_price,
            notional_usd,
            matched_rule_ids,
            explanation,
            ttl_seconds,
            now_utc,
            ApprovalMetadata::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_with_metadata(
        &self,
        agent_id: &str,
        execution_env: ExecutionEnv,
        order: OrderIntent,
        observed_spot_price: FixedDecimal,
        notional_usd: FixedDecimal,
        matched_rule_ids: Vec<String>,
        explanation: String,
        ttl_seconds: u64,
        now_utc: DateTime<Utc>,
        metadata: ApprovalMetadata,
    ) -> Result<PendingApprovalRecord, ApprovalError> {
        let intent_id = format!("appr-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let intent_sha256 = compute_intent_sha256(agent_id, execution_env, &order);
        let expires_at = now_utc + ChronoDuration::seconds(ttl_seconds.max(1) as i64);
        let record = PendingApprovalRecord {
            intent_id,
            intent_sha256,
            agent_id: agent_id.to_string(),
            execution_env,
            order,
            observed_spot_price,
            notional_usd,
            matched_rule_ids,
            explanation: mask_sensitive_for_persistence(&explanation, &[]),
            created_at_utc: now_utc.to_rfc3339(),
            expires_at_utc: expires_at.to_rfc3339(),
            status: PendingApprovalStatus::Pending,
            broker_order_ref: None,
            resolved_at_utc: None,
            resolution_note: None,
            sector: metadata.sector,
            industry: metadata.industry,
        };
        let rec_clone = record.clone();
        self.with_locked(move |data| {
            data.records.push(rec_clone);
            prune_terminal_records(&mut data.records, now_utc);
            (Ok(()), true)
        })?;
        Ok(record)
    }

    pub fn list(&self, now_utc: DateTime<Utc>) -> Result<Vec<PendingApprovalRecord>, ApprovalError> {
        self.with_locked(|data| {
            let mut changed = false;
            for rec in &mut data.records {
                if rec.status == PendingApprovalStatus::Pending && is_expired(rec, now_utc) {
                    rec.status = PendingApprovalStatus::Expired;
                    rec.resolved_at_utc = Some(now_utc.to_rfc3339());
                    rec.resolution_note = Some("TTL expired before human approval".into());
                    changed = true;
                }
            }
            if prune_terminal_records(&mut data.records, now_utc) {
                changed = true;
            }
            (Ok(data.records.clone()), changed)
        })
    }

    /// Computes total and per-symbol notional of currently live `Pending` approval intents
    /// so rolling anti-smurfing budgets account for pending reviews too (`#333`).
    /// A corrupt/unreadable queue is a hard error (callers decide whether to fail closed).
    pub fn pending_notional_totals(
        &self,
        agent_id: &str,
        execution_env: ExecutionEnv,
        now_utc: DateTime<Utc>,
    ) -> Result<(BTreeMap<String, FixedDecimal>, FixedDecimal), ApprovalError> {
        self.pending_notional_totals_excluding(agent_id, execution_env, now_utc, None)
    }

    /// Same as [`Self::pending_notional_totals`] but excludes one intent (the one being approved,
    /// so it is not double counted against its own velocity budget).
    pub fn pending_notional_totals_excluding(
        &self,
        agent_id: &str,
        execution_env: ExecutionEnv,
        now_utc: DateTime<Utc>,
        exclude_intent_id: Option<&str>,
    ) -> Result<(BTreeMap<String, FixedDecimal>, FixedDecimal), ApprovalError> {
        let data = self.load_file()?;
        let mut by_sym: BTreeMap<String, FixedDecimal> = BTreeMap::new();
        let mut total = FixedDecimal::ZERO;
        for rec in &data.records {
            if rec.status != PendingApprovalStatus::Pending || is_expired(rec, now_utc) {
                continue;
            }
            if rec.agent_id != agent_id || rec.execution_env != execution_env {
                continue;
            }
            if exclude_intent_id.is_some_and(|ex| ex == rec.intent_id) {
                continue;
            }
            if rec.notional_usd.is_positive() {
                total = total.checked_add(rec.notional_usd).unwrap_or(total);
                let sym = canonicalize_symbol(&rec.order.symbol);
                let entry = by_sym.entry(sym).or_insert(FixedDecimal::ZERO);
                *entry = entry.checked_add(rec.notional_usd).unwrap_or(*entry);
            }
        }
        Ok((by_sym, total))
    }

    pub fn reject(
        &self,
        intent_id: &str,
        reason: Option<&str>,
        now_utc: DateTime<Utc>,
    ) -> Result<PendingApprovalRecord, ApprovalError> {
        self.with_locked(|data| {
            let Some(rec) = data.records.iter_mut().find(|r| r.intent_id == intent_id) else {
                return (Err(ApprovalError::NotFound(intent_id.to_string())), false);
            };
            if rec.status != PendingApprovalStatus::Pending {
                return (
                    Err(ApprovalError::NotPending {
                        id: intent_id.to_string(),
                        status: rec.status,
                    }),
                    false,
                );
            }
            rec.status = PendingApprovalStatus::Rejected;
            rec.resolved_at_utc = Some(now_utc.to_rfc3339());
            rec.resolution_note = Some(mask_sensitive_for_persistence(
                reason
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Rejected by human operator"),
                &[],
            ));
            (Ok(rec.clone()), true)
        })
    }

    /// Lock-protected compare-and-swap `Pending -> Approved` claim. Only ONE concurrent approver
    /// can win; a reject or competing approve in between yields `NotPending`.
    fn claim_pending(
        &self,
        intent_id: &str,
        expected_sha256: &str,
        now_utc: DateTime<Utc>,
        note: String,
    ) -> Result<(), ApprovalError> {
        self.with_locked(|data| {
            let Some(rec) = data.records.iter_mut().find(|r| r.intent_id == intent_id) else {
                return (Err(ApprovalError::NotFound(intent_id.to_string())), false);
            };
            if rec.status != PendingApprovalStatus::Pending {
                return (
                    Err(ApprovalError::NotPending {
                        id: intent_id.to_string(),
                        status: rec.status,
                    }),
                    false,
                );
            }
            let same = bool::from(
                rec.intent_sha256
                    .trim()
                    .to_ascii_lowercase()
                    .as_bytes()
                    .ct_eq(expected_sha256.as_bytes()),
            );
            if !same {
                return (
                    Err(ApprovalError::Sha256Mismatch(
                        "approval record changed on disk during approval (possible tampering)".into(),
                    )),
                    false,
                );
            }
            rec.status = PendingApprovalStatus::Approved;
            rec.resolved_at_utc = Some(now_utc.to_rfc3339());
            rec.resolution_note = Some(note);
            (Ok(()), true)
        })
    }

    /// Reverts our own `Approved` claim back to `Pending` when a fail-closed check trips AFTER the
    /// claim but BEFORE any broker submission (the operator may retry once the fault clears).
    fn revert_claim(&self, intent_id: &str, why: &str) -> Result<(), ApprovalError> {
        self.with_locked(|data| {
            if let Some(rec) = data.records.iter_mut().find(|r| {
                r.intent_id == intent_id
                    && r.status == PendingApprovalStatus::Approved
                    && r.resolution_note
                        .as_deref()
                        .is_some_and(|n| n.starts_with(CLAIM_NOTE_PREFIX))
            }) {
                rec.status = PendingApprovalStatus::Pending;
                rec.resolved_at_utc = None;
                rec.resolution_note = Some(format!("approval attempt aborted before submission: {why}"));
                return (Ok(()), true);
            }
            (Ok(()), false)
        })
    }

    fn finalize(
        &self,
        intent_id: &str,
        status: PendingApprovalStatus,
        broker_order_ref: Option<String>,
        note: String,
    ) -> Result<Option<PendingApprovalRecord>, ApprovalError> {
        self.with_locked(|data| {
            let Some(rec) = data.records.iter_mut().find(|r| r.intent_id == intent_id) else {
                return (Ok(None), false);
            };
            rec.status = status;
            if broker_order_ref.is_some() {
                rec.broker_order_ref = broker_order_ref;
            }
            rec.resolved_at_utc = Some(Utc::now().to_rfc3339());
            rec.resolution_note = Some(note);
            (Ok(Some(rec.clone())), true)
        })
    }

    /// Verifies scope (agent/env/broker), `intent_sha256`, TTL, `--confirm-live`, fresh live spot &
    /// slippage collar, re-evaluates the ACTIVE permission policy with real order context, re-runs
    /// Stage A with live quotes, claims the intent via lock-protected CAS, persists the velocity
    /// ledger entry BEFORE submission, re-checks the kill switch, and submits.
    #[allow(clippy::too_many_arguments)]
    pub async fn approve_and_execute(
        &self,
        intent_id: &str,
        expected_sha256: &str,
        confirm_live: bool,
        config: &AgentConfig,
        client: &QuantVibeClient,
        broker: &dyn Broker,
        risk_policy: &RiskPolicy,
        now_utc: DateTime<Utc>,
    ) -> Result<(PendingApprovalRecord, OrderSubmission), ApprovalError> {
        let exec_mutex = approval_exec_mutex_for_path(&self.path);
        let _exec_guard = exec_mutex.lock().await;
        let data = self.load_file()?;
        let Some(rec) = data.records.iter().find(|r| r.intent_id == intent_id).cloned() else {
            return Err(ApprovalError::NotFound(intent_id.to_string()));
        };
        drop(data);
        if rec.status != PendingApprovalStatus::Pending {
            return Err(ApprovalError::NotPending {
                id: intent_id.to_string(),
                status: rec.status,
            });
        }

        // 0. P0: hard cross-agent / cross-env / broker-env isolation (never approve a PAPER
        //    record onto a LIVE broker, or another agent's record with this agent's config).
        if rec.agent_id.trim() != config.agent_id.trim() {
            return Err(ApprovalError::ScopeMismatch(format!(
                "record agent_id `{}` does not match configured agent_id `{}`",
                rec.agent_id, config.agent_id
            )));
        }
        if rec.execution_env != config.execution_env {
            return Err(ApprovalError::ScopeMismatch(format!(
                "record execution_env {} does not match configured execution_env {}",
                rec.execution_env.as_str(),
                config.execution_env.as_str()
            )));
        }
        let record_is_live = rec.execution_env == ExecutionEnv::Live;
        if broker.is_live() != record_is_live {
            return Err(ApprovalError::ScopeMismatch(format!(
                "broker is_live={} does not match record execution_env {}",
                broker.is_live(),
                rec.execution_env.as_str()
            )));
        }

        // 1. Constant-time tamper & operator-confirmation SHA-256 verification
        let recomputed_sha = compute_intent_sha256(&rec.agent_id, rec.execution_env, &rec.order);
        let supplied = expected_sha256.trim().to_ascii_lowercase();
        let stored_matches = bool::from(
            recomputed_sha
                .as_bytes()
                .ct_eq(rec.intent_sha256.trim().to_ascii_lowercase().as_bytes()),
        );
        if !stored_matches {
            return Err(ApprovalError::Sha256Mismatch(
                "on-disk approval record failed integrity hash verification (possible tampering)"
                    .into(),
            ));
        }
        let caller_matches = bool::from(recomputed_sha.as_bytes().ct_eq(supplied.as_bytes()));
        if !caller_matches {
            return Err(ApprovalError::Sha256Mismatch(
                "supplied --sha256 does not match pending intent hash".into(),
            ));
        }

        // 2. TTL expiration check (lock-protected status update)
        if is_expired(&rec, now_utc) {
            self.with_locked(|data| {
                let mut changed = false;
                if let Some(r) = data.records.iter_mut().find(|r| {
                    r.intent_id == intent_id && r.status == PendingApprovalStatus::Pending
                }) {
                    r.status = PendingApprovalStatus::Expired;
                    r.resolved_at_utc = Some(now_utc.to_rfc3339());
                    r.resolution_note = Some("TTL expired at approval attempt".into());
                    changed = true;
                }
                (Ok(()), changed)
            })?;
            return Err(ApprovalError::Expired(intent_id.to_string()));
        }

        // 3. Live confirmation guard
        if record_is_live && (!confirm_live || !broker.is_live()) {
            return Err(ApprovalError::LiveConfirmationRequired);
        }

        // 4. Re-fetch live quote / ground-truth spot price and verify drift collar (fail closed
        //    when the record carries no positive observed spot to compare against).
        let sym = canonicalize_symbol(&rec.order.symbol);
        let broker_quotes = broker
            .get_latest_quotes(std::slice::from_ref(&sym))
            .await
            .unwrap_or_default();
        let broker_live_spot = broker_quotes
            .get(&sym)
            .and_then(crate::engine::live_quote_mid_or_last);
        let live_spot = match broker_live_spot {
            Some(px) => px,
            None if client.has_api_key() => fetch_live_spot_price(client, &sym)
                .await
                .ok_or_else(|| ApprovalError::MissingLiveSpot(sym.clone()))?,
            None => return Err(ApprovalError::MissingLiveSpot(sym.clone())),
        };
        let mut quotes = if client.allows_platform_reads() {
            match crate::engine::fetch_quotes_chunked(client, std::slice::from_ref(&sym)).await {
                Ok(q) => q,
                Err(err) => {
                    tracing::warn!(symbol = %sym, error = %err, "live quote fetch failed at approval time");
                    BTreeMap::new()
                }
            }
        } else {
            BTreeMap::new()
        };
        let mut live_quotes = crate::engine::parse_live_quotes(&quotes);
        live_quotes.extend(broker_quotes);
        if !rec.observed_spot_price.is_positive() {
            return Err(ApprovalError::QuoteDriftedBeyondCollar(format!(
                "approval record has no positive observed spot ({}); cannot verify TOCTOU drift",
                rec.observed_spot_price
            )));
        }
        let drift_ratio = live_spot
            .checked_sub(rec.observed_spot_price)
            .and_then(FixedDecimal::abs)
            .and_then(|d| FixedDecimal::pct_ratio(d, rec.observed_spot_price))
            .map_err(|e| ApprovalError::QuoteDriftedBeyondCollar(e.to_string()))?;
        let max_drift = config
            .permission_policy
            .as_ref()
            .filter(|p| p.governance.max_approval_slippage_bps > 0)
            .and_then(|p| {
                FixedDecimal::from_f64_checked(
                    p.governance.max_approval_slippage_bps as f64 / 10_000.0,
                )
                .ok()
            })
            .map(|bps_ratio| bps_ratio.min(risk_policy.max_limit_collar_pct))
            .unwrap_or(risk_policy.max_limit_collar_pct);
        if drift_ratio > max_drift {
            return Err(ApprovalError::QuoteDriftedBeyondCollar(format!(
                "live spot {live_spot} drifted {drift_ratio} from observed {} (max TOCTOU slippage {max_drift})",
                rec.observed_spot_price
            )));
        }

        // 5. Re-fetch broker account snapshot, open orders, clock, asset spec & daily stats
        let snapshot = broker.get_account_snapshot().await?;
        let open_orders = broker.list_open_orders().await?;
        let clock = broker.get_market_clock().await?;
        let mut asset_specs: BTreeMap<String, AssetSpec> = BTreeMap::new();
        if let Ok(spec) = broker.get_asset_spec(&sym).await {
            asset_specs.insert(sym.clone(), spec);
        } else if record_is_live {
            return Err(ApprovalError::StageARejected {
                code: "ASSET_SPEC_UNAVAILABLE".into(),
                reason: format!("failed to fetch /v2/assets/{sym} at live approval time"),
            });
        }
        let today_et_start = today_et_session_start_utc(now_utc);
        let daily_stats = broker.get_daily_order_stats(&today_et_start).await.ok();

        let order_root = symbol_underlying_root(&sym);
        let mut related_syms: BTreeSet<String> = BTreeSet::from([sym.clone(), order_root.clone()]);
        let mut opt_roots_needed: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        if rec.order.asset_type == AssetType::Option {
            opt_roots_needed
                .entry(order_root.clone())
                .or_default()
                .insert(sym.clone());
        }
        for pos in &snapshot.positions {
            if pos.quantity.is_zero() {
                continue;
            }
            let ps = canonicalize_symbol(&pos.symbol);
            let pr = symbol_underlying_root(&ps);
            related_syms.insert(ps.clone());
            related_syms.insert(pr.clone());
            if pos.asset_type == AssetType::Option {
                opt_roots_needed.entry(pr).or_default().insert(ps);
            }
        }
        for open in &open_orders {
            if crate::risk::is_terminal_open_order_status(&open.status) {
                continue;
            }
            let os = canonicalize_symbol(&open.symbol);
            let oroot = symbol_underlying_root(&os);
            related_syms.insert(os.clone());
            related_syms.insert(oroot.clone());
            if open.asset_type == AssetType::Option {
                opt_roots_needed.entry(oroot).or_default().insert(os);
            }
        }

        let extra_syms: Vec<String> = related_syms
            .iter()
            .filter(|s| *s != &sym)
            .cloned()
            .collect();
        if !extra_syms.is_empty() {
            if let Ok(extra_broker_quotes) = broker.get_latest_quotes(&extra_syms).await {
                live_quotes.extend(extra_broker_quotes);
            }
            if client.allows_platform_reads() {
                if let Ok(extra_pq) = crate::engine::fetch_quotes_chunked(client, &extra_syms).await
                {
                    for (k, v) in &extra_pq {
                        if let Some((ks, q)) = crate::engine::parse_live_quotes(&BTreeMap::from([(k.clone(), v.clone())])).into_iter().next() {
                            live_quotes.entry(ks).or_insert(q);
                        }
                    }
                    quotes.extend(extra_pq);
                }
            }
        }

        let mut desk_cards: BTreeMap<String, serde_json::Value> = BTreeMap::new();
        let mut ground_truth: BTreeMap<String, crate::wire::GroundTruthPackProto> = BTreeMap::new();
        let mut gt_fetch_failed = false;
        if client.allows_platform_reads() {
            for s in &related_syms {
                if let Ok(card) = client.get_desk_card(s).await {
                    desk_cards.insert(s.clone(), card);
                }
                match client.get_ground_truth(s).await {
                    Ok(pack) => {
                        ground_truth.insert(s.clone(), pack);
                    }
                    Err(err) if crate::engine::is_platform_unreachable(&err) => {
                        gt_fetch_failed = true;
                        break;
                    }
                    Err(_) => {}
                }
            }
        }
        let market_cycle: Option<crate::regime_policy::MarketCycleSnapshot> =
            if client.allows_platform_reads() && !gt_fetch_failed {
                match client.get_market_cycle().await {
                    Ok(val) => match crate::regime_policy::MarketCycleSnapshot::from_json(&val) {
                        Ok(snap) => Some(snap),
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "failed to parse /api/v1/market-cycle snapshot during approval"
                            );
                            None
                        }
                    },
                    Err(err) => {
                        if crate::engine::is_platform_unreachable(&err) {
                            gt_fetch_failed = true;
                        }
                        None
                    }
                }
            } else {
                None
            };
        let mut spot_prices = BTreeMap::new();
        spot_prices.insert(sym.clone(), live_spot);
        for s in &related_syms {
            if spot_prices.contains_key(s) {
                continue;
            }
            if let Some(px) = live_quotes
                .get(s)
                .and_then(crate::engine::live_quote_mid_or_last)
                .or_else(|| {
                    ground_truth
                        .get(s)
                        .and_then(crate::wire::GroundTruthPackProto::spot_fixed)
                })
                .or_else(|| {
                    quotes
                        .get(s)
                        .and_then(extract_quote_price)
                })
                .filter(|p| p.is_positive())
            {
                spot_prices.insert(s.clone(), px);
            }
        }
        let mut option_contracts: BTreeMap<String, crate::wire::HydratedOptionContract> =
            BTreeMap::new();
        if risk_policy.allow_options
            && client.allows_platform_reads()
            && !gt_fetch_failed
            && !opt_roots_needed.is_empty()
        {
            let today_et = now_utc.with_timezone(&New_York).date_naive();
            for (root, occ_targets) in &opt_roots_needed {
                let fallback_spot = spot_prices.get(root).map(|d| d.to_f64());
                match client.get_options_chain(root, None).await {
                    Ok(raw) => {
                        if let Some(chain) = crate::engine::filter_and_curate_option_chain(
                            &raw,
                            root,
                            fallback_spot,
                            today_et,
                        ) {
                            if !spot_prices.contains_key(root)
                                && chain.spot_price.is_finite()
                                && chain.spot_price > 0.0
                            {
                                if let Ok(px) = FixedDecimal::from_f64_checked(chain.spot_price) {
                                    spot_prices.insert(root.clone(), px);
                                }
                            }
                            for c in chain.all_contracts() {
                                option_contracts
                                    .entry(c.occ_symbol.clone())
                                    .or_insert_with(|| c.clone());
                            }
                        }
                        let exact_contracts = crate::engine::extract_option_contracts_for_symbols(
                            &raw,
                            root,
                            today_et,
                            occ_targets,
                        );
                        for (occ, c) in exact_contracts {
                            option_contracts.entry(occ).or_insert(c);
                        }
                    }
                    Err(err) if crate::engine::is_platform_unreachable(&err) => {
                        gt_fetch_failed = true;
                        break;
                    }
                    Err(_) => {}
                }
            }
        }
        let ground_truth_unavailable = client.allows_platform_reads() && gt_fetch_failed;

        // Real pro-forma risk effect: net ALL working orders (approve never cancels resting orders).
        let book = ProFormaBook::new(&snapshot.positions, &open_orders, None);
        let (side_kind, risk_effect) = book.classify(&rec.order);
        let exposure_notional = compute_order_exposure_notional(&rec.order, live_spot);

        // Velocity ledger + pending approvals: fail closed whenever velocity is enforced.
        let enforced = velocity_ledger_enforced(
            config.permission_policy.as_ref(),
            config.execution_env,
            broker.is_live(),
        );
        let ledger = VelocityLedger::from_config(config);
        let ledger_entries = match ledger.load_entries() {
            Ok(entries) => entries,
            Err(err) if enforced => {
                return Err(ApprovalError::VelocityLedgerIo(format!(
                    "failed to load velocity ledger {}: {err}",
                    ledger.path().display()
                )));
            }
            Err(err) => {
                tracing::warn!(error = %err, "velocity ledger unreadable at approval (not enforced); treating as empty");
                Vec::new()
            }
        };
        let (pending_sym, pending_tot) = match self.pending_notional_totals_excluding(
            &config.agent_id,
            config.execution_env,
            now_utc,
            Some(intent_id),
        ) {
            Ok(v) => v,
            Err(err) if enforced => {
                return Err(ApprovalError::VelocityLedgerIo(format!(
                    "failed to load pending approval totals: {err}"
                )));
            }
            Err(err) => {
                tracing::warn!(error = %err, "approval queue totals unreadable (not enforced)");
                (BTreeMap::new(), FixedDecimal::ZERO)
            }
        };

        // 5b. Re-evaluate the ACTIVE policy with the real side, risk effect, sector/industry,
        //     equity, rolling velocity, exposures and streaks; DENY at approve time blocks.
        if let Some(ref active_policy) = config.permission_policy {
            let (fresh_sector, fresh_industry) =
                extract_symbol_sector_industry(&sym, &desk_cards, &ground_truth, &quotes);
            let sector = fresh_sector.or_else(|| rec.sector.clone());
            let industry = fresh_industry.or_else(|| rec.industry.clone());
            let sector_by_sym =
                build_sector_by_symbol(&snapshot.positions, &desk_cards, &ground_truth, &quotes);
            let (market_regime, vix_level) = extract_market_regime_and_vix(&quotes, &desk_cards);
            let runtime_state = RuntimeStateStore::from_config(config).load();
            let (losses, grounding_failures) = match runtime_state {
                Ok(st) => (st.consecutive_losses, st.consecutive_grounding_failures),
                Err(err) => {
                    tracing::warn!(error = %err, "runtime state unreadable at approval; assuming worst-case streaks");
                    (u32::MAX, u32::MAX)
                }
            };
            let live_4lock = broker.is_live()
                && confirm_live
                && (config.confirm_live_trading
                    || crate::engine::env_flag_is_truthy("QUANTVIBE_CONFIRM_LIVE_TRADING"));
            let ctx = PermissionInputContext {
                agent_id: &config.agent_id,
                execution_env: config.execution_env,
                snapshot: &snapshot,
                sector_by_sym: &sector_by_sym,
                desk_cards: &desk_cards,
                ground_truth: &ground_truth,
                quotes: &quotes,
                open_orders: &open_orders,
                pending_symbol_notional: &pending_sym,
                pending_total_notional: pending_tot,
                market_session: infer_us_market_session_with_mode(
                    now_utc,
                    Some(&clock),
                    resolve_effective_schedule_mode(config.effective_schedule_mode(), Some(&clock)),
                ),
                market_regime,
                vix_level,
                dexter_passed: true,
                dexter_checked_count: 1,
                consecutive_losses: losses,
                consecutive_grounding_failures: grounding_failures,
                turbo_revoked: crate::engine::is_turbo_revoked(config),
                live_4lock_confirmed: live_4lock,
                template_sha256: None,
                now_utc,
            };
            let (check_input, _) = build_order_permission_input(
                &ctx,
                &ledger_entries,
                &rec.order,
                exposure_notional,
                side_kind,
                risk_effect,
                sector,
                industry,
                None,
            );
            let active_verdict = evaluate_permission(Some(active_policy), &check_input);
            if active_verdict.outcome == PermissionOutcome::Deny {
                return Err(ApprovalError::StageARejected {
                    code: "POLICY_TIGHTENED_TO_DENY".into(),
                    reason: active_verdict.explanation,
                });
            }
        }

        // 6. Re-run Stage A with the REAL broker live flag and populated live quotes.
        let managed_set: Option<BTreeSet<String>> = if config.manage_only_configured_symbols
            && !config.symbols.is_empty()
        {
            Some(config.symbols.iter().map(|s| canonicalize_symbol(s)).collect())
        } else {
            None
        };
        let agent_prefix = crate::engine::agent_order_id_prefix(&rec.agent_id);
        let kill_switch_active = crate::engine::is_kill_switch_active(config);
        let broker_caps = broker.fetch_active_capabilities().await;
        let state_store_ws = RuntimeStateStore::from_config(config);
        let (ws_state, _) = state_store_ws.load_or_quarantine();
        let (ws_fills, wash_sale_history_unavailable) =
            match broker.list_fills_for_wash_sale().await {
                Ok(fills) => (fills, false),
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "broker fill fetch for wash-sale guard failed during approval"
                    );
                    (Vec::new(), true)
                }
            };
        let mut wash_sale_cooldowns = crate::wash_sale::reconstruct_wash_sale_cooldowns(
            &ws_fills,
            &ws_state.wash_sale_losses,
            now_utc,
        );
        if let Some(gw_cooldowns) = broker.fetch_gateway_wash_sale_cooldowns().await {
            for c in gw_cooldowns {
                if !wash_sale_cooldowns
                    .iter()
                    .any(|ex| ex.symbol == c.symbol && ex.underlying == c.underlying)
                {
                    wash_sale_cooldowns.push(c);
                }
            }
        }
        let same_session_closed = risk_policy
            .same_session_reentry_cooldown_mins
            .filter(|&mins| mins > 0)
            .map(|mins| crate::risk::reconstruct_same_session_closed_symbols(&ws_fills, now_utc, mins))
            .unwrap_or_default();
        let risk_ctx = RiskEvalContext {
            now_utc,
            open_orders: &open_orders,
            agent_order_prefix: Some(&agent_prefix),
            market_clock: Some(&clock),
            asset_specs: &asset_specs,
            live_quotes: &live_quotes,
            daily_stats: daily_stats.as_ref(),
            kill_switch_active,
            kill_switch_allow_risk_reducing: config.kill_switch_allow_risk_reducing,
            is_live: broker.is_live(),
            managed_symbols_allowlist: managed_set.as_ref(),
            schedule_mode: resolve_effective_schedule_mode(
                config.effective_schedule_mode(),
                Some(&clock),
            ),
            broker_supports_bracket_orders: broker_caps.supports_bracket_orders,
            wash_sale_cooldowns: &wash_sale_cooldowns,
            wash_sale_history_unavailable,
            same_session_closed: &same_session_closed,
            require_live_option_quotes: true,
            market_cycle: market_cycle.as_ref(),
            option_contracts: &option_contracts,
            quotes: (!quotes.is_empty()).then_some(&quotes),
            ground_truth: (!ground_truth.is_empty()).then_some(&ground_truth),
            desk_cards: (!desk_cards.is_empty()).then_some(&desk_cards),
            ground_truth_unavailable,
            ..Default::default()
        };

        let eval = evaluate_order_batch_with_context(
            risk_policy,
            &snapshot,
            &spot_prices,
            vec![rec.order.clone()],
            &risk_ctx,
        );
        if let Some(rej) = eval.rejected.into_iter().next() {
            return Err(ApprovalError::StageARejected {
                code: rej.code,
                reason: rej.reason,
            });
        }
        let approved_order = eval
            .approved
            .into_iter()
            .next()
            .ok_or_else(|| ApprovalError::StageARejected {
                code: "RISK_EMPTY".into(),
                reason: "order did not pass Stage A re-verification".into(),
            })?;

        // 6b. Additive broker-layer validation (never weakens common Stage A / Stage B rules).
        if let Err(reason) = broker.validate_order_for_broker(&approved_order, &snapshot) {
            return Err(ApprovalError::StageARejected {
                code: "BROKER_VALIDATION_FAILED".into(),
                reason,
            });
        }

        // 7. Lock-protected CAS claim (Pending -> Approved) BEFORE any broker POST.
        self.claim_pending(
            intent_id,
            &recomputed_sha,
            now_utc,
            format!("{CLAIM_NOTE_PREFIX} at live spot {live_spot}; submitting to broker"),
        )?;

        // 8. Persist the velocity-ledger intent BEFORE submitting (fail closed when enforced).
        let ledger_entry = VelocityEntry {
            timestamp_utc: Utc::now().to_rfc3339(),
            agent_id: rec.agent_id.clone(),
            execution_env: rec.execution_env,
            symbol: sym.clone(),
            notional_usd: exposure_notional,
            risk_effect,
            client_order_id: approved_order.client_order_id.clone(),
        };
        if let Err(err) = ledger.record_entry(ledger_entry, Utc::now()) {
            let msg = format!("failed to persist velocity ledger {}: {err}", ledger.path().display());
            if ledger_required_for_effect(
                config.permission_policy.as_ref(),
                config.execution_env,
                broker.is_live(),
                risk_effect,
            ) {
                self.revert_claim(intent_id, &msg)?;
                return Err(ApprovalError::VelocityLedgerIo(msg));
            }
            tracing::warn!(error = %msg, "velocity ledger write failed (not enforced for this order)");
        }

        // 9. Dynamic kill-switch re-check immediately before the broker POST.
        if crate::engine::is_kill_switch_active(config)
            && !(config.kill_switch_allow_risk_reducing
                && risk_effect == PermissionRiskEffect::RiskReducing)
        {
            let why = "kill switch engaged immediately before broker submission";
            if let Err(err) = ledger.remove_entry(&approved_order.client_order_id) {
                tracing::warn!(error = %err, "failed to remove unsent approval ledger entry (conservative over-count)");
            }
            self.revert_claim(intent_id, why)?;
            return Err(ApprovalError::StageARejected {
                code: "KILL_SWITCH_ACTIVE".into(),
                reason: why.into(),
            });
        }

        // 10. Submit to broker and record final state
        match broker.submit_order(&approved_order, Some(live_spot)).await {
            Ok(mut sub) => {
                let close_avg_cost = if risk_effect == PermissionRiskEffect::RiskReducing {
                    snapshot
                        .positions
                        .iter()
                        .find(|p| symbols_equal(&p.symbol, &approved_order.symbol))
                        .map(|p| p.avg_cost)
                        .filter(|c| c.is_positive())
                } else {
                    None
                };
                let rationale = if !approved_order.rationale.trim().is_empty() {
                    approved_order.rationale.trim().to_string()
                } else {
                    rec.explanation.trim().to_string()
                };
                let broker_ref = match &mut sub {
                    OrderSubmission::Filled(f) => {
                        if f.rationale.trim().is_empty() && !rationale.is_empty() {
                            f.rationale = rationale.clone();
                        }
                        f.broker_order_ref.clone()
                    }
                    OrderSubmission::Pending {
                        broker_order_ref, ..
                    } => broker_order_ref.clone(),
                };
                // Persist rationale & close_avg_cost atomically under a single exclusive lock for
                // BOTH Pending and Filled manual approvals so the next engine cycle's broker fill
                // sync hydrates TelemetryFillProto.rationale, UiFillRecord.rationale, and closing
                // P&L without a TOCTOU race against a concurrent cycle.
                if !broker_ref.trim().is_empty() {
                    let state_store = RuntimeStateStore::from_config(config);
                    let now_iso = Utc::now().to_rfc3339();
                    let pending_rec = PendingOrderRecord {
                        client_order_id: approved_order.client_order_id.clone(),
                        symbol: approved_order.symbol.clone(),
                        side: approved_order.side,
                        intent_commit_id: String::new(),
                        intent_reveal_nonce: String::new(),
                        close_avg_cost,
                        created_at_utc: now_iso.clone(),
                        streak_applied: false,
                        rationale,
                        run_id: rec.intent_id.clone(),
                        completed: false,
                    };
                    let is_opening_buy = approved_order.side == OrderSide::Buy
                        && risk_effect != PermissionRiskEffect::RiskReducing;
                    let has_explicit_exit_plan = approved_order.take_profit_price.is_some()
                        || approved_order.stop_loss_price.is_some();
                    let bracket_native = approved_order.order_class == Some(OrderClass::Bracket);
                    let instant_fill_opt = match &sub {
                        OrderSubmission::Filled(f) => Some((
                            f.client_fill_id.clone(),
                            f.quantity,
                            f.fill_price,
                            f.executed_at_utc.clone(),
                        )),
                        OrderSubmission::Pending { .. } => None,
                    };
                    let exit_plan_opt = if is_opening_buy && has_explicit_exit_plan {
                        Some(PendingExitPlan {
                            entry_order_id: broker_ref.clone(),
                            client_order_id: approved_order.client_order_id.clone(),
                            symbol: canonicalize_symbol(&approved_order.symbol),
                            asset_type: approved_order.asset_type,
                            side: approved_order.side,
                            qty: instant_fill_opt
                                .as_ref()
                                .map(|(_, q, _, _)| *q)
                                .unwrap_or(approved_order.quantity),
                            entry_price: instant_fill_opt
                                .as_ref()
                                .map(|(_, _, px, _)| *px)
                                .or(approved_order.limit_price)
                                .or(Some(live_spot)),
                            take_profit_price: approved_order.take_profit_price,
                            stop_loss_price: approved_order.stop_loss_price,
                            stop_loss_limit_price: approved_order.stop_loss_limit_price,
                            bracket_attached_natively: bracket_native,
                            exit_order_ids: Vec::new(),
                            status: if bracket_native && instant_fill_opt.is_some() {
                                PendingExitPlanStatus::ProtectedByNativeBracket
                            } else {
                                PendingExitPlanStatus::AwaitingEntryFill
                            },
                            created_at_utc: now_iso.clone(),
                            updated_at_utc: now_iso,
                        })
                    } else {
                        None
                    };
                    if let Err(err) = state_store.update(|rt_state| {
                        rt_state.record_pending_order(&broker_ref, pending_rec);
                        if let Some(plan) = exit_plan_opt {
                            rt_state.record_pending_exit_plan(plan);
                        }
                    }) {
                        tracing::warn!(
                            intent_id = %intent_id,
                            broker_order_ref = %broker_ref,
                            error = %err,
                            "failed to record approved order rationale / exit plan in runtime state"
                        );
                    }
                    if let Some((fill_id, fill_qty, fill_px, fill_at)) = instant_fill_opt {
                        if is_opening_buy
                            && has_explicit_exit_plan
                            && !bracket_native
                            && risk_policy.auto_place_exit_orders
                        {
                            let instant_ev = OrderFillCallbackEvent {
                                fill_id,
                                order_id: broker_ref.clone(),
                                client_order_id: approved_order.client_order_id.clone(),
                                parent_order_id: None,
                                plugin_id: broker.name().to_string(),
                                symbol: canonicalize_symbol(&approved_order.symbol),
                                asset_type: match approved_order.asset_type {
                                    AssetType::Option => "option".to_string(),
                                    _ => "equity".to_string(),
                                },
                                side: "buy".to_string(),
                                filled_qty: fill_qty.to_string(),
                                filled_avg_price: fill_px.to_string(),
                                order_status: "filled".to_string(),
                                order_class: approved_order
                                    .order_class
                                    .unwrap_or_default()
                                    .as_wire_str()
                                    .to_string(),
                                has_active_child_legs: false,
                                armed_exit_order_ids: Vec::new(),
                                occurred_at_utc: fill_at,
                            };
                            let _ = ExitOrderManager::on_entry_fill(
                                broker,
                                &state_store,
                                risk_policy,
                                &instant_ev,
                            )
                            .await;
                        }
                    }
                }
                let note = format!("Submitted to broker at live spot {live_spot}");
                let final_rec = match self.finalize(
                    intent_id,
                    PendingApprovalStatus::Submitted,
                    Some(broker_ref.clone()),
                    note.clone(),
                ) {
                    Ok(Some(r)) => r,
                    Ok(None) | Err(_) => {
                        tracing::warn!(
                            intent_id = %intent_id,
                            broker_order_ref = %broker_ref,
                            "order submitted but final approval status could not be persisted (record stays Approved, never resubmittable)"
                        );
                        let mut r = rec.clone();
                        r.status = PendingApprovalStatus::Submitted;
                        r.broker_order_ref = Some(broker_ref);
                        r.resolution_note = Some(note);
                        r
                    }
                };
                Ok((final_rec, sub))
            }
            Err(err) => {
                if is_definitive_broker_rejection(&err) {
                    if let Err(e) = ledger.remove_entry(&approved_order.client_order_id) {
                        tracing::warn!(error = %e, "failed to remove rejected approval ledger entry (conservative over-count)");
                    }
                }
                if let Err(e) = self.finalize(
                    intent_id,
                    PendingApprovalStatus::Failed,
                    None,
                    mask_sensitive_for_persistence(&format!("Broker submission failed: {err}"), &[]),
                ) {
                    tracing::warn!(error = %e, "failed to persist Failed approval status");
                }
                Err(ApprovalError::Broker(err))
            }
        }
    }
}

/// True only when the broker definitively refused the order (HTTP 4xx / explicit rejection),
/// so a pre-persisted velocity entry can be safely removed. Ambiguous transport failures keep
/// the entry (the order may have been accepted), which conservatively over-counts.
pub fn is_definitive_broker_rejection(err: &BrokerError) -> bool {
    match err {
        BrokerError::HttpStatus { status, .. } => (400..500).contains(status),
        BrokerError::OrderRejected(_)
        | BrokerError::LiveSafetyGateBlocked(_)
        | BrokerError::MissingCredentials(_)
        | BrokerError::PaperSimDisallowed(_)
        | BrokerError::AccountUnhealthy(_)
        | BrokerError::Decimal(_) => true,
        BrokerError::Transport(_) | BrokerError::Io(_) | BrokerError::Json(_) => false,
    }
}

fn is_expired(rec: &PendingApprovalRecord, now_utc: DateTime<Utc>) -> bool {
    DateTime::parse_from_rfc3339(rec.expires_at_utc.trim())
        .ok()
        .is_none_or(|exp| exp.with_timezone(&Utc) <= now_utc)
}

async fn fetch_live_spot_price(client: &QuantVibeClient, symbol: &str) -> Option<FixedDecimal> {
    if let Ok(pack) = client.get_ground_truth(symbol).await {
        if let Some(px) = pack.spot_fixed() {
            return Some(px);
        }
    }
    if let Ok(quotes_val) = client.get_quotes(&[symbol.to_string()]).await {
        let target = quotes_val.get("quotes").unwrap_or(&quotes_val);
        if let Some(arr) = target.as_array() {
            for item in arr {
                if item
                    .get("symbol")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case(symbol))
                {
                    if let Some(px) = extract_quote_price(item) {
                        return Some(px);
                    }
                }
            }
        } else if let Some(obj) = target.as_object() {
            if let Some(v) = obj.get(symbol) {
                if let Some(px) = extract_quote_price(v) {
                    return Some(px);
                }
            }
        }
    }
    None
}

pub fn today_et_session_start_utc(now_utc: DateTime<Utc>) -> String {
    let et_date = now_utc.with_timezone(&New_York).date_naive();
    let midnight_et = et_date
        .and_hms_opt(0, 0, 0)
        .and_then(|dt| dt.and_local_timezone(New_York).earliest())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or(now_utc);
    midnight_et.to_rfc3339()
}

/// Sends a redacted, zero-secret webhook notification for a pending human-review intent.
pub async fn notify_pending_approval_webhook(
    webhook_url: &str,
    record: &PendingApprovalRecord,
) -> Result<(), String> {
    let trimmed = webhook_url.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("invalid webhook URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("webhook URL must not contain userinfo credentials".into());
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "https" && !(scheme == "http" && is_loopback_host(&parsed)) {
        return Err("non-loopback webhook URL must use https://".into());
    }

    let payload = json!({
        "event": "quant_agent_human_review_required",
        "intent_id": record.intent_id,
        "intent_sha256": record.intent_sha256,
        "agent_id": record.agent_id,
        "execution_env": record.execution_env.as_str(),
        "symbol": record.order.symbol,
        "side": record.order.side.as_wire_str(),
        "order_type": record.order.order_type.as_wire_str(),
        "quantity": record.order.quantity.to_string(),
        "limit_price": record.order.limit_price.map(|p| p.to_string()),
        "observed_spot_price": record.observed_spot_price.to_string(),
        "notional_usd": record.notional_usd.to_string(),
        "matched_rule_ids": record.matched_rule_ids,
        "explanation": redact_secrets(&record.explanation, &[]),
        "expires_at_utc": record.expires_at_utc,
    });
    let dlp = scan_json(&payload, DlpScanMode::TelemetryPayload)
        .map_err(|e| format!("webhook JSON error: {e}"))?;
    if !dlp.passed {
        return Err(format!(
            "local DLP blocked webhook payload ({} violation(s))",
            dlp.violations.len()
        ));
    }

    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    let resp = http
        .post(trimmed)
        .json(&payload)
        .send()
        .await
        .map_err(|e| redact_secrets(&e.without_url().to_string(), &[trimmed]))?;
    if !resp.status().is_success() {
        return Err(format!("webhook HTTP {}", resp.status().as_u16()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::risk::{AssetType, OrderSide, OrderType};

    fn fd(s: &str) -> FixedDecimal {
        FixedDecimal::from_str_exact(s).unwrap()
    }

    fn sample_order() -> OrderIntent {
        OrderIntent {
            client_order_id: "qv-12345678-0123456789abcdef0123".into(),
            symbol: "NVDA".into(),
            asset_type: AssetType::Equity,
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            quantity: fd("50"),
            limit_price: Some(fd("125")),
            stop_price: None,
            option_type: None,
            strike: None,
            expiration: None,
            position_intent: None,
            extended_hours: false,
            time_in_force: Some("gtc".into()),
            order_class: Some(crate::risk::OrderClass::Bracket),
            take_profit_price: Some(fd("150")),
            stop_loss_price: Some(fd("112")),
            stop_loss_limit_price: None,
            rationale: "large live order".into(),
        }
    }

    #[test]
    fn approval_queue_persists_atomically_with_0600_perms_and_handles_reject_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("approvals.json");
        let queue = ApprovalQueue::new(&path);
        let now = Utc::now();

        let rec = queue
            .enqueue(
                "live-bot",
                ExecutionEnv::Live,
                sample_order(),
                fd("125"),
                fd("6250"),
                vec!["review-over-5k".into()],
                "exceeds $5,000 live threshold".into(),
                900,
                now,
            )
            .unwrap();
        assert_eq!(rec.status, PendingApprovalStatus::Pending);
        assert_eq!(rec.intent_sha256.len(), 64);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "approval queue file must have 0600 permissions");
        }

        // Listing after TTL marks record Expired
        let later = now + ChronoDuration::seconds(901);
        let listed = queue.list(later).unwrap();
        assert_eq!(listed[0].status, PendingApprovalStatus::Expired);

        // Enqueue a fresh one and reject it
        let rec2 = queue
            .enqueue(
                "live-bot",
                ExecutionEnv::Live,
                sample_order(),
                fd("125"),
                fd("6250"),
                vec!["review-over-5k".into()],
                "test".into(),
                900,
                now,
            )
            .unwrap();
        let rejected = queue.reject(&rec2.intent_id, Some("too risky"), now).unwrap();
        assert_eq!(rejected.status, PendingApprovalStatus::Rejected);
    }

    #[test]
    fn p1_5_approval_queue_concurrent_enqueues_never_lose_updates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("approvals.json");
        let now = Utc::now();
        std::thread::scope(|s| {
            for i in 0..8usize {
                let q = ApprovalQueue::new(&path);
                s.spawn(move || {
                    q.enqueue(
                        "live-bot",
                        ExecutionEnv::Live,
                        sample_order(),
                        fd("125"),
                        fd("6250"),
                        vec![format!("rule-{i}")],
                        "concurrent enqueue".into(),
                        900,
                        now,
                    )
                    .unwrap();
                });
            }
        });
        let listed = ApprovalQueue::new(&path).list(now).unwrap();
        assert_eq!(listed.len(), 8, "exclusive advisory lock must prevent lost enqueues");
    }

    #[test]
    fn intent_sha256_covers_position_intent_and_client_id_and_prunes_terminal_records() {
        let mut o1 = sample_order();
        o1.position_intent = Some(crate::risk::PositionIntentKind::BuyToOpen);
        let mut o2 = o1.clone();
        o2.position_intent = Some(crate::risk::PositionIntentKind::BuyToClose);
        let mut o3 = o1.clone();
        o3.client_order_id = "other-cid".into();
        let h1 = compute_intent_sha256("bot", ExecutionEnv::Paper, &o1);
        let h2 = compute_intent_sha256("bot", ExecutionEnv::Paper, &o2);
        let h3 = compute_intent_sha256("bot", ExecutionEnv::Paper, &o3);
        assert_ne!(h1, h2);
        assert_ne!(h1, h3);

        let now = Utc::now();
        let mut records = Vec::new();
        let mk_rec = |id: &str, status: PendingApprovalStatus, ts: DateTime<Utc>| PendingApprovalRecord {
            intent_id: id.into(),
            intent_sha256: h1.clone(),
            agent_id: "bot".into(),
            execution_env: ExecutionEnv::Paper,
            order: o1.clone(),
            observed_spot_price: fd("100"),
            notional_usd: fd("1000"),
            matched_rule_ids: Vec::new(),
            explanation: String::new(),
            created_at_utc: ts.to_rfc3339(),
            expires_at_utc: (now + ChronoDuration::hours(1)).to_rfc3339(),
            status,
            broker_order_ref: None,
            resolved_at_utc: (status != PendingApprovalStatus::Pending).then(|| ts.to_rfc3339()),
            resolution_note: None,
            sector: None,
            industry: None,
        };
        records.push(mk_rec("keep-pending", PendingApprovalStatus::Pending, now - ChronoDuration::days(60)));
        records.push(mk_rec("drop-old", PendingApprovalStatus::Rejected, now - ChronoDuration::days(31)));
        for i in 0..(MAX_TERMINAL_APPROVAL_RECORDS + 10) {
            records.push(mk_rec(
                &format!("term-{i:04}"),
                PendingApprovalStatus::Approved,
                now - ChronoDuration::seconds((MAX_TERMINAL_APPROVAL_RECORDS + 10 - i) as i64),
            ));
        }
        assert!(prune_terminal_records(&mut records, now));
        assert_eq!(records.len(), MAX_TERMINAL_APPROVAL_RECORDS + 1);
        assert!(records.iter().any(|r| r.intent_id == "keep-pending"));
        assert!(!records.iter().any(|r| r.intent_id == "drop-old"));
        assert!(!records.iter().any(|r| r.intent_id == "term-0000"));
        assert!(records.iter().any(|r| r.intent_id == "term-0010"));
    }

    struct ConcurrentCapBroker {
        open_orders: StdMutex<Vec<crate::broker::OpenOrder>>,
    }

    #[async_trait::async_trait]
    impl Broker for ConcurrentCapBroker {
        async fn get_account_snapshot(&self) -> Result<crate::risk::AccountSnapshot, BrokerError> {
            Ok(crate::risk::AccountSnapshot {
                equity_nav: fd("10000"),
                last_equity: fd("10000"),
                cash: fd("10000"),
                buying_power: fd("10000"),
                non_marginable_buying_power: Some(fd("10000")),
                ..Default::default()
            })
        }
        async fn list_open_orders(&self) -> Result<Vec<crate::broker::OpenOrder>, BrokerError> {
            Ok(self.open_orders.lock().unwrap().clone())
        }
        async fn list_recent_fills(
            &self,
            _agent_order_prefix: Option<&str>,
        ) -> Result<Vec<crate::broker::BrokerFill>, BrokerError> {
            Ok(Vec::new())
        }
        async fn get_order_status(
            &self,
            _broker_order_ref: &str,
        ) -> Result<crate::broker::OrderStatusSnapshot, BrokerError> {
            Err(BrokerError::OrderRejected("unused".into()))
        }
        async fn health_check(&self) -> Result<String, BrokerError> {
            Ok("ok".into())
        }
        async fn get_latest_quotes(
            &self,
            symbols: &[String],
        ) -> Result<BTreeMap<String, crate::broker::LiveQuote>, BrokerError> {
            let now = Utc::now().to_rfc3339();
            Ok(symbols
                .iter()
                .map(|s| {
                    (
                        s.clone(),
                        crate::broker::LiveQuote {
                            symbol: s.clone(),
                            bid_price: Some(fd("100")),
                            ask_price: Some(fd("100")),
                            last_price: Some(fd("100")),
                            timestamp_utc: Some(now.clone()),
                        },
                    )
                })
                .collect())
        }
        async fn submit_order(
            &self,
            order: &OrderIntent,
            _spot_price: Option<FixedDecimal>,
        ) -> Result<OrderSubmission, BrokerError> {
            tokio::time::sleep(Duration::from_millis(40)).await;
            self.open_orders.lock().unwrap().push(crate::broker::OpenOrder {
                broker_order_ref: format!("brk-{}", order.client_order_id),
                client_order_id: order.client_order_id.clone(),
                symbol: order.symbol.clone(),
                asset_type: order.asset_type,
                side: order.side,
                order_type: order.order_type,
                quantity: order.quantity,
                filled_quantity: FixedDecimal::ZERO,
                remaining_quantity: order.quantity,
                notional: None,
                limit_price: order.limit_price,
                stop_price: None,
                status: "new".into(),
                order_class: Some("simple".into()),
                time_in_force: Some("day".into()),
                submitted_at_utc: None,
                parent_order_id: None,
            });
            Ok(OrderSubmission::Pending {
                client_order_id: order.client_order_id.clone(),
                broker_order_ref: format!("brk-{}", order.client_order_id),
                status: "new".into(),
            })
        }
        async fn cancel_order(&self, _broker_order_ref: &str) -> Result<(), BrokerError> {
            Ok(())
        }
        async fn get_market_clock(&self) -> Result<crate::broker::MarketClock, BrokerError> {
            Ok(crate::broker::MarketClock::from_session(
                Utc::now().to_rfc3339(),
                crate::permission::MarketSession::Regular,
                crate::permission::ScheduleMode::Hours23_5,
                Utc::now().to_rfc3339(),
                Utc::now().to_rfc3339(),
            ))
        }
        async fn get_asset_spec(&self, symbol: &str) -> Result<AssetSpec, BrokerError> {
            Ok(AssetSpec {
                symbol: symbol.into(),
                status: "active".into(),
                tradable: true,
                marginable: true,
                shortable: true,
                easy_to_borrow: true,
                fractionable: true,
                asset_class: "us_equity".into(),
                name: symbol.into(),
                overnight_tradable: true,
            })
        }
        fn is_live(&self) -> bool {
            false
        }
        fn name(&self) -> &'static str {
            "concurrent-cap-mock"
        }
    }

    #[tokio::test]
    async fn approve_and_execute_serializes_concurrent_approvals_against_invested_cap() {
        let dir = tempfile::tempdir().unwrap();
        let queue_path = dir.path().join("approvals.json");
        let q1 = ApprovalQueue::new(&queue_path);
        let q2 = ApprovalQueue::new(&queue_path);
        let now = Utc::now();
        let mk_ord = |cid: &str, sym: &str| {
            let mut o = sample_order();
            o.client_order_id = cid.into();
            o.symbol = sym.into();
            o.quantity = fd("19");
            o.limit_price = Some(fd("100"));
            o.order_class = Some(OrderClass::Simple);
            o.take_profit_price = None;
            o.stop_loss_price = None;
            o
        };
        let r1 = q1
            .enqueue("cap-bot", ExecutionEnv::Paper, mk_ord("c-aapl", "AAPL"), fd("100"), fd("1900"), vec!["r".into()], "t".into(), 900, now)
            .unwrap();
        let r2 = q1
            .enqueue("cap-bot", ExecutionEnv::Paper, mk_ord("c-msft", "MSFT"), fd("100"), fd("1900"), vec!["r".into()], "t".into(), 900, now)
            .unwrap();
        let cfg = AgentConfig {
            agent_id: "cap-bot".into(),
            execution_env: ExecutionEnv::Paper,
            velocity_ledger_path: Some(dir.path().join("velocity.json").display().to_string()),
            ..Default::default()
        };
        let client = QuantVibeClient::from_config(&cfg, None).unwrap();
        let broker = ConcurrentCapBroker {
            open_orders: StdMutex::new(Vec::new()),
        };
        let policy = RiskPolicy {
            max_single_position_pct: FixedDecimal::ONE,
            require_bracket_on_entry: false,
            enforce_pdt_guard: false,
            target_invested_cap_usd: Some(fd("2000")),
            wash_sale_policy: crate::wash_sale::WashSalePolicy::Off,
            ..Default::default()
        };
        let (res1, res2) = tokio::join!(
            q1.approve_and_execute(&r1.intent_id, &r1.intent_sha256, false, &cfg, &client, &broker, &policy, now),
            q2.approve_and_execute(&r2.intent_id, &r2.intent_sha256, false, &cfg, &client, &broker, &policy, now),
        );
        let ok_count = usize::from(res1.is_ok()) + usize::from(res2.is_ok());
        assert_eq!(ok_count, 1, "exactly one concurrent $1,900 approval may pass $2,000 cap: res1={res1:?} res2={res2:?}");
    }
}
