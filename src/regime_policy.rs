use crate::decimal::FixedDecimal;
use crate::permission::MarketCyclePhase;
use crate::wire::GroundTruthPackProto;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BearShortInstrumentMode {
    #[default]
    AnyPermitted,
    InverseEtfOnly,
}

impl BearShortInstrumentMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AnyPermitted => "any_permitted",
            Self::InverseEtfOnly => "inverse_etf_only",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "any_permitted" => Ok(Self::AnyPermitted),
            "inverse_etf_only" => Ok(Self::InverseEtfOnly),
            other => Err(format!(
                "unsupported bear_short_instrument_mode '{other}' (expected any_permitted|inverse_etf_only)"
            )),
        }
    }

    pub fn stricter(self, other: Self) -> Self {
        match (self, other) {
            (Self::InverseEtfOnly, _) | (_, Self::InverseEtfOnly) => Self::InverseEtfOnly,
            _ => Self::AnyPermitted,
        }
    }
}

fn deserialize_double_option_fixed<'de, D>(
    deserializer: D,
) -> Result<Option<Option<FixedDecimal>>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Some(Option::<FixedDecimal>::deserialize(deserializer)?))
}

#[allow(clippy::ref_option)]
fn serialize_double_option_fixed<S>(
    val: &Option<Option<FixedDecimal>>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match val {
        Some(inner) => inner.serialize(serializer),
        None => serializer.serialize_none(),
    }
}

fn dec(s: &str) -> FixedDecimal {
    FixedDecimal::from_str_exact(s).expect("valid static decimal")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegimePolicy {
    pub enabled: bool,
    pub correction_watch_max_net_long_fraction: Option<FixedDecimal>,
    pub bear_trend_max_net_long_fraction: Option<FixedDecimal>,
    pub bear_continuation_min_prob_pct: FixedDecimal,
    pub block_new_shorts_in_capitulation_or_bottom: bool,
    pub capitulation_short_trim_min_fraction: FixedDecimal,
    pub bear_short_instrument_mode: BearShortInstrumentMode,
    pub max_short_vix_ratio: Option<FixedDecimal>,
}

impl Default for RegimePolicy {
    fn default() -> Self {
        Self::defaults_for_env(false)
    }
}

fn clamp_opt_min(r: Option<FixedDecimal>, b: Option<FixedDecimal>) -> Option<FixedDecimal> {
    match (r, b) {
        (Some(rv), Some(bv)) => Some(rv.min(bv)),
        (Some(rv), None) => Some(rv),
        (None, Some(bv)) => Some(bv),
        (None, None) => None,
    }
}

impl RegimePolicy {
    pub fn defaults_for_env(is_live: bool) -> Self {
        Self {
            enabled: false,
            correction_watch_max_net_long_fraction: Some(dec("0.60")),
            bear_trend_max_net_long_fraction: Some(if is_live { dec("0.25") } else { dec("0.30") }),
            bear_continuation_min_prob_pct: dec("55.0"),
            block_new_shorts_in_capitulation_or_bottom: true,
            capitulation_short_trim_min_fraction: dec("0.50"),
            bear_short_instrument_mode: if is_live {
                BearShortInstrumentMode::InverseEtfOnly
            } else {
                BearShortInstrumentMode::AnyPermitted
            },
            max_short_vix_ratio: Some(dec("1.05")),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let three = dec("3.0");
        let five = dec("5.0");
        for (name, val) in [
            (
                "correction_watch_max_net_long_fraction",
                self.correction_watch_max_net_long_fraction,
            ),
            (
                "bear_trend_max_net_long_fraction",
                self.bear_trend_max_net_long_fraction,
            ),
        ] {
            if let Some(v) = val {
                if v < FixedDecimal::ZERO || v > three {
                    return Err(format!("regime_policy.{name} must be in [0, 3], got {v}"));
                }
            }
        }
        if self.bear_continuation_min_prob_pct < FixedDecimal::ZERO
            || self.bear_continuation_min_prob_pct > FixedDecimal::HUNDRED
        {
            return Err(format!(
                "regime_policy.bear_continuation_min_prob_pct must be in [0, 100], got {}",
                self.bear_continuation_min_prob_pct
            ));
        }
        if self.capitulation_short_trim_min_fraction < FixedDecimal::ZERO
            || self.capitulation_short_trim_min_fraction > FixedDecimal::ONE
        {
            return Err(format!(
                "regime_policy.capitulation_short_trim_min_fraction must be in [0, 1], got {}",
                self.capitulation_short_trim_min_fraction
            ));
        }
        if let Some(v) = self.max_short_vix_ratio {
            if !v.is_positive() || v > five {
                return Err(format!(
                    "regime_policy.max_short_vix_ratio must be in (0, 5], got {v}"
                ));
            }
        }
        Ok(())
    }

    pub fn apply_overrides(&mut self, ov: &RegimePolicyOverrides) {
        self.enabled = ov.enabled.unwrap_or(true);
        if let Some(v) = ov.correction_watch_max_net_long_fraction {
            self.correction_watch_max_net_long_fraction = v;
        }
        if let Some(v) = ov.bear_trend_max_net_long_fraction {
            self.bear_trend_max_net_long_fraction = v;
        }
        if let Some(v) = ov.bear_continuation_min_prob_pct {
            self.bear_continuation_min_prob_pct = v;
        }
        if let Some(v) = ov.block_new_shorts_in_capitulation_or_bottom {
            self.block_new_shorts_in_capitulation_or_bottom = v;
        }
        if let Some(v) = ov.capitulation_short_trim_min_fraction {
            self.capitulation_short_trim_min_fraction = v;
        }
        if let Some(v) = ov.bear_short_instrument_mode {
            self.bear_short_instrument_mode = v;
        }
        if let Some(v) = ov.max_short_vix_ratio {
            self.max_short_vix_ratio = v;
        }
    }

    pub fn clamp_tighter(&self, baseline: &Self) -> Self {
        Self {
            enabled: self.enabled || baseline.enabled,
            correction_watch_max_net_long_fraction: clamp_opt_min(
                self.correction_watch_max_net_long_fraction,
                baseline.correction_watch_max_net_long_fraction,
            ),
            bear_trend_max_net_long_fraction: clamp_opt_min(
                self.bear_trend_max_net_long_fraction,
                baseline.bear_trend_max_net_long_fraction,
            ),
            bear_continuation_min_prob_pct: self
                .bear_continuation_min_prob_pct
                .max(baseline.bear_continuation_min_prob_pct),
            block_new_shorts_in_capitulation_or_bottom: self
                .block_new_shorts_in_capitulation_or_bottom
                || baseline.block_new_shorts_in_capitulation_or_bottom,
            capitulation_short_trim_min_fraction: self
                .capitulation_short_trim_min_fraction
                .max(baseline.capitulation_short_trim_min_fraction),
            bear_short_instrument_mode: self
                .bear_short_instrument_mode
                .stricter(baseline.bear_short_instrument_mode),
            max_short_vix_ratio: clamp_opt_min(
                self.max_short_vix_ratio,
                baseline.max_short_vix_ratio,
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct RegimePolicyOverrides {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_double_option_fixed",
        serialize_with = "serialize_double_option_fixed"
    )]
    pub correction_watch_max_net_long_fraction: Option<Option<FixedDecimal>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_double_option_fixed",
        serialize_with = "serialize_double_option_fixed"
    )]
    pub bear_trend_max_net_long_fraction: Option<Option<FixedDecimal>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bear_continuation_min_prob_pct: Option<FixedDecimal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_new_shorts_in_capitulation_or_bottom: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capitulation_short_trim_min_fraction: Option<FixedDecimal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bear_short_instrument_mode: Option<BearShortInstrumentMode>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_double_option_fixed",
        serialize_with = "serialize_double_option_fixed"
    )]
    pub max_short_vix_ratio: Option<Option<FixedDecimal>>,
}

impl RegimePolicyOverrides {
    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let ov: Self =
            serde_json::from_value(v.clone()).map_err(|e| format!("invalid regime_policy: {e}"))?;
        ov.validate()?;
        Ok(ov)
    }

    pub fn validate(&self) -> Result<(), String> {
        let mut p = RegimePolicy::defaults_for_env(false);
        p.apply_overrides(self);
        p.validate()
    }

    pub fn merge_overrides(base: Option<Self>, top: Option<Self>) -> Option<Self> {
        match (base, top) {
            (None, None) => None,
            (Some(b), None) => Some(b),
            (None, Some(t)) => Some(t),
            (Some(mut b), Some(t)) => {
                if t.enabled.is_some() {
                    b.enabled = t.enabled;
                }
                if t.correction_watch_max_net_long_fraction.is_some() {
                    b.correction_watch_max_net_long_fraction =
                        t.correction_watch_max_net_long_fraction;
                }
                if t.bear_trend_max_net_long_fraction.is_some() {
                    b.bear_trend_max_net_long_fraction = t.bear_trend_max_net_long_fraction;
                }
                if t.bear_continuation_min_prob_pct.is_some() {
                    b.bear_continuation_min_prob_pct = t.bear_continuation_min_prob_pct;
                }
                if t.block_new_shorts_in_capitulation_or_bottom.is_some() {
                    b.block_new_shorts_in_capitulation_or_bottom =
                        t.block_new_shorts_in_capitulation_or_bottom;
                }
                if t.capitulation_short_trim_min_fraction.is_some() {
                    b.capitulation_short_trim_min_fraction = t.capitulation_short_trim_min_fraction;
                }
                if t.bear_short_instrument_mode.is_some() {
                    b.bear_short_instrument_mode = t.bear_short_instrument_mode;
                }
                if t.max_short_vix_ratio.is_some() {
                    b.max_short_vix_ratio = t.max_short_vix_ratio;
                }
                Some(b)
            }
        }
    }

    pub fn clamp_against(remote: Option<&Self>, baseline: Option<&Self>) -> Option<Self> {
        Self::clamp_against_with_env(remote, baseline, false)
    }

    pub fn clamp_against_with_env(
        remote: Option<&Self>,
        baseline: Option<&Self>,
        is_live: bool,
    ) -> Option<Self> {
        let defaults = RegimePolicy::defaults_for_env(is_live);
        let clamp_double_opt = |r: Option<Option<FixedDecimal>>,
                                b: Option<Option<FixedDecimal>>,
                                def: Option<FixedDecimal>|
         -> Option<Option<FixedDecimal>> {
            if r.is_none() && b.is_none() {
                None
            } else {
                Some(clamp_opt_min(r.unwrap_or(def), b.unwrap_or(def)))
            }
        };
        let clamp_opt_max = |r: Option<FixedDecimal>,
                             b: Option<FixedDecimal>,
                             def: FixedDecimal|
         -> Option<FixedDecimal> {
            if r.is_none() && b.is_none() {
                None
            } else {
                Some(r.unwrap_or(def).max(b.unwrap_or(def)))
            }
        };
        let clamp_opt_bool_or = |r: Option<bool>, b: Option<bool>, def: bool| -> Option<bool> {
            if r.is_none() && b.is_none() {
                None
            } else {
                Some(r.unwrap_or(def) || b.unwrap_or(def))
            }
        };
        let clamp_opt_mode = |r: Option<BearShortInstrumentMode>,
                              b: Option<BearShortInstrumentMode>,
                              def: BearShortInstrumentMode|
         -> Option<BearShortInstrumentMode> {
            if r.is_none() && b.is_none() {
                None
            } else {
                Some(r.unwrap_or(def).stricter(b.unwrap_or(def)))
            }
        };

        match (remote, baseline) {
            (None, None) => None,
            (None, Some(b)) => Some(b.clone()),
            (Some(r), None) => {
                if r.enabled == Some(false) {
                    return Some(r.clone());
                }
                Some(Self {
                    enabled: r.enabled,
                    correction_watch_max_net_long_fraction: clamp_double_opt(
                        r.correction_watch_max_net_long_fraction,
                        None,
                        defaults.correction_watch_max_net_long_fraction,
                    ),
                    bear_trend_max_net_long_fraction: clamp_double_opt(
                        r.bear_trend_max_net_long_fraction,
                        None,
                        defaults.bear_trend_max_net_long_fraction,
                    ),
                    bear_continuation_min_prob_pct: clamp_opt_max(
                        r.bear_continuation_min_prob_pct,
                        None,
                        defaults.bear_continuation_min_prob_pct,
                    ),
                    block_new_shorts_in_capitulation_or_bottom: clamp_opt_bool_or(
                        r.block_new_shorts_in_capitulation_or_bottom,
                        None,
                        defaults.block_new_shorts_in_capitulation_or_bottom,
                    ),
                    capitulation_short_trim_min_fraction: clamp_opt_max(
                        r.capitulation_short_trim_min_fraction,
                        None,
                        defaults.capitulation_short_trim_min_fraction,
                    ),
                    bear_short_instrument_mode: clamp_opt_mode(
                        r.bear_short_instrument_mode,
                        None,
                        defaults.bear_short_instrument_mode,
                    ),
                    max_short_vix_ratio: clamp_double_opt(
                        r.max_short_vix_ratio,
                        None,
                        defaults.max_short_vix_ratio,
                    ),
                })
            }
            (Some(r), Some(b)) => {
                let b_enabled = b.enabled.unwrap_or(true);
                let enabled = if b_enabled {
                    Some(true)
                } else {
                    r.enabled.or(b.enabled)
                };
                Some(Self {
                    enabled,
                    correction_watch_max_net_long_fraction: clamp_double_opt(
                        r.correction_watch_max_net_long_fraction,
                        b.correction_watch_max_net_long_fraction,
                        defaults.correction_watch_max_net_long_fraction,
                    ),
                    bear_trend_max_net_long_fraction: clamp_double_opt(
                        r.bear_trend_max_net_long_fraction,
                        b.bear_trend_max_net_long_fraction,
                        defaults.bear_trend_max_net_long_fraction,
                    ),
                    bear_continuation_min_prob_pct: clamp_opt_max(
                        r.bear_continuation_min_prob_pct,
                        b.bear_continuation_min_prob_pct,
                        defaults.bear_continuation_min_prob_pct,
                    ),
                    block_new_shorts_in_capitulation_or_bottom: clamp_opt_bool_or(
                        r.block_new_shorts_in_capitulation_or_bottom,
                        b.block_new_shorts_in_capitulation_or_bottom,
                        defaults.block_new_shorts_in_capitulation_or_bottom,
                    ),
                    capitulation_short_trim_min_fraction: clamp_opt_max(
                        r.capitulation_short_trim_min_fraction,
                        b.capitulation_short_trim_min_fraction,
                        defaults.capitulation_short_trim_min_fraction,
                    ),
                    bear_short_instrument_mode: clamp_opt_mode(
                        r.bear_short_instrument_mode,
                        b.bear_short_instrument_mode,
                        defaults.bear_short_instrument_mode,
                    ),
                    max_short_vix_ratio: clamp_double_opt(
                        r.max_short_vix_ratio,
                        b.max_short_vix_ratio,
                        defaults.max_short_vix_ratio,
                    ),
                })
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MarketCycleSnapshot {
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<MarketCyclePhase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weighted_regime_score: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bull_prob_pct: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bear_prob_pct: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bear_continuation_prob_pct: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bottom_20d_prob_pct: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vix_ratio: Option<FixedDecimal>,
}

fn json_opt_fixed(v: &Value) -> Option<FixedDecimal> {
    match v {
        Value::Number(n) => n.as_f64().and_then(|f| FixedDecimal::from_f64_checked(f).ok()),
        Value::String(s) => FixedDecimal::from_str_rounded(s.trim()).ok(),
        _ => None,
    }
}

fn find_cycle_field<'a>(root: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    let concl = root.get("conclusion");
    for k in keys {
        if let Some(v) = root.get(*k).filter(|v| !v.is_null()) {
            return Some(v);
        }
        if let Some(v) = concl.and_then(|c| c.get(*k)).filter(|v| !v.is_null()) {
            return Some(v);
        }
    }
    None
}

impl MarketCycleSnapshot {
    pub fn from_json(root: &Value) -> Result<Self, String> {
        let available = root.get("available").and_then(Value::as_bool).unwrap_or(true);
        let as_of_date = root
            .get("as_of_date")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let phase = match find_cycle_field(root, &["phase"]).and_then(Value::as_str) {
            Some(raw) => Some(MarketCyclePhase::parse(raw)?),
            None => None,
        };
        let mut vix_ratio = find_cycle_field(root, &["vix_ratio", "vix_term_ratio"])
            .and_then(json_opt_fixed);
        if vix_ratio.is_none() {
            if let Some(pillars) = root.get("pillars").and_then(Value::as_array) {
                for p in pillars {
                    let pid = p
                        .get("pillar_id")
                        .or_else(|| p.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if pid == "volatility_panic" {
                        vix_ratio = p
                            .get("vix_ratio")
                            .or_else(|| p.get("vix_term_ratio"))
                            .and_then(json_opt_fixed);
                        if vix_ratio.is_none() {
                            if let Some(metrics) = p.get("metrics").and_then(Value::as_array) {
                                for m in metrics {
                                    let mk = m
                                        .get("key")
                                        .or_else(|| m.get("id"))
                                        .and_then(Value::as_str)
                                        .unwrap_or("");
                                    if mk == "vix_term_ratio" || mk == "vix_ratio" {
                                        vix_ratio = m.get("value").and_then(json_opt_fixed);
                                        break;
                                    }
                                }
                            }
                        }
                        break;
                    }
                }
            }
        }
        if vix_ratio.is_none() {
            vix_ratio = root
                .get("history")
                .and_then(|h| h.get("points"))
                .and_then(Value::as_array)
                .and_then(|pts| pts.last())
                .and_then(|pt| pt.get("vix_ratio"))
                .and_then(json_opt_fixed);
        }
        let bear_prob_pct = find_cycle_field(root, &["bear_prob_pct"]).and_then(json_opt_fixed);
        let bear_continuation_prob_pct =
            find_cycle_field(root, &["bear_continuation_prob_pct"])
                .and_then(json_opt_fixed)
                .or(bear_prob_pct);
        Ok(Self {
            available,
            as_of_date,
            phase,
            weighted_regime_score: find_cycle_field(root, &["weighted_regime_score"])
                .and_then(json_opt_fixed),
            bull_prob_pct: find_cycle_field(root, &["bull_prob_pct"]).and_then(json_opt_fixed),
            bear_prob_pct,
            bear_continuation_prob_pct,
            bottom_20d_prob_pct: find_cycle_field(root, &["bottom_20d_prob_pct"])
                .and_then(json_opt_fixed),
            vix_ratio,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveRegimeGuidance {
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<MarketCyclePhase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_net_long_fraction: Option<FixedDecimal>,
    pub allow_new_shorts: bool,
    pub bear_short_instrument_mode: BearShortInstrumentMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason_new_short: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_short_trim_fraction: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bear_continuation_prob_pct: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vix_ratio: Option<FixedDecimal>,
    pub summary: String,
}

pub fn evaluate_regime_guidance(
    policy: &RegimePolicy,
    snapshot: Option<&MarketCycleSnapshot>,
) -> EffectiveRegimeGuidance {
    if !policy.enabled {
        return EffectiveRegimeGuidance {
            active: false,
            phase: snapshot.and_then(|s| s.phase),
            max_net_long_fraction: None,
            allow_new_shorts: true,
            bear_short_instrument_mode: BearShortInstrumentMode::AnyPermitted,
            block_reason_new_short: None,
            recommended_short_trim_fraction: None,
            bear_continuation_prob_pct: snapshot.and_then(|s| s.bear_continuation_prob_pct),
            vix_ratio: snapshot.and_then(|s| s.vix_ratio),
            summary: "regime_policy disabled; base RiskPolicy governs".to_string(),
        };
    }

    let Some(snap) = snapshot.filter(|s| s.available) else {
        return EffectiveRegimeGuidance {
            active: false,
            phase: None,
            max_net_long_fraction: None,
            allow_new_shorts: true,
            bear_short_instrument_mode: policy.bear_short_instrument_mode,
            block_reason_new_short: None,
            recommended_short_trim_fraction: None,
            bear_continuation_prob_pct: None,
            vix_ratio: None,
            summary: "regime_policy enabled, market cycle snapshot unavailable".to_string(),
        };
    };

    let Some(phase) = snap.phase else {
        return EffectiveRegimeGuidance {
            active: false,
            phase: None,
            max_net_long_fraction: None,
            allow_new_shorts: true,
            bear_short_instrument_mode: policy.bear_short_instrument_mode,
            block_reason_new_short: None,
            recommended_short_trim_fraction: None,
            bear_continuation_prob_pct: snap.bear_continuation_prob_pct,
            vix_ratio: snap.vix_ratio,
            summary: "regime_policy enabled, market cycle phase missing".to_string(),
        };
    };

    let mut max_net_long_fraction = None;
    let mut allow_new_shorts = true;
    let mut block_reason_new_short = None;
    let mut recommended_short_trim_fraction = None;
    let mut short_mode = BearShortInstrumentMode::AnyPermitted;

    if let (Some(cap), Some(vr)) = (policy.max_short_vix_ratio, snap.vix_ratio) {
        if vr > cap {
            allow_new_shorts = false;
            block_reason_new_short = Some(format!(
                "VIX ratio {vr} exceeds max_short_vix_ratio {cap}"
            ));
        }
    }

    match phase {
        MarketCyclePhase::BullExpansion => {}
        MarketCyclePhase::CorrectionWatch => {
            max_net_long_fraction = policy.correction_watch_max_net_long_fraction;
        }
        MarketCyclePhase::BearTrend => {
            max_net_long_fraction = policy.bear_trend_max_net_long_fraction;
            short_mode = policy.bear_short_instrument_mode;
            if allow_new_shorts {
                match snap.bear_continuation_prob_pct {
                    Some(prob) if prob < policy.bear_continuation_min_prob_pct => {
                        allow_new_shorts = false;
                        block_reason_new_short = Some(format!(
                            "bear_continuation_prob_pct {prob}% below min {}%",
                            policy.bear_continuation_min_prob_pct
                        ));
                    }
                    None => {
                        allow_new_shorts = false;
                        block_reason_new_short =
                            Some("bear_continuation_prob_pct missing in BEAR_TREND".to_string());
                    }
                    _ => {}
                }
            }
        }
        MarketCyclePhase::CapitulationNearBottom | MarketCyclePhase::BottomConfirmation => {
            if policy.block_new_shorts_in_capitulation_or_bottom {
                allow_new_shorts = false;
                block_reason_new_short = Some(format!(
                    "new shorts blocked in {} phase",
                    phase.as_str()
                ));
            }
            if phase == MarketCyclePhase::CapitulationNearBottom
                && policy.capitulation_short_trim_min_fraction.is_positive()
            {
                recommended_short_trim_fraction =
                    Some(policy.capitulation_short_trim_min_fraction);
            }
        }
    }

    let summary = format!(
        "phase={}, max_net_long_fraction={:?}, allow_new_shorts={}, short_mode={}",
        phase.as_str(),
        max_net_long_fraction.map(|d| d.to_string()),
        allow_new_shorts,
        short_mode.as_str(),
    );

    EffectiveRegimeGuidance {
        active: true,
        phase: Some(phase),
        max_net_long_fraction,
        allow_new_shorts,
        bear_short_instrument_mode: short_mode,
        block_reason_new_short,
        recommended_short_trim_fraction,
        bear_continuation_prob_pct: snap.bear_continuation_prob_pct,
        vix_ratio: snap.vix_ratio,
        summary,
    }
}

fn check_inverse_flag_in_json(v: &Value) -> Option<bool> {
    for key in ["is_inverse_etf", "is_inverse"] {
        if let Some(b) = v.get(key).and_then(Value::as_bool) {
            return Some(b);
        }
    }
    for key in ["signed_leverage", "leverage"] {
        if let Some(f) = v.get(key).and_then(Value::as_f64) {
            if f.is_finite() && f != 0.0 {
                return Some(f < 0.0);
            }
        }
    }
    for key in ["asset_class", "entity_type"] {
        if let Some(s) = v.get(key).and_then(Value::as_str) {
            let low = s.trim().to_ascii_lowercase();
            if low == "inverse_etf" {
                return Some(true);
            } else if low == "equity" {
                return Some(false);
            }
        }
    }
    None
}

/// Determines whether an equity/ETF instrument is an inverse ETF solely from runtime metadata
/// (`quotes`, `ground_truth`, `desk_card`, or explicit flag). Returns `None` when absent; never
/// guesses from ticker strings.
pub fn is_inverse_etf_instrument(
    quote: Option<&Value>,
    ground_truth: Option<&GroundTruthPackProto>,
    desk_card: Option<&Value>,
    explicit_flag: Option<bool>,
) -> Option<bool> {
    if explicit_flag.is_some() {
        return explicit_flag;
    }
    if let Some(q) = quote {
        if let Some(flag) = check_inverse_flag_in_json(q) {
            return Some(flag);
        }
    }
    if let Some(gt) = ground_truth {
        if let Some(&v) = gt.numeric_ground_truth.get("is_inverse_etf") {
            if v.is_finite() {
                return Some(v > 0.5);
            }
        }
        if let Some(&lev) = gt.numeric_ground_truth.get("signed_leverage") {
            if lev.is_finite() && lev != 0.0 {
                return Some(lev < 0.0);
            }
        }
        if !gt.decision_card_json.trim().is_empty() {
            if let Ok(card) = serde_json::from_str::<Value>(&gt.decision_card_json) {
                if let Some(flag) = check_inverse_flag_in_json(&card) {
                    return Some(flag);
                }
            }
        }
    }
    if let Some(dc) = desk_card {
        if let Some(flag) = check_inverse_flag_in_json(dc) {
            return Some(flag);
        }
    }
    None
}
