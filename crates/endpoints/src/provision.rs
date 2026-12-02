//! Provisioning progress of a duplicated endpoint (design §9.3): the phases
//! of the copy run, their totals and done counts, the overall percent
//! weighted by work, and the samples an ETA is computed from.
//!
//! It is persisted inside the run's `progress` JSONB
//! ([`SyncProgress::provision`](crate::sync::SyncProgress::provision)), so
//! every instance of a cluster reads the same figures and a run that moves
//! to another instance (lease takeover) continues from them.
//!
//! **Never backwards.** The in-database copy is one transaction: after a
//! takeover the new worker redoes it from the start. The redo is tracked
//! as a fresh *live* progress (`attempt` + 1) and persisted
//! [`merged_over`](ProvisionProgress::merged_over) the last persisted one
//! (the *floor*): every count is the larger of the two, a phase never
//! leaves `done`, and the overall percent only grows. The ETA follows the
//! live attempt's own rate, so it stays honest while the redo catches up
//! (`redoing()` says so).
//!
//! Percentages are basis points (`0..=10_000`) and weights integer work
//! units so the model stays `Eq` and exact across serialization.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// 100 % in basis points.
pub const FULL_BP: u32 = 10_000;

/// How many ETA samples are kept.
const MAX_SAMPLES: usize = 40;
/// Samples older than this (relative to the newest) are dropped.
const SAMPLE_WINDOW_SECS: i64 = 90;
/// A new sample is taken at most this often.
const SAMPLE_EVERY_MS: i64 = 1_500;
/// The ETA needs at least this much sampled time.
const ETA_MIN_SPAN_SECS: f64 = 3.0;

/// The phases, in execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PhaseKey {
    /// Counting what will be copied.
    Preparing,
    /// The endpoint configuration (created with the duplicate request).
    Settings,
    /// Current resource versions.
    Resources,
    /// Resource history rows.
    History,
    /// Search index rows.
    SearchIndex,
    /// Full-text index rows.
    FullText,
    /// IG package registry rows.
    Packages,
    /// Commit of the copy and the SearchParameter cache reload.
    Finalizing,
    /// Copied profiles handed to this instance's validation registry.
    Validation,
    /// Changes made at the source while the copy ran.
    CatchUp,
    /// Switching the endpoint to `enabled`.
    Enabling,
}

impl PhaseKey {
    /// Every phase, in order.
    pub const ALL: [PhaseKey; 11] = [
        PhaseKey::Preparing,
        PhaseKey::Settings,
        PhaseKey::Resources,
        PhaseKey::History,
        PhaseKey::SearchIndex,
        PhaseKey::FullText,
        PhaseKey::Packages,
        PhaseKey::Finalizing,
        PhaseKey::Validation,
        PhaseKey::CatchUp,
        PhaseKey::Enabling,
    ];

    /// Wire name (`search-index`, …).
    pub fn as_str(self) -> &'static str {
        match self {
            PhaseKey::Preparing => "preparing",
            PhaseKey::Settings => "settings",
            PhaseKey::Resources => "resources",
            PhaseKey::History => "history",
            PhaseKey::SearchIndex => "search-index",
            PhaseKey::FullText => "full-text",
            PhaseKey::Packages => "packages",
            PhaseKey::Finalizing => "finalizing",
            PhaseKey::Validation => "validation",
            PhaseKey::CatchUp => "catch-up",
            PhaseKey::Enabling => "enabling",
        }
    }
}

/// Where a phase is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PhaseState {
    /// Not started.
    #[default]
    Pending,
    /// Being worked.
    Running,
    /// Ended with the run's error.
    Failed,
    /// Finished.
    Done,
    /// Not part of this copy (e.g. no history requested).
    Skipped,
}

impl PhaseState {
    /// Order for the never-backwards merge.
    fn rank(self) -> u8 {
        match self {
            PhaseState::Pending => 0,
            PhaseState::Running => 1,
            PhaseState::Failed => 2,
            PhaseState::Done | PhaseState::Skipped => 3,
        }
    }

    /// Finished one way or the other (counts as complete work).
    pub fn is_complete(self) -> bool {
        matches!(self, PhaseState::Done | PhaseState::Skipped)
    }
}

/// What a phase counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PhaseUnit {
    /// Resources (current versions) processed.
    #[default]
    Resources,
    /// Table rows.
    Rows,
    /// Steps (a phase with no natural count).
    Steps,
}

/// Per-resource-type counts inside a phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TypeCount {
    /// Resource type.
    pub resource_type: String,
    /// Total, when known.
    #[serde(default)]
    pub total: Option<u64>,
    /// Done.
    pub done: u64,
}

/// One phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvisionPhase {
    /// Which.
    pub key: PhaseKey,
    /// State.
    #[serde(default)]
    pub state: PhaseState,
    /// What `total` / `done` count.
    #[serde(default)]
    pub unit: PhaseUnit,
    /// Total, when known.
    #[serde(default)]
    pub total: Option<u64>,
    /// Done so far.
    #[serde(default)]
    pub done: u64,
    /// `total` is an exact count (otherwise an estimate).
    #[serde(default)]
    pub exact: bool,
    /// Relative amount of work (integer work units), for the overall percent.
    #[serde(default)]
    pub weight: u64,
    /// Per-type counts (data phases).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<TypeCount>,
    /// The type being worked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_type: Option<String>,
    /// Started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    /// Finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
}

impl ProvisionPhase {
    /// A pending phase.
    pub fn new(key: PhaseKey) -> Self {
        Self {
            key,
            state: PhaseState::Pending,
            unit: PhaseUnit::Steps,
            total: None,
            done: 0,
            exact: true,
            weight: 0,
            types: Vec::new(),
            current_type: None,
            started_at: None,
            finished_at: None,
        }
    }

    /// Completed fraction as `(numerator, denominator)`, both `> 0` in the
    /// denominator. A complete phase is 1; an unknown total is 0 until done.
    pub fn fraction(&self) -> (u64, u64) {
        if self.state.is_complete() {
            return (1, 1);
        }
        match self.total {
            Some(t) if t > 0 => (self.done.min(t), t),
            _ => (0, 1),
        }
    }

    /// Marks running (keeps the first start time).
    pub fn start(&mut self, now: DateTime<Utc>) {
        if self.state.rank() < PhaseState::Running.rank() {
            self.state = PhaseState::Running;
        }
        self.started_at.get_or_insert(now);
    }

    /// Marks done: `done` reaches `total` (when known) and the current type
    /// is cleared.
    pub fn finish(&mut self, now: DateTime<Utc>) {
        self.started_at.get_or_insert(now);
        self.state = PhaseState::Done;
        if let Some(t) = self.total {
            self.done = self.done.max(t);
        }
        for ty in &mut self.types {
            if let Some(t) = ty.total {
                ty.done = ty.done.max(t);
            }
        }
        self.current_type = None;
        self.finished_at.get_or_insert(now);
    }

    /// Marks skipped (not part of this copy).
    pub fn skip(&mut self) {
        self.state = PhaseState::Skipped;
        self.weight = 0;
        self.current_type = None;
    }

    /// Counts for `resource_type` (created on first use).
    pub fn type_mut(&mut self, resource_type: &str) -> &mut TypeCount {
        let i = match self
            .types
            .iter()
            .position(|t| t.resource_type == resource_type)
        {
            Some(i) => i,
            None => {
                self.types.push(TypeCount {
                    resource_type: resource_type.to_string(),
                    total: None,
                    done: 0,
                });
                self.types.len() - 1
            }
        };
        &mut self.types[i]
    }

    /// The current type's counts.
    pub fn current(&self) -> Option<&TypeCount> {
        let c = self.current_type.as_deref()?;
        self.types.iter().find(|t| t.resource_type == c)
    }

    /// The never-backwards merge of the same phase from two attempts.
    fn merge_floor(&mut self, floor: &ProvisionPhase) {
        if floor.state.rank() > self.state.rank() {
            self.state = floor.state;
            if self.state.is_complete() {
                self.current_type = None;
            }
        }
        self.done = self.done.max(floor.done);
        if self.total.is_none() {
            self.total = floor.total;
            self.exact = floor.exact;
        }
        if self.weight == 0 && !matches!(self.state, PhaseState::Skipped) {
            self.weight = floor.weight;
        }
        self.started_at = match (self.started_at, floor.started_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        if self.finished_at.is_none() {
            self.finished_at = floor.finished_at;
        }
        for ft in &floor.types {
            let t = self.type_mut(&ft.resource_type);
            t.done = t.done.max(ft.done);
            if t.total.is_none() {
                t.total = ft.total;
            }
        }
    }
}

/// One ETA sample: when, and the live attempt's percent then.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressSample {
    /// When.
    pub at: DateTime<Utc>,
    /// Live percent (basis points).
    pub bp: u32,
}

/// The provisioning progress of one copy run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvisionProgress {
    /// `storage-copy` (in-database) or `paged-read` (through the target's
    /// write path).
    pub method: String,
    /// When provisioning started (the duplicate request).
    pub started_at: DateTime<Utc>,
    /// Last update.
    pub updated_at: DateTime<Utc>,
    /// 1 for the first worker; +1 each time another worker took the run
    /// over (the in-database copy restarts from the beginning).
    #[serde(default = "one")]
    pub attempt: u32,
    /// The instance working it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// When the current attempt took over, if it is not the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumed_at: Option<DateTime<Utc>>,
    /// Phases, in order.
    #[serde(default)]
    pub phases: Vec<ProvisionPhase>,
    /// Overall percent, basis points; never decreases.
    #[serde(default)]
    pub percent_bp: u32,
    /// The current attempt's own percent (below `percent_bp` while a redo
    /// catches up).
    #[serde(default)]
    pub live_bp: u32,
    /// Recent `(time, live_bp)` samples (the ETA's rate).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub samples: Vec<ProgressSample>,
    /// The error that ended it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// When the data phases ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
}

fn one() -> u32 {
    1
}

impl ProvisionProgress {
    /// A new progress with every phase pending.
    pub fn new(method: &str, started_at: DateTime<Utc>, now: DateTime<Utc>) -> Self {
        Self {
            method: method.to_string(),
            started_at,
            updated_at: now,
            attempt: 1,
            instance: None,
            resumed_at: None,
            phases: PhaseKey::ALL
                .iter()
                .map(|k| ProvisionPhase::new(*k))
                .collect(),
            percent_bp: 0,
            live_bp: 0,
            samples: Vec::new(),
            error: None,
            finished_at: None,
        }
    }

    /// The next attempt after a takeover: fresh live counts, same start.
    pub fn next_attempt(&self, now: DateTime<Utc>) -> Self {
        let mut p = Self::new(&self.method, self.started_at, now);
        p.attempt = self.attempt.saturating_add(1);
        p.resumed_at = Some(now);
        p
    }

    /// The phase `key`.
    pub fn phase(&self, key: PhaseKey) -> Option<&ProvisionPhase> {
        self.phases.iter().find(|p| p.key == key)
    }

    /// The phase `key` (inserted in order when missing).
    pub fn phase_mut(&mut self, key: PhaseKey) -> &mut ProvisionPhase {
        let i = match self.phases.iter().position(|p| p.key == key) {
            Some(i) => i,
            None => {
                let at = self
                    .phases
                    .iter()
                    .position(|p| p.key > key)
                    .unwrap_or(self.phases.len());
                self.phases.insert(at, ProvisionPhase::new(key));
                at
            }
        };
        &mut self.phases[i]
    }

    /// The weighted percent of the phases as they are (basis points).
    pub fn computed_bp(&self) -> u32 {
        let total: u128 = self.phases.iter().map(|p| u128::from(p.weight)).sum();
        if total == 0 {
            return 0;
        }
        let done: u128 = self
            .phases
            .iter()
            .map(|p| {
                let (n, d) = p.fraction();
                u128::from(p.weight) * u128::from(n) * u128::from(FULL_BP) / u128::from(d)
            })
            .sum();
        // Exactly 100 % only when every weighted phase is complete.
        let all = self
            .phases
            .iter()
            .all(|p| p.weight == 0 || p.state.is_complete());
        let bp = (done / total) as u32;
        if all { FULL_BP } else { bp.min(FULL_BP - 1) }
    }

    /// Recomputes the live percent, raises the overall percent, and takes
    /// an ETA sample (at most every 1.5 s, last 90 s, 40 samples).
    pub fn refresh(&mut self, now: DateTime<Utc>) {
        self.updated_at = now;
        self.live_bp = self.computed_bp();
        self.percent_bp = self.percent_bp.max(self.live_bp);
        let take = match self.samples.last() {
            None => true,
            Some(last) => (now - last.at).num_milliseconds() >= SAMPLE_EVERY_MS,
        };
        if take {
            self.samples.push(ProgressSample {
                at: now,
                bp: self.live_bp,
            });
        }
        let newest = self.samples.last().map(|s| s.at).unwrap_or(now);
        self.samples
            .retain(|s| (newest - s.at).num_seconds() <= SAMPLE_WINDOW_SECS);
        if self.samples.len() > MAX_SAMPLES {
            let cut = self.samples.len() - MAX_SAMPLES;
            self.samples.drain(..cut);
        }
    }

    /// This (live) progress persisted over the last persisted one: every
    /// count, state and the overall percent are at least the floor's.
    pub fn merged_over(&self, floor: &ProvisionProgress) -> ProvisionProgress {
        let mut out = self.clone();
        for fp in &floor.phases {
            out.phase_mut(fp.key).merge_floor(fp);
        }
        out.started_at = out.started_at.min(floor.started_at);
        out.attempt = out.attempt.max(floor.attempt);
        if out.error.is_none() {
            out.error = floor.error.clone();
        }
        out.percent_bp = floor.percent_bp.max(self.percent_bp).max(out.computed_bp());
        out
    }

    /// The live attempt is redoing work an earlier attempt already did.
    pub fn redoing(&self) -> bool {
        self.attempt > 1 && self.live_bp < self.percent_bp
    }

    /// The phase being worked (the first running one, else the first
    /// pending one), if any.
    pub fn current_phase(&self) -> Option<&ProvisionPhase> {
        self.phases
            .iter()
            .find(|p| p.state == PhaseState::Running)
            .or_else(|| {
                self.phases
                    .iter()
                    .find(|p| p.state == PhaseState::Pending && p.weight > 0)
            })
    }

    /// Seconds left at the recent rate of the live attempt; `None` while
    /// there is too little history or no progress (e.g. a long statement).
    pub fn eta_secs(&self) -> Option<u64> {
        if self.live_bp >= FULL_BP {
            return Some(0);
        }
        let last = self.samples.last()?;
        // The oldest sample of the window that is still below the newest.
        let first = self.samples.iter().find(|s| s.bp < last.bp)?;
        let span = (last.at - first.at).num_milliseconds() as f64 / 1000.0;
        if span < ETA_MIN_SPAN_SECS {
            return None;
        }
        let rate = f64::from(last.bp - first.bp) / span;
        if rate <= 0.0 {
            return None;
        }
        let left = f64::from(FULL_BP.saturating_sub(self.live_bp)) / rate;
        // A stall since the last sample adds to the estimate.
        let stalled = (self.updated_at - last.at).num_seconds().max(0) as f64;
        Some((left - stalled).max(1.0).round() as u64)
    }

    /// Overall percent as a float (`0.0..=100.0`).
    pub fn percent(&self) -> f64 {
        f64::from(self.percent_bp) / 100.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn t(secs: i64) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(1_800_000_000 + secs, 0).unwrap()
    }

    fn planned() -> ProvisionProgress {
        let mut p = ProvisionProgress::new("storage-copy", t(0), t(0));
        for (k, w, total) in [
            (PhaseKey::Preparing, 10, Some(1)),
            (PhaseKey::Settings, 10, Some(1)),
            (PhaseKey::Resources, 600, Some(1000)),
            (PhaseKey::History, 200, Some(1000)),
            (PhaseKey::SearchIndex, 160, Some(1000)),
            (PhaseKey::Enabling, 20, Some(1)),
        ] {
            let ph = p.phase_mut(k);
            ph.weight = w;
            ph.total = total;
        }
        for k in [
            PhaseKey::FullText,
            PhaseKey::Packages,
            PhaseKey::Finalizing,
            PhaseKey::Validation,
            PhaseKey::CatchUp,
        ] {
            p.phase_mut(k).skip();
        }
        p
    }

    #[test]
    fn weights_drive_the_percent() {
        let mut p = planned();
        assert_eq!(p.computed_bp(), 0);
        p.phase_mut(PhaseKey::Preparing).finish(t(1));
        p.phase_mut(PhaseKey::Settings).finish(t(1));
        // 20 / 1000 work units.
        assert_eq!(p.computed_bp(), 200);
        let r = p.phase_mut(PhaseKey::Resources);
        r.start(t(1));
        r.done = 500;
        // 20 + 300 = 320.
        assert_eq!(p.computed_bp(), 3_200);
        p.phase_mut(PhaseKey::Resources).finish(t(2));
        p.phase_mut(PhaseKey::History).finish(t(3));
        p.phase_mut(PhaseKey::SearchIndex).finish(t(4));
        // Everything but enabling: capped below 100 %.
        assert_eq!(p.computed_bp(), 9_800);
        p.phase_mut(PhaseKey::Enabling).finish(t(5));
        assert_eq!(p.computed_bp(), FULL_BP);
    }

    #[test]
    fn unknown_totals_count_only_when_done_and_never_reach_full_early() {
        let mut p = ProvisionProgress::new("paged-read", t(0), t(0));
        let r = p.phase_mut(PhaseKey::Resources);
        r.weight = 100;
        r.done = 5_000; // total unknown
        r.start(t(0));
        assert_eq!(p.computed_bp(), 0);
        p.phase_mut(PhaseKey::Resources).total = Some(4_000); // estimate too low
        assert_eq!(p.computed_bp(), FULL_BP - 1, "not 100 % before done");
        p.phase_mut(PhaseKey::Resources).finish(t(1));
        assert_eq!(p.computed_bp(), FULL_BP);
    }

    #[test]
    fn refresh_never_decreases_the_overall_percent() {
        let mut p = planned();
        p.phase_mut(PhaseKey::Resources).done = 800;
        p.refresh(t(1));
        let high = p.percent_bp;
        assert!(high > 0);
        // A counter that went down (it never should, but a redo does) does
        // not pull the overall percent down.
        p.phase_mut(PhaseKey::Resources).done = 100;
        p.refresh(t(3));
        assert_eq!(p.percent_bp, high);
        assert!(p.live_bp < high);
    }

    #[test]
    fn takeover_resumes_without_going_backwards() {
        // Attempt 1 persisted 70 % of resources and finished preparing.
        let mut floor = planned();
        floor.phase_mut(PhaseKey::Preparing).finish(t(1));
        floor.phase_mut(PhaseKey::Settings).finish(t(1));
        let r = floor.phase_mut(PhaseKey::Resources);
        r.start(t(1));
        r.done = 700;
        r.current_type = Some("Observation".into());
        r.type_mut("Observation").total = Some(900);
        r.type_mut("Observation").done = 600;
        floor.refresh(t(10));
        let floor_bp = floor.percent_bp;

        // Attempt 2 starts over (the copy is one transaction).
        let mut live = floor.next_attempt(t(80));
        assert_eq!(live.attempt, 2);
        assert_eq!(live.started_at, t(0));
        assert_eq!(live.resumed_at, Some(t(80)));
        for (k, w, total) in [
            (PhaseKey::Preparing, 10, Some(1)),
            (PhaseKey::Settings, 10, Some(1)),
            (PhaseKey::Resources, 600, Some(1000)),
            (PhaseKey::History, 200, Some(1000)),
            (PhaseKey::SearchIndex, 160, Some(1000)),
            (PhaseKey::Enabling, 20, Some(1)),
        ] {
            let ph = live.phase_mut(k);
            ph.weight = w;
            ph.total = total;
        }
        live.phase_mut(PhaseKey::Preparing).finish(t(81));
        live.phase_mut(PhaseKey::Settings).finish(t(81));
        let r = live.phase_mut(PhaseKey::Resources);
        r.start(t(81));
        r.done = 200;
        r.type_mut("Observation").done = 100;
        live.refresh(t(85));

        let merged = live.merged_over(&floor);
        assert_eq!(merged.attempt, 2);
        assert!(merged.percent_bp >= floor_bp, "never backwards");
        assert_eq!(merged.phase(PhaseKey::Resources).unwrap().done, 700);
        let obs = merged
            .phase(PhaseKey::Resources)
            .unwrap()
            .types
            .iter()
            .find(|t| t.resource_type == "Observation")
            .unwrap();
        assert_eq!((obs.done, obs.total), (600, Some(900)));
        assert!(merged.redoing(), "live attempt is behind the floor");
        assert_eq!(merged.live_bp, live.live_bp);

        // Persisting the merge and merging again is stable (idempotent).
        let again = live.merged_over(&merged);
        assert_eq!(again.percent_bp, merged.percent_bp);
        assert_eq!(again.phase(PhaseKey::Resources).unwrap().done, 700);

        // Once the redo passes the floor, the live figures lead.
        let r = live.phase_mut(PhaseKey::Resources);
        r.finish(t(90));
        live.phase_mut(PhaseKey::History).finish(t(95));
        live.refresh(t(95));
        let ahead = live.merged_over(&merged);
        assert!(ahead.percent_bp > merged.percent_bp);
        assert!(!ahead.redoing());
        assert_eq!(
            ahead.phase(PhaseKey::Resources).unwrap().state,
            PhaseState::Done
        );
    }

    #[test]
    fn a_done_phase_stays_done_in_the_merge() {
        let mut floor = planned();
        floor.phase_mut(PhaseKey::Resources).finish(t(5));
        let mut live = floor.next_attempt(t(9));
        live.phase_mut(PhaseKey::Resources).start(t(9));
        live.phase_mut(PhaseKey::Resources).current_type = Some("Patient".into());
        let m = live.merged_over(&floor);
        let r = m.phase(PhaseKey::Resources).unwrap();
        assert_eq!(r.state, PhaseState::Done);
        assert_eq!(r.current_type, None);
        assert_eq!(r.started_at, Some(t(5)));
    }

    #[test]
    fn eta_from_the_recent_rate() {
        let mut p = planned();
        p.phase_mut(PhaseKey::Resources).start(t(0));
        // 100 resources per second = 6 % of the work per 10 s.
        for s in 0..=10 {
            p.phase_mut(PhaseKey::Resources).done = s as u64 * 10;
            p.refresh(t(s * 2));
        }
        let eta = p.eta_secs().expect("eta");
        // 100 resources done (6 % of 100 % in 20 s) → ~313 s left.
        assert!((290..=340).contains(&eta), "eta {eta}");
        // No history yet → no ETA.
        let mut q = planned();
        q.refresh(t(0));
        assert_eq!(q.eta_secs(), None);
        // A stall (no new progress) yields no rate.
        let mut s = planned();
        s.refresh(t(0));
        s.refresh(t(5));
        assert_eq!(s.eta_secs(), None);
    }

    #[test]
    fn samples_are_bounded() {
        let mut p = planned();
        for s in 0..500 {
            p.phase_mut(PhaseKey::Resources).done = s;
            p.refresh(t(0) + Duration::milliseconds(s as i64 * 1_600));
        }
        assert!(p.samples.len() <= MAX_SAMPLES);
        let span = p.samples.last().unwrap().at - p.samples.first().unwrap().at;
        assert!(span.num_seconds() <= SAMPLE_WINDOW_SECS);
    }

    #[test]
    fn serde_round_trip_and_wire_names() {
        let mut p = planned();
        p.phase_mut(PhaseKey::SearchIndex).type_mut("Patient").done = 3;
        p.refresh(t(1));
        let v = serde_json::to_value(&p).unwrap();
        assert_eq!(v["phases"][4]["key"], "search-index");
        assert_eq!(v["phases"][0]["state"], "pending");
        assert_eq!(v["method"], "storage-copy");
        let back: ProvisionProgress = serde_json::from_value(v).unwrap();
        assert_eq!(back, p);
        // Older JSON without the newer fields still reads.
        let min: ProvisionProgress = serde_json::from_value(serde_json::json!({
            "method": "storage-copy",
            "startedAt": "2026-12-02T00:00:00Z",
            "updatedAt": "2026-12-02T00:00:00Z"
        }))
        .unwrap();
        assert_eq!(min.attempt, 1);
        assert!(min.phases.is_empty());
    }

    #[test]
    fn current_phase_and_insert_order() {
        let mut p = ProvisionProgress::new("storage-copy", t(0), t(0));
        p.phases.retain(|ph| ph.key != PhaseKey::History);
        p.phase_mut(PhaseKey::History).weight = 5;
        let keys: Vec<_> = p.phases.iter().map(|ph| ph.key).collect();
        assert_eq!(keys, PhaseKey::ALL.to_vec());
        assert_eq!(p.current_phase().map(|ph| ph.key), Some(PhaseKey::History));
        p.phase_mut(PhaseKey::Resources).start(t(1));
        assert_eq!(
            p.current_phase().map(|ph| ph.key),
            Some(PhaseKey::Resources)
        );
    }
}
