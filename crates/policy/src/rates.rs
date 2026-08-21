//! Per-victim attack rates, and the budget that keeps asking for them cheap.
//!
//! A mitigation record carries no usable attack rate. Its `rate_bps` field is
//! the *policer rate the engine's playbook chose* — a policy output, not a
//! measurement — and it is null for a discard action, which is to say null
//! exactly when the attack is largest. Using it as a size proxy is backwards.
//!
//! The real signal is the engine's per-IP event history, which carries the
//! `bps` and `pps` the detector reported. It needs only ordinary read
//! authorisation, so a bearer token reaches it.
//!
//! Two things make it awkward, and both are handled here rather than left to
//! the caller:
//!
//! **The query has no time predicate.** It returns the newest N events for that
//! address *ever*, so a victim attacked once last March comes back with a
//! confident-looking rate from six months ago. Samples older than
//! [`MAX_SAMPLE_AGE`] are discarded, and a victim with only stale events is
//! treated as having no rate at all — which means a rate rule will not fire for
//! it, which is the safe direction.
//!
//! **It costs a request per victim, against a rate limit shared with the
//! dashboard and every detector.** So lookups are budgeted per tick, cached,
//! and spent oldest-sample-first: during a large incident the victims whose
//! rates are most out of date get refreshed, and the rest keep the sample they
//! have until their turn.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use filterframe_common::mitigation::Mitigation;
use serde::Deserialize;

/// How many per-victim lookups may be spent in one tick.
///
/// Ten at a two-second tick is five requests a second at the very worst,
/// against a bucket sized in the hundreds. Large incidents converge over a few
/// ticks rather than in one, which is fine: the rate threshold is paired with a
/// duration threshold, so nothing that needs a rate is urgent in the first tick
/// anyway.
///
/// It is also the **concurrency** cap, not a queue length: the ten are issued at
/// once, so a tick costs one `request-timeout` rather than ten. That matters
/// because the daemon drives the tick on the thread that also polls signals and
/// the return-path probe — a serialised budget put a thirty-second stall in
/// front of both.
pub const LOOKUP_BUDGET: usize = 10;

/// How long a sample is reused before it is worth spending a lookup on.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(15);

/// How old a detector event may be and still count as a measurement of *this*
/// attack.
///
/// The endpoint has no time predicate, so without this a victim attacked months
/// ago would return a rate that looks current. Five minutes is comfortably
/// longer than any detector's reporting interval and far shorter than the gap
/// between separate incidents.
pub const MAX_SAMPLE_AGE: Duration = Duration::from_secs(300);

/// How many events to ask for per victim. Enough to survive a couple of stale
/// entries at the head without paging.
const HISTORY_LIMIT: u32 = 10;

#[derive(Debug, Clone, Deserialize)]
struct HistoryResponse {
    #[serde(default)]
    events: Vec<HistoryEvent>,
}

#[derive(Debug, Clone, Deserialize)]
struct HistoryEvent {
    #[serde(default)]
    bps: Option<u64>,
    /// RFC 3339. The endpoint returns newest first, but that is not promised
    /// anywhere, so the timestamp is used rather than the position.
    #[serde(default)]
    event_timestamp: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct Sample {
    bps: Option<u64>,
    taken: Instant,
}

/// Fills in [`Mitigation::bps`] for as many victims as the budget allows.
pub struct RateEnricher {
    http: reqwest::Client,
    base: String,
    token: Option<String>,
    cache: HashMap<IpAddr, Sample>,
    /// Lookups spent on the most recent call, for the metric.
    last_spent: usize,
}

impl RateEnricher {
    pub fn new(http: reqwest::Client, base: String, token: Option<String>) -> Self {
        Self {
            http,
            base: base.trim_end_matches('/').to_string(),
            token,
            cache: HashMap::new(),
            last_spent: 0,
        }
    }

    pub fn last_spent(&self) -> usize {
        self.last_spent
    }

    /// Attach a rate to each mitigation that has one, refreshing what the
    /// budget allows.
    ///
    /// Failures are silent by design: a rate is an *enrichment*, and a victim
    /// without one simply does not satisfy rate rules. Taking the whole view
    /// stale because one auxiliary lookup failed would trade a better decision
    /// for no decision at all.
    pub async fn enrich(&mut self, mitigations: &mut [Mitigation], now: Instant, skew: i64) {
        // Spend the budget oldest-first, so during a large incident the samples
        // that are most out of date are the ones refreshed.
        let mut candidates: Vec<IpAddr> = mitigations
            .iter()
            .map(|m| m.victim)
            .filter(|v| {
                self.cache
                    .get(v)
                    .is_none_or(|s| now.saturating_duration_since(s.taken) >= REFRESH_INTERVAL)
            })
            .collect();
        candidates.sort_unstable();
        candidates.dedup();
        candidates.sort_by_key(|v| self.cache.get(v).map(|s| s.taken));

        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let spend: Vec<IpAddr> = candidates.into_iter().take(LOOKUP_BUDGET).collect();
        self.last_spent = spend.len();

        // Issued **concurrently**, and the budget is the concurrency cap rather
        // than a queue length.
        //
        // These lookups are independent — one victim's history says nothing
        // about another's — but awaiting them one at a time made the worst case
        // `LOOKUP_BUDGET * request-timeout`, which at the defaults is thirty
        // seconds. The daemon drives a tick with `block_on` on the same thread
        // that polls signals and the return-path probe, so a slow policy engine
        // during a large incident stalled SIGTERM and stalled the probe that is
        // supposed to notice a dead tunnel inside a second.
        let mut lookups = tokio::task::JoinSet::new();
        for victim in spend {
            // Cloned per task rather than borrowed: `reqwest::Client` shares one
            // connection pool across clones, so this is a handle copy and not a
            // new pool.
            let http = self.http.clone();
            let base = self.base.clone();
            let token = self.token.clone();
            let engine_now = now_unix + skew;
            lookups.spawn(async move {
                (
                    victim,
                    fetch(&http, &base, token.as_deref(), victim, engine_now).await,
                )
            });
        }
        while let Some(joined) = lookups.join_next().await {
            match joined {
                Ok((victim, bps)) => {
                    self.cache.insert(victim, Sample { bps, taken: now });
                }
                // A panicked lookup is still just a missing sample: the victim
                // ends up without a rate and rate rules will not fire for it,
                // which is the safe direction.
                Err(e) => tracing::debug!(error = %e, "a rate lookup did not complete"),
            }
        }

        for m in mitigations {
            m.bps = self
                .cache
                .get(&m.victim)
                .filter(|s| now.saturating_duration_since(s.taken) < MAX_SAMPLE_AGE)
                .and_then(|s| s.bps);
        }

        // Drop what can no longer be read. An entry past `MAX_SAMPLE_AGE` is
        // already filtered out above, so keeping it buys nothing and the map
        // otherwise grew by one entry per distinct victim for the lifetime of
        // the process.
        self.cache
            .retain(|_, s| now.saturating_duration_since(s.taken) < MAX_SAMPLE_AGE);
    }
}

/// The newest event for `victim` that is recent enough to be about the attack
/// now in progress.
///
/// A free function taking what it needs by value so each lookup can run as its
/// own task. Borrowing `&self` here is what forced the sequential loop.
async fn fetch(
    http: &reqwest::Client,
    base: &str,
    token: Option<&str>,
    victim: IpAddr,
    engine_now: i64,
) -> Option<u64> {
    let url = format!("{base}/v1/ip/{victim}/history");
    let mut req = http
        .get(&url)
        .query(&[("limit", HISTORY_LIMIT.to_string())]);
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }

    let resp = match req.send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            tracing::debug!(%victim, status = %r.status(), "rate lookup returned an error status");
            return None;
        }
        Err(e) => {
            tracing::debug!(%victim, error = %e, "rate lookup failed");
            return None;
        }
    };

    let body: HistoryResponse = match resp.json().await {
        Ok(b) => b,
        Err(e) => {
            tracing::debug!(%victim, error = %e, "rate lookup returned an unreadable body");
            return None;
        }
    };

    newest_usable(&body.events, engine_now)
}

/// The `bps` of the newest event within [`MAX_SAMPLE_AGE`], if any.
///
/// Split out from the HTTP path so the windowing rule — the part that stops a
/// six-month-old event masquerading as a current rate — is testable directly.
fn newest_usable(events: &[HistoryEvent], engine_now: i64) -> Option<u64> {
    let cutoff = engine_now - MAX_SAMPLE_AGE.as_secs() as i64;
    events
        .iter()
        .filter_map(|e| {
            let ts = crate::wire::parse_rfc3339(e.event_timestamp.as_deref()?)?;
            (ts >= cutoff).then_some((ts, e.bps?))
        })
        .max_by_key(|(ts, _)| *ts)
        .map(|(_, bps)| bps)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(ts: &str, bps: Option<u64>) -> HistoryEvent {
        HistoryEvent {
            bps,
            event_timestamp: Some(ts.to_string()),
        }
    }

    const NOW: i64 = 1_787_227_200; // 2026-08-20T12:00:00Z

    #[test]
    fn the_newest_recent_event_wins() {
        let events = [
            ev("2026-08-20T11:59:00Z", Some(1_000_000)),
            ev("2026-08-20T11:59:50Z", Some(9_000_000)),
            ev("2026-08-20T11:58:00Z", Some(2_000_000)),
        ];
        assert_eq!(newest_usable(&events, NOW), Some(9_000_000));
    }

    /// The endpoint has no time predicate, so this is the case that matters:
    /// a victim attacked months ago must not come back with a confident rate.
    #[test]
    fn a_stale_event_is_not_a_current_rate() {
        let events = [ev("2026-03-01T00:00:00Z", Some(9_000_000_000))];
        assert_eq!(
            newest_usable(&events, NOW),
            None,
            "an event from months ago must not be treated as a measurement of now"
        );
    }

    #[test]
    fn an_event_just_inside_the_window_still_counts() {
        let events = [ev("2026-08-20T11:55:01Z", Some(5_000_000))];
        assert_eq!(newest_usable(&events, NOW), Some(5_000_000));
    }

    #[test]
    fn an_event_just_outside_the_window_does_not() {
        let events = [ev("2026-08-20T11:54:00Z", Some(5_000_000))];
        assert_eq!(newest_usable(&events, NOW), None);
    }

    #[test]
    fn events_without_a_rate_or_a_timestamp_are_skipped() {
        let events = [
            ev("2026-08-20T11:59:00Z", None),
            HistoryEvent {
                bps: Some(7),
                event_timestamp: None,
            },
            ev("2026-08-20T11:58:00Z", Some(3_000_000)),
        ];
        assert_eq!(newest_usable(&events, NOW), Some(3_000_000));
    }

    #[test]
    fn no_events_is_no_rate_rather_than_zero() {
        assert_eq!(newest_usable(&[], NOW), None);
    }

    /// Zero is a real measurement and must be distinguishable from "no sample":
    /// a rate rule should fail against it rather than be skipped.
    #[test]
    fn a_measured_zero_is_a_sample() {
        let events = [ev("2026-08-20T11:59:00Z", Some(0))];
        assert_eq!(newest_usable(&events, NOW), Some(0));
    }
}
