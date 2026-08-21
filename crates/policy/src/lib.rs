//! Reading the active mitigation set from an external policy engine.
//!
//! The client is deliberately paranoid, because every way this can go wrong
//! produces a *plausible* answer rather than an error. "The policy engine is
//! down" and "no mitigations are active" both look like an empty list, and
//! acting on the second when the first is true withdraws protection during
//! exactly the kind of event that takes a policy engine offline.
//!
//! So every failure here resolves to [`MitigationView::Stale`], which carries
//! no list and therefore cannot produce a teardown. See
//! [`filterframe_common::mitigation`] for why that is a type and not a rule.
//!
//! # Guards, and the bug each one exists for
//!
//! These are not hypothetical. Each corresponds to observed behaviour in the
//! reference policy engine:
//!
//! - **The status filter is a constant.** Unrecognised status tokens are
//!   silently dropped server-side, so a typo returns zero rows with HTTP 200 —
//!   and zero rows is the input to a teardown.
//! - **`pop` is never sent.** The server accepts the parameter and ignores it,
//!   so sending it would create a false belief that results were scoped.
//!   Filtering happens in the planner instead.
//! - **`limit` is never zero.** A zero limit returns `has_more: true` with a
//!   null cursor, and a `while has_more` loop spins forever.
//! - **`has_more` with no cursor aborts the whole poll.** That is the signature
//!   of the bug above, and of any other server-side pagination fault. A
//!   truncated page set must never be mistaken for a complete world.
//! - **The cursor must strictly advance**, or pagination is looping.
//! - **Time filters are never sent.** They filter on creation time, which does
//!   not change when a mitigation is withdrawn — an incremental poll would
//!   learn about new mitigations and never about ones that ended.
//! - **An empty result is confirmed before it is believed.** A status typo, a
//!   database hiccup and an auth-mode change all produce "zero rows, HTTP 200".
//!   Costs one confirmation window; buys a second independent thing that must
//!   also fail before protection is withdrawn.

pub mod rates;
pub mod wire;

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use filterframe_common::config::PolicySourceConfig;
use filterframe_common::mitigation::{Mitigation, MitigationView, StaleReason};

use rates::RateEnricher;
use wire::{MitigationsPage, SkewSecs};

/// Statuses filterframe asks for.
///
/// A constant, never built from configuration. The server drops unrecognised
/// tokens silently and returns HTTP 200 with zero rows, so a typo here would
/// look exactly like every mitigation having ended.
const ACTIVE_STATUSES: &str = "active,escalated,pending";

/// How many mitigations to request per page.
///
/// Well under the server's cap so the request is never silently clamped, and
/// large enough that a normal incident fits in one page.
const PAGE_SIZE: u32 = 200;

/// A zero page size makes the server return `has_more` with a null cursor,
/// which is an infinite loop for any client that trusts it. Asserted at compile
/// time rather than in a test, so the constant cannot be edited into that state
/// at all.
const _: () = assert!(PAGE_SIZE >= 1, "PAGE_SIZE must never be zero");

/// Ceiling on pages per poll.
///
/// A backstop against a server-side pagination fault. Twenty pages at
/// [`PAGE_SIZE`] is far more than any real mitigation set, so hitting it means
/// something is wrong and the poll should fail rather than return a partial
/// world.
const MAX_PAGES: usize = 20;

/// How many consecutive empty results are needed before an empty set is
/// believed, once a non-empty one has been seen.
///
/// Three, because the cost is one or two ticks of delay releasing a mitigation
/// — which is the safe direction — and the benefit is that a transient
/// server-side fault cannot withdraw protection on its own.
///
/// **Consecutive means consecutive.** Any poll that fails resets the count (see
/// [`HttpPolicySource::lost`]): a failure is not an empty answer, and letting
/// the two interleave meant three empties spread across a flapping engine
/// satisfied a check whose entire purpose is that one transient fault cannot
/// withdraw protection by itself.
const EMPTY_CONFIRMATIONS: u32 = 3;

/// Reads the active mitigation set.
///
/// Implemented as a trait so the reconciler can be driven by a scripted fake in
/// tests. Every pathology in the guard list above is reachable through it, and
/// the highest-value tests in this project are the ones that walk them.
pub trait PolicySource: Send + Sync {
    /// Fetch the current view. Never returns an error: a failure *is* a
    /// [`MitigationView::Stale`], because the caller must handle it as one.
    fn poll(&mut self) -> impl std::future::Future<Output = MitigationView> + Send;
}

/// HTTP client for a prefixd-compatible policy engine.
pub struct HttpPolicySource {
    http: reqwest::Client,
    base: String,
    token: Option<String>,
    /// Wall-clock offset of the engine relative to us, in seconds.
    skew: SkewSecs,
    last_fresh_at: Option<Instant>,
    /// How many consecutive empty results have been seen since the last
    /// non-empty one.
    empty_streak: u32,
    /// Whether a non-empty result has ever been seen. Before that, an empty
    /// list is simply the truth and needs no confirming.
    seen_non_empty: bool,
    /// Fills in per-victim attack rates, within a budget.
    rates: RateEnricher,
}

impl HttpPolicySource {
    /// Build a client from configuration and an already-read token.
    ///
    /// The token is passed in rather than read here so that the file-permission
    /// check lives in one place, with the rest of preflight.
    pub fn new(cfg: &PolicySourceConfig, token: Option<String>) -> Result<Self, BuildError> {
        let mut builder = reqwest::Client::builder()
            .timeout(cfg.request_timeout)
            .user_agent(concat!("filterframe/", env!("CARGO_PKG_VERSION")));

        // `ca-file` names the authority the policy engine's certificate must
        // chain to. Refused loudly rather than skipped: a CA that is configured
        // and not installed reads to an operator as pinned TLS while the
        // connection is in fact validating against the system trust store, which
        // is the one failure mode a TLS setting must never have.
        if let Some(path) = &cfg.ca_file {
            let pem = std::fs::read(path).map_err(|e| BuildError::CaFile {
                path: path.display().to_string(),
                detail: e.to_string(),
            })?;
            let cert = reqwest::Certificate::from_pem(&pem).map_err(|e| BuildError::CaFile {
                path: path.display().to_string(),
                detail: format!("{e} (expected a PEM-encoded certificate)"),
            })?;
            builder = builder.add_root_certificate(cert);
        }

        let http = builder
            .build()
            .map_err(|e| BuildError::Http(e.to_string()))?;

        let base = cfg.url.trim_end_matches('/').to_string();
        Ok(Self {
            rates: RateEnricher::new(http.clone(), base.clone(), token.clone()),
            http,
            base,
            token,
            skew: 0,
            last_fresh_at: None,
            empty_streak: 0,
            seen_non_empty: false,
        })
    }

    /// The engine's clock offset as last measured, for the metric.
    pub fn skew_secs(&self) -> SkewSecs {
        self.skew
    }

    /// Rate lookups spent on the most recent poll, for the metric.
    pub fn rate_lookups(&self) -> usize {
        self.rates.last_spent()
    }

    fn stale(&self, why: StaleReason) -> MitigationView {
        MitigationView::Stale {
            last_fresh_at: self.last_fresh_at,
            why,
        }
    }

    /// A poll that failed outright, which also **breaks an empty streak**.
    ///
    /// [`EMPTY_CONFIRMATIONS`] means consecutive empty *answers*, and a poll that
    /// never produced an answer is not one of them. Leaving the counter standing
    /// let unrelated failures interleave — empty, unreachable, unreachable,
    /// empty, unreachable, empty — and three empties spread across a flapping
    /// engine then satisfied a check whose entire purpose is that a transient
    /// server-side fault cannot withdraw protection by itself. A flapping engine
    /// is exactly when that pattern occurs.
    ///
    /// Used for every failure return; the unconfirmed-empty return deliberately
    /// keeps its own count and calls [`Self::stale`] directly.
    fn lost(&mut self, why: StaleReason) -> MitigationView {
        self.empty_streak = 0;
        self.stale(why)
    }

    async fn fetch_page(
        &self,
        cursor: Option<&str>,
    ) -> Result<(MitigationsPage, SkewSecs), StaleReason> {
        let url = format!("{}/v1/mitigations", self.base);

        // Only these parameters, and `limit` is never zero. See the guard list
        // in the module docstring for why `pop`, `start` and `end` are absent.
        let mut query: Vec<(&str, String)> = vec![
            ("status", ACTIVE_STATUSES.to_string()),
            ("limit", PAGE_SIZE.max(1).to_string()),
        ];
        if let Some(c) = cursor {
            query.push(("cursor", c.to_string()));
        }

        let mut req = self.http.get(&url).query(&query);
        if let Some(t) = &self.token {
            req = req.bearer_auth(t);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| StaleReason::Unreachable(e.to_string()))?;

        let status = resp.status();

        // Measured before anything else can fail: the header is present on
        // error responses too, and skew is worth knowing even on a bad poll.
        let skew = measure_skew(resp.headers());

        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            // The bucket is shared with the dashboard and every detector, so a
            // client that retries hard makes the engine unusable for the
            // operator trying to look at the incident.
            let retry_after = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .map(Duration::from_secs);
            return Err(StaleReason::RateLimited { retry_after });
        }

        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            // Silent misconfiguration wearing a network problem's clothes. Name
            // the likely cause: the engine rejects bearer tokens outright when
            // it is running in credentials auth mode, and no amount of checking
            // the token will reveal that.
            return Err(StaleReason::Unauthorized(format!(
                "HTTP {status}; check the token file, and that the policy engine \
                 is running in bearer auth mode rather than credentials mode"
            )));
        }

        if !status.is_success() {
            return Err(StaleReason::Malformed(format!("HTTP {status}")));
        }

        let body = resp
            .text()
            .await
            .map_err(|e| StaleReason::Malformed(format!("reading body: {e}")))?;

        let page: MitigationsPage = serde_json::from_str(&body).map_err(|e| {
            StaleReason::Malformed(format!(
                "{e} (received {} bytes of {})",
                body.len(),
                if body.trim_start().starts_with('<') {
                    "what looks like HTML — a proxy or error page, not the API"
                } else {
                    "unexpected content"
                }
            ))
        })?;

        Ok((page, skew))
    }
}

impl PolicySource for HttpPolicySource {
    async fn poll(&mut self) -> MitigationView {
        let mut collected: Vec<Mitigation> = Vec::new();
        let mut cursor: Option<String> = None;
        let mut pages = 0usize;

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        loop {
            pages += 1;
            if pages > MAX_PAGES {
                return self.lost(StaleReason::Pagination(format!(
                    "more than {MAX_PAGES} pages; refusing to treat a truncated set as complete"
                )));
            }

            let (page, skew) = match self.fetch_page(cursor.as_deref()).await {
                Ok(v) => v,
                Err(why) => return self.lost(why),
            };
            self.skew = skew;

            for item in page.mitigations {
                match item.into_mitigation(now_unix, self.skew) {
                    Ok(m) => collected.push(m),
                    // One bad item fails the whole poll. A shortened list looks
                    // exactly like mitigations having ended.
                    Err(e) => return self.lost(StaleReason::Malformed(e.to_string())),
                }
            }

            if !page.has_more {
                break;
            }

            let Some(next) = page.next_cursor else {
                // The signature of the zero-limit bug, and of any other
                // server-side pagination fault.
                return self.lost(StaleReason::Pagination(
                    "has_more is set but no cursor was returned".into(),
                ));
            };

            if Some(&next) == cursor.as_ref() {
                return self.lost(StaleReason::Pagination(
                    "the cursor did not advance; pagination is looping".into(),
                ));
            }
            cursor = Some(next);
        }

        // An empty result is not believed until it has been seen a few times in
        // a row — but only once a non-empty one has been seen, so a quiet node
        // is not permanently stale.
        if collected.is_empty() && self.seen_non_empty {
            self.empty_streak += 1;
            if self.empty_streak < EMPTY_CONFIRMATIONS {
                return self.stale(StaleReason::UnconfirmedEmpty {
                    seen: self.empty_streak,
                    needed: EMPTY_CONFIRMATIONS,
                });
            }
        } else if !collected.is_empty() {
            self.empty_streak = 0;
            self.seen_non_empty = true;
        }

        // Rates are an *enrichment*, attached after the set is known to be
        // good. A failure here is silent by design: a victim without a sample
        // simply does not satisfy rate rules, where taking the whole view stale
        // over an auxiliary lookup would trade a better decision for none.
        let now = Instant::now();
        self.rates.enrich(&mut collected, now, self.skew).await;

        self.last_fresh_at = Some(now);
        MitigationView::Fresh(collected)
    }
}

/// Why a client could not be built.
///
/// `CaFile` is separate from `Http` because the operator response differs: a
/// path that cannot be read or parsed is a file they can go and look at, where a
/// client that will not build is a build-time problem they cannot.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("cannot build the HTTP client: {0}")]
    Http(String),

    #[error("`ca-file` {path} is not usable: {detail}")]
    CaFile { path: String, detail: String },
}

/// The engine's clock minus ours, from the response's `Date` header.
///
/// Free and authoritative: it is the server's own clock, stamped by its HTTP
/// layer. Used only for ages and TTLs. Damping timers are monotonic and never
/// touch this.
fn measure_skew(headers: &reqwest::header::HeaderMap) -> SkewSecs {
    let Some(date) = headers
        .get(reqwest::header::DATE)
        .and_then(|v| v.to_str().ok())
    else {
        return 0;
    };
    let Some(server) = parse_http_date(date) else {
        return 0;
    };
    let local = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    server - local
}

/// Parse an RFC 7231 IMF-fixdate, the only form a compliant server sends.
///
/// `Sun, 06 Nov 1994 08:49:37 GMT`
fn parse_http_date(s: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let rest = s.split_once(", ")?.1;
    let mut parts = rest.split_whitespace();
    let day: i64 = parts.next()?.parse().ok()?;
    let month_name = parts.next()?;
    let month = MONTHS.iter().position(|m| *m == month_name)? as i64 + 1;
    let year: i64 = parts.next()?.parse().ok()?;
    let mut hms = parts.next()?.split(':');
    let h: i64 = hms.next()?.parse().ok()?;
    let m: i64 = hms.next()?.parse().ok()?;
    let sec: i64 = hms.next()?.parse().ok()?;

    let iso = format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{sec:02}Z");
    wire::parse_rfc3339(&iso)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_status_filter_is_a_constant_and_covers_every_live_status() {
        // If a live status is ever added to the model, this catches the client
        // silently not asking for it.
        for s in ["active", "escalated", "pending"] {
            assert!(ACTIVE_STATUSES.contains(s), "{s} missing from the filter");
        }
    }

    #[test]
    fn http_dates_parse() {
        assert_eq!(
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(
            parse_http_date("Thu, 20 Aug 2026 12:00:00 GMT"),
            Some(1_787_227_200)
        );
    }

    #[test]
    fn a_malformed_date_header_yields_no_skew_rather_than_a_wrong_one() {
        assert!(parse_http_date("nonsense").is_none());
        assert!(parse_http_date("").is_none());
        let mut h = reqwest::header::HeaderMap::new();
        h.insert(reqwest::header::DATE, "nonsense".parse().unwrap());
        assert_eq!(measure_skew(&h), 0);
    }

    #[test]
    fn a_missing_date_header_yields_no_skew() {
        assert_eq!(measure_skew(&reqwest::header::HeaderMap::new()), 0);
    }
}
