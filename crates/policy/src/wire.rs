//! The wire format of the policy engine's mitigation list, and its conversion
//! into filterframe's own model.
//!
//! Kept separate from the client so the contract can be tested against recorded
//! fixtures with no HTTP involved. When the policy engine changes its response
//! shape, exactly one test file has to change, and it fails loudly rather than
//! producing a plausible empty list.
//!
//! Two rules govern deserialisation here, and they point in opposite
//! directions on purpose:
//!
//! **Unknown enum values are preserved, not rejected.** Vectors, actions and
//! statuses are open sets. A policy engine that adds one must not blind
//! filterframe, so an unrecognised value survives into the model and falls
//! through to the default rule.
//!
//! **A structurally malformed item fails the whole page.** The reference
//! implementation drops unparseable rows from its own list output, which is
//! right for rendering a table to a human and wrong for deciding whether to
//! stop protecting something: a short list is indistinguishable from a world
//! where those mitigations ended.

use std::net::IpAddr;
use std::time::Duration;

use filterframe_common::mitigation::{ActionType, Mitigation, MitigationStatus};
use serde::Deserialize;

/// The list envelope.
#[derive(Debug, Clone, Deserialize)]
pub struct MitigationsPage {
    pub mitigations: Vec<WireMitigation>,
    #[serde(default)]
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub has_more: bool,
}

/// One mitigation as the engine renders it.
///
/// Only the fields filterframe acts on are declared. Everything else in the
/// response is ignored by serde, which is what keeps this from breaking every
/// time the engine adds a field.
#[derive(Debug, Clone, Deserialize)]
pub struct WireMitigation {
    pub mitigation_id: String,
    pub victim_ip: String,
    pub status: MitigationStatus,
    pub action_type: ActionType,
    #[serde(default)]
    pub vector: String,
    #[serde(default)]
    pub customer_id: Option<String>,
    #[serde(default)]
    pub pop: Option<String>,
    #[serde(default)]
    pub acknowledged_at: Option<String>,
    /// RFC 3339. Used only to derive an age, never rendered.
    pub created_at: String,
    /// RFC 3339.
    pub expires_at: String,
}

/// Why an item could not be turned into a `Mitigation`.
#[derive(Debug, thiserror::Error)]
pub enum ConvertError {
    #[error("mitigation {id}: `{field}` is not usable: {detail}")]
    Field {
        id: String,
        field: &'static str,
        detail: String,
    },
}

/// The engine's clock relative to ours, in seconds, positive when the engine is
/// ahead.
///
/// Ages and TTLs are wall-clock quantities derived from another system's
/// timestamps, so they have to be skew-corrected. Damping timers never use
/// this — they are monotonic, and mixing the two is how an NTP step expires a
/// hold.
pub type SkewSecs = i64;

impl WireMitigation {
    /// Convert, correcting wall-clock quantities for measured skew.
    ///
    /// `now_unix` is the local wall clock at the moment the response was
    /// received; `skew` is what the engine's own `Date` header said about the
    /// difference.
    pub fn into_mitigation(
        self,
        now_unix: i64,
        skew: SkewSecs,
    ) -> Result<Mitigation, ConvertError> {
        let field = |field: &'static str, detail: String| ConvertError::Field {
            id: self.mitigation_id.clone(),
            field,
            detail,
        };

        let victim: IpAddr = self
            .victim_ip
            .parse()
            .map_err(|e| field("victim_ip", format!("{e}: {:?}", self.victim_ip)))?;

        let created = parse_rfc3339(&self.created_at)
            .ok_or_else(|| field("created_at", self.created_at.clone()))?;
        let expires = parse_rfc3339(&self.expires_at)
            .ok_or_else(|| field("expires_at", self.expires_at.clone()))?;

        // The engine's clock, expressed in ours.
        let engine_now = now_unix + skew;

        // A negative age means the engine's clock is ahead of what skew
        // correction accounted for. Clamp rather than wrap: a mitigation that
        // reports an age of -4h would satisfy every `age-at-most` rule forever.
        let age = Duration::from_secs((engine_now - created).max(0) as u64);
        let ttl_remaining = (expires - engine_now)
            .try_into()
            .ok()
            .map(Duration::from_secs);

        Ok(Mitigation {
            id: self.mitigation_id,
            victim,
            status: self.status,
            action: self.action_type,
            vector: self.vector,
            customer: self.customer_id,
            pop: self.pop,
            acknowledged: self.acknowledged_at.is_some(),
            age,
            ttl_remaining,
            // Filled in by rate enrichment, deliberately not from the record:
            // the engine's own rate field is a policy output, and null exactly
            // when the attack is biggest.
            bps: None,
        })
    }
}

/// Parse the RFC 3339 subset the policy engine emits, into a unix timestamp.
///
/// Hand-written rather than pulling in a date library for one field. The engine
/// renders with `to_rfc3339`, so the shape is fixed: `YYYY-MM-DDTHH:MM:SS`
/// followed by an optional fractional part and either `Z` or a numeric offset.
/// Anything else returns `None` and fails the item, which fails the poll —
/// the safe direction.
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't') {
        return None;
    }
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();

    let year = num(0..4)?;
    let month = num(5..7)?;
    let day = num(8..10)?;
    let hour = num(11..13)?;
    let min = num(14..16)?;
    let sec = num(17..19)?;

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    // Offset, if any. `Z` and `+00:00` are the common cases; a numeric offset
    // is subtracted to reach UTC.
    let rest = &s[19..];
    let tz_secs = match rest.find(['+', '-']) {
        Some(i) => {
            let sign = if rest.as_bytes()[i] == b'+' { 1 } else { -1 };
            let off = &rest[i + 1..];
            let (h, m) = off.split_once(':')?;
            sign * (h.parse::<i64>().ok()? * 3600 + m.parse::<i64>().ok()? * 60)
        }
        None => 0,
    };

    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + min * 60 + sec - tz_secs)
}

/// Days since the unix epoch for a civil date.
///
/// Howard Hinnant's `days_from_civil`, which is exact for the whole proleptic
/// Gregorian range and needs no table. Shifting the year to start in March is
/// what makes the leap day fall at the end of the cycle and removes the special
/// case entirely.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_and_known_dates_are_exact() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("2000-01-01T00:00:00Z"), Some(946_684_800));
        assert_eq!(parse_rfc3339("2026-08-20T12:00:00Z"), Some(1_787_227_200));
    }

    #[test]
    fn leap_days_are_handled() {
        // 2000 is a leap year (divisible by 400); 1900 is not.
        assert_eq!(
            parse_rfc3339("2000-03-01T00:00:00Z").unwrap()
                - parse_rfc3339("2000-02-28T00:00:00Z").unwrap(),
            2 * 86_400
        );
    }

    #[test]
    fn fractional_seconds_and_offsets_are_accepted() {
        let z = parse_rfc3339("2026-08-20T12:00:00Z").unwrap();
        assert_eq!(parse_rfc3339("2026-08-20T12:00:00.123456Z"), Some(z));
        assert_eq!(parse_rfc3339("2026-08-20T13:00:00+01:00"), Some(z));
        assert_eq!(parse_rfc3339("2026-08-20T11:00:00-01:00"), Some(z));
    }

    #[test]
    fn malformed_timestamps_are_rejected_rather_than_guessed() {
        for s in [
            "",
            "not a date",
            "2026-08-20",
            "2026-13-01T00:00:00Z",
            "2026-08-32T00:00:00Z",
            "2026-08-20T25:00:00Z",
        ] {
            assert!(parse_rfc3339(s).is_none(), "{s} should not parse");
        }
    }

    fn wire(status: &str, action: &str) -> String {
        format!(
            r#"{{
              "mitigation_id": "m1",
              "victim_ip": "198.51.100.5",
              "status": "{status}",
              "action_type": "{action}",
              "vector": "udp_flood",
              "customer_id": "acme",
              "created_at": "2026-08-20T12:00:00Z",
              "expires_at": "2026-08-20T12:02:00Z"
            }}"#
        )
    }

    #[test]
    fn a_well_formed_item_converts() {
        let w: WireMitigation = serde_json::from_str(&wire("active", "discard")).unwrap();
        let m = w.into_mitigation(1_787_227_260, 0).unwrap();
        assert_eq!(m.id, "m1");
        assert_eq!(m.age, Duration::from_secs(60));
        assert_eq!(m.ttl_remaining, Some(Duration::from_secs(60)));
        assert!(!m.acknowledged);
    }

    /// Forward compatibility: an engine that invents a vector or an action must
    /// not blind us.
    #[test]
    fn unknown_action_and_status_still_convert() {
        let w: WireMitigation = serde_json::from_str(&wire("quarantined", "carpet_bomb")).unwrap();
        let m = w.into_mitigation(1_787_227_260, 0).unwrap();
        assert_eq!(m.action, ActionType::Other("carpet_bomb".into()));
        assert!(!m.status.is_live(), "an unknown status is not live");
    }

    /// Structural damage fails the item, which fails the poll. A short list
    /// would be indistinguishable from mitigations having ended.
    #[test]
    fn a_bad_victim_address_fails_the_item() {
        let raw = wire("active", "discard").replace("198.51.100.5", "not-an-ip");
        let w: WireMitigation = serde_json::from_str(&raw).unwrap();
        let e = w.into_mitigation(1_787_227_260, 0).unwrap_err();
        assert!(e.to_string().contains("victim_ip"), "{e}");
    }

    #[test]
    fn a_bad_timestamp_fails_the_item() {
        let raw = wire("active", "discard").replace("2026-08-20T12:00:00Z", "yesterday");
        let w: WireMitigation = serde_json::from_str(&raw).unwrap();
        assert!(w.into_mitigation(1_787_227_260, 0).is_err());
    }

    /// Skew correction is what stops an engine running two minutes fast from
    /// making every mitigation look like it has a negative age.
    #[test]
    fn skew_is_applied_to_age() {
        let w: WireMitigation = serde_json::from_str(&wire("active", "discard")).unwrap();
        // Our clock says 12:00:00, the engine's says 12:01:00.
        let m = w.into_mitigation(1_787_227_200, 60).unwrap();
        assert_eq!(m.age, Duration::from_secs(60));
    }

    /// A mitigation whose age would compute negative is clamped, not wrapped.
    /// An age of -4h would satisfy every `age-at-most` rule forever.
    #[test]
    fn a_negative_age_clamps_to_zero() {
        let w: WireMitigation = serde_json::from_str(&wire("active", "discard")).unwrap();
        let m = w.into_mitigation(1_787_227_200 - 3600, 0).unwrap();
        assert_eq!(m.age, Duration::ZERO);
    }

    #[test]
    fn an_already_expired_mitigation_has_no_remaining_ttl() {
        let w: WireMitigation = serde_json::from_str(&wire("active", "discard")).unwrap();
        let m = w.into_mitigation(1_787_227_200 + 3600, 0).unwrap();
        assert_eq!(m.ttl_remaining, None);
    }

    #[test]
    fn acknowledgement_is_derived_from_the_timestamp_field() {
        let raw = wire("active", "discard").replace(
            r#""vector": "udp_flood","#,
            r#""vector": "udp_flood", "acknowledged_at": "2026-08-20T12:00:30Z","#,
        );
        let w: WireMitigation = serde_json::from_str(&raw).unwrap();
        let m = w.into_mitigation(1_787_227_260, 0).unwrap();
        assert!(m.acknowledged);
    }

    /// Fields filterframe does not use must not break the parse when they
    /// appear, change, or disappear.
    #[test]
    fn unrecognised_response_fields_are_ignored() {
        let raw = wire("active", "discard").replace(
            r#""vector": "udp_flood","#,
            r#""vector": "udp_flood", "scope_hash": "abc", "rate_bps": 5000000, "nested": {"a": 1},"#,
        );
        let w: WireMitigation = serde_json::from_str(&raw).unwrap();
        assert!(w.into_mitigation(1_787_227_260, 0).is_ok());
    }
}
