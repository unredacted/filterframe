//! Every way the policy engine's list endpoint can lie, and the assertion that
//! none of them produces a list filterframe would act on.
//!
//! These run against a stub server rather than a mock client, because the
//! guards being tested live in the HTTP path — the query it builds, the way it
//! reads `has_more`, what it does with a cursor that does not advance. A mock
//! at the trait boundary would test the fake instead.
//!
//! The stub is deliberately tiny: a `TcpListener`, a canned response per
//! request, no framework. It only has to be wrong in the specific ways a real
//! server has been observed to be wrong.

use std::sync::Arc;
use std::time::Duration;

use filterframe_common::config::PolicySourceConfig;
use filterframe_common::mitigation::{MitigationView, StaleReason};
use filterframe_policy::{HttpPolicySource, PolicySource};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

/// A stub HTTP server that replays a scripted sequence of response bodies.
struct Stub {
    url: String,
    /// Every request line the client sent, so a test can assert on the query
    /// filterframe built as well as on what it did with the answer.
    requests: Arc<Mutex<Vec<String>>>,
}

impl Stub {
    /// Serve `bodies` in order, each as a 200 with a JSON content type. Once
    /// exhausted, the last body repeats.
    async fn serve(bodies: Vec<String>) -> Self {
        Self::serve_with_status(bodies.into_iter().map(|b| (200u16, b)).collect()).await
    }

    async fn serve_with_status(responses: Vec<(u16, String)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);

        tokio::spawn(async move {
            let mut n = 0usize;
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let responses = responses.clone();
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let read = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..read]).to_string();
                    let line = req.lines().next().unwrap_or_default().to_string();

                    // Rate enrichment queries the per-IP history endpoint after
                    // a successful poll. Those are auxiliary: they must not
                    // consume a scripted response, or every test that scripts a
                    // sequence of pages would silently drift by however many
                    // victims happened to be in the last one.
                    let is_history = line.contains("/v1/ip/");
                    let (status, body) = if is_history {
                        (200u16, r#"{"events":[]}"#.to_string())
                    } else {
                        seen.lock().await.push(line.clone());
                        let idx = { seen.lock().await.len().saturating_sub(1) };
                        responses
                            .get(idx)
                            .or_else(|| responses.last())
                            .cloned()
                            .unwrap_or((200, "{}".into()))
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\n\
                         Content-Type: application/json\r\n\
                         Content-Length: {}\r\n\
                         Connection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
                n += 1;
                // Generous, because enrichment adds a connection per victim on
                // top of the scripted pages.
                if n > 256 {
                    return;
                }
            }
        });

        Self {
            url: format!("http://{addr}"),
            requests,
        }
    }

    fn client(&self) -> HttpPolicySource {
        let cfg = PolicySourceConfig {
            url: self.url.clone(),
            request_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        HttpPolicySource::new(&cfg, Some("token".into())).unwrap()
    }
}

fn item(id: &str, ip: &str) -> String {
    format!(
        r#"{{"mitigation_id":"{id}","victim_ip":"{ip}","status":"active",
            "action_type":"discard","vector":"udp_flood",
            "created_at":"2026-08-20T12:00:00Z","expires_at":"2026-08-20T12:05:00Z"}}"#
    )
}

fn page(items: &[String], has_more: bool, cursor: Option<&str>) -> String {
    format!(
        r#"{{"mitigations":[{}],"has_more":{has_more},"next_cursor":{}}}"#,
        items.join(","),
        match cursor {
            Some(c) => format!("\"{c}\""),
            None => "null".into(),
        }
    )
}

fn stale_reason(v: &MitigationView) -> StaleReason {
    match v {
        MitigationView::Stale { why, .. } => why.clone(),
        MitigationView::Fresh(m) => panic!("expected a stale view, got {} mitigations", m.len()),
    }
}

// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_single_page_is_fresh() {
    let stub = Stub::serve(vec![page(&[item("m1", "198.51.100.5")], false, None)]).await;
    let view = stub.client().poll().await;
    assert_eq!(view.fresh().map(<[_]>::len), Some(1));
}

#[tokio::test]
async fn pages_are_followed_and_concatenated() {
    let stub = Stub::serve(vec![
        page(&[item("m1", "198.51.100.5")], true, Some("c1")),
        page(&[item("m2", "198.51.100.6")], false, None),
    ])
    .await;
    let view = stub.client().poll().await;
    assert_eq!(view.fresh().map(<[_]>::len), Some(2));
}

/// The signature of the zero-limit bug: `has_more` set with no cursor to
/// follow. A client that treats the pages it got as the whole world would
/// conclude that everything not on page one had ended.
#[tokio::test]
async fn has_more_without_a_cursor_fails_the_whole_poll() {
    let stub = Stub::serve(vec![page(&[item("m1", "198.51.100.5")], true, None)]).await;
    let view = stub.client().poll().await;
    assert!(matches!(stale_reason(&view), StaleReason::Pagination(_)));
    assert!(view.fresh().is_none(), "a truncated set must not be usable");
}

#[tokio::test]
async fn a_cursor_that_does_not_advance_fails_the_poll() {
    let stub = Stub::serve(vec![
        page(&[item("m1", "198.51.100.5")], true, Some("same")),
        page(&[item("m2", "198.51.100.6")], true, Some("same")),
    ])
    .await;
    let view = stub.client().poll().await;
    match stale_reason(&view) {
        StaleReason::Pagination(d) => assert!(d.contains("looping"), "{d}"),
        other => panic!("expected a pagination failure, got {other:?}"),
    }
}

#[tokio::test]
async fn unbounded_pagination_fails_rather_than_running_forever() {
    // Always has_more, always a new cursor: a server that will never finish.
    let stub = Stub::serve_with_status(
        (0..40)
            .map(|i| {
                (
                    200u16,
                    page(
                        &[item(&format!("m{i}"), "198.51.100.5")],
                        true,
                        Some(&format!("c{i}")),
                    ),
                )
            })
            .collect(),
    )
    .await;
    let view = stub.client().poll().await;
    assert!(matches!(stale_reason(&view), StaleReason::Pagination(_)));
}

/// One structurally bad item fails the whole poll. A shortened list is
/// indistinguishable from those mitigations having ended.
#[tokio::test]
async fn one_malformed_item_fails_the_whole_page() {
    let bad = item("m2", "not-an-ip");
    let stub = Stub::serve(vec![page(&[item("m1", "198.51.100.5"), bad], false, None)]).await;
    let view = stub.client().poll().await;
    assert!(matches!(stale_reason(&view), StaleReason::Malformed(_)));
    assert!(view.fresh().is_none());
}

/// Forward compatibility is a safety property: an engine that adds a vector or
/// an action must not blind filterframe.
#[tokio::test]
async fn an_unknown_action_type_does_not_fail_the_poll() {
    let odd = item("m1", "198.51.100.5").replace("discard", "carpet_bomb");
    let stub = Stub::serve(vec![page(&[odd], false, None)]).await;
    let view = stub.client().poll().await;
    assert_eq!(view.fresh().map(<[_]>::len), Some(1));
}

#[tokio::test]
async fn html_from_a_proxy_is_reported_as_such() {
    let stub = Stub::serve(vec!["<html><body>502 Bad Gateway</body></html>".into()]).await;
    let view = stub.client().poll().await;
    match stale_reason(&view) {
        StaleReason::Malformed(d) => {
            assert!(d.contains("HTML"), "should name the likely cause: {d}")
        }
        other => panic!("expected malformed, got {other:?}"),
    }
}

#[tokio::test]
async fn a_429_is_rate_limited_not_malformed() {
    let stub = Stub::serve_with_status(vec![(429, "{}".into())]).await;
    let view = stub.client().poll().await;
    assert!(matches!(
        stale_reason(&view),
        StaleReason::RateLimited { .. }
    ));
}

/// A 401 is silent misconfiguration wearing a network problem's clothes. The
/// message has to name the cause no amount of token-checking would reveal.
#[tokio::test]
async fn a_401_names_the_auth_mode_as_a_likely_cause() {
    let stub = Stub::serve_with_status(vec![(401, "{}".into())]).await;
    let view = stub.client().poll().await;
    match stale_reason(&view) {
        StaleReason::Unauthorized(d) => {
            assert!(d.contains("bearer"), "{d}");
            assert!(d.contains("credentials"), "{d}");
        }
        other => panic!("expected unauthorized, got {other:?}"),
    }
}

#[tokio::test]
async fn an_unreachable_engine_is_stale_not_empty() {
    // Bind and immediately drop, so the port is closed.
    let addr = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let cfg = PolicySourceConfig {
        url: format!("http://{addr}"),
        request_timeout: Duration::from_millis(500),
        ..Default::default()
    };
    let view = HttpPolicySource::new(&cfg, None).unwrap().poll().await;
    assert!(matches!(stale_reason(&view), StaleReason::Unreachable(_)));
    assert!(
        view.fresh().is_none(),
        "an unreachable engine must never look like an empty world"
    );
}

// -- the query filterframe actually builds -----------------------------------

/// `pop` is accepted and silently ignored by the reference engine, so sending
/// it would create a false belief that results were scoped to this node.
#[tokio::test]
async fn the_query_never_contains_pop_or_time_filters() {
    let stub = Stub::serve(vec![page(&[], false, None)]).await;
    let _ = stub.client().poll().await;

    let reqs = stub.requests.lock().await;
    let line = reqs.first().expect("a request should have been made");
    assert!(!line.contains("pop="), "must not send pop: {line}");
    assert!(!line.contains("start="), "must not send start: {line}");
    assert!(!line.contains("end="), "must not send end: {line}");
}

/// A zero limit makes the server return `has_more` with a null cursor, which is
/// an infinite loop for any client that trusts it.
#[tokio::test]
async fn the_query_never_asks_for_a_zero_limit() {
    let stub = Stub::serve(vec![page(&[], false, None)]).await;
    let _ = stub.client().poll().await;

    let reqs = stub.requests.lock().await;
    let line = reqs.first().unwrap();
    assert!(line.contains("limit="), "a limit must be sent: {line}");
    assert!(!line.contains("limit=0"), "{line}");
}

#[tokio::test]
async fn the_query_asks_for_every_live_status() {
    let stub = Stub::serve(vec![page(&[], false, None)]).await;
    let _ = stub.client().poll().await;

    let reqs = stub.requests.lock().await;
    let line = reqs.first().unwrap();
    for s in ["active", "escalated", "pending"] {
        assert!(line.contains(s), "{s} missing from {line}");
    }
}

// -- empty-result confirmation -----------------------------------------------

/// A node with nothing to do must not be permanently stale, so an empty result
/// is believed immediately until a non-empty one has been seen.
#[tokio::test]
async fn an_empty_result_is_believed_before_anything_has_been_seen() {
    let stub = Stub::serve(vec![page(&[], false, None)]).await;
    let view = stub.client().poll().await;
    assert_eq!(view.fresh().map(<[_]>::len), Some(0));
}

/// Going from busy to empty is the dangerous transition: it is the input to a
/// teardown, and a transient fault produces it. It has to be confirmed.
#[tokio::test]
async fn an_empty_result_after_a_busy_one_is_confirmed_before_it_is_believed() {
    let stub = Stub::serve(vec![
        page(&[item("m1", "198.51.100.5")], false, None),
        page(&[], false, None),
        page(&[], false, None),
        page(&[], false, None),
    ])
    .await;
    let mut client = stub.client();

    assert_eq!(client.poll().await.fresh().map(<[_]>::len), Some(1));

    let first = client.poll().await;
    assert!(
        matches!(
            stale_reason(&first),
            StaleReason::UnconfirmedEmpty { seen: 1, .. }
        ),
        "the first empty result must not be acted on"
    );

    let second = client.poll().await;
    assert!(matches!(
        stale_reason(&second),
        StaleReason::UnconfirmedEmpty { seen: 2, .. }
    ));

    let third = client.poll().await;
    assert_eq!(
        third.fresh().map(<[_]>::len),
        Some(0),
        "a sustained empty result is eventually believed, or nothing could ever be released"
    );
}

/// A single blip between busy polls must reset the confirmation, not accumulate
/// toward one.
#[tokio::test]
async fn a_transient_empty_result_does_not_accumulate() {
    let stub = Stub::serve(vec![
        page(&[item("m1", "198.51.100.5")], false, None),
        page(&[], false, None),
        page(&[item("m1", "198.51.100.5")], false, None),
        page(&[], false, None),
    ])
    .await;
    let mut client = stub.client();

    assert!(client.poll().await.is_fresh());
    assert!(!client.poll().await.is_fresh(), "empty, unconfirmed");
    assert!(client.poll().await.is_fresh(), "busy again");

    let after = client.poll().await;
    assert!(
        matches!(
            stale_reason(&after),
            StaleReason::UnconfirmedEmpty { seen: 1, .. }
        ),
        "the streak must have reset to 1, not carried over"
    );
}

/// **A failed poll is not an empty answer.** Interleaving the two used to walk
/// the confirmation counter up regardless — empty, 503, empty, 503, empty — so
/// three empties spread across a flapping engine believed the empty set and
/// withdrew protection. A flapping engine is exactly when that pattern occurs,
/// and it is exactly when withdrawing is worst.
#[tokio::test]
async fn a_failed_poll_breaks_an_empty_streak() {
    let busy = page(&[item("m1", "198.51.100.5")], false, None);
    let empty = page(&[], false, None);
    let stub = Stub::serve_with_status(vec![
        (200, busy),
        (200, empty.clone()),
        (503, "upstream is unhappy".into()),
        (200, empty.clone()),
        (503, "upstream is unhappy".into()),
        (200, empty),
    ])
    .await;
    let mut client = stub.client();

    assert!(client.poll().await.is_fresh(), "setup: a busy poll");

    assert!(matches!(
        stale_reason(&client.poll().await),
        StaleReason::UnconfirmedEmpty { seen: 1, .. }
    ));
    assert!(matches!(
        stale_reason(&client.poll().await),
        StaleReason::Malformed(_)
    ));

    // Back to empty. Were failures transparent, this would be the second
    // confirmation; the failure reset it, so it is the first again.
    assert!(
        matches!(
            stale_reason(&client.poll().await),
            StaleReason::UnconfirmedEmpty { seen: 1, .. }
        ),
        "a failed poll must reset the confirmation count"
    );
    assert!(matches!(
        stale_reason(&client.poll().await),
        StaleReason::Malformed(_)
    ));
    let last = client.poll().await;
    assert!(
        !last.is_fresh(),
        "two empties separated by failures must not add up to a believed empty set"
    );
}
