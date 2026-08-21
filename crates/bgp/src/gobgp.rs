//! Driving an external GoBGP daemon over gRPC.
//!
//! The default backend, and the reason is process separation rather than
//! protocol elegance: GoBGP owns the sessions and outlives filterframe, so a
//! restart — planned or otherwise — is invisible to every router involved. An
//! in-process speaker drops every session when the daemon dies, which is
//! precisely the moment a half-completed divert is most fragile.
//!
//! The cost is that filterframe's own announcements survive its death, and a
//! restarted daemon has to recognise them. That is what the origin community is
//! for: paths carrying it are ours to adopt or withdraw, and paths without it
//! belong to somebody else and are never touched.
//!
//! # What a confirmation here actually means
//!
//! GoBGP's adjacency-out table is **derived on demand**. `ListPath` with the
//! adj-out table type builds a fresh view per call and runs the peer's export
//! policy over it. So it can establish that a path is best for that peer and
//! passes its policy — it cannot establish that any UPDATE was ever written,
//! because there is no record of transmission to consult.
//!
//! That is why this backend reports [`Fidelity::PolicyEligible`] and no higher,
//! and why the runbook has to say so in those words. A quorum built on it means
//! "N peers would send this", not "N peers received it".

use std::time::Duration;

use filterframe_common::bgp::{
    Advertisement, BgpError, Fidelity, OriginateRequest, PathKey, PeerStatus, RibObserver,
    RouteOriginator, SessionState, Submitted, SuppressReason, UnknownReason,
};
use filterframe_common::config::Community;
use ipnet::IpNet;
use tonic::transport::{Channel, Endpoint};

#[allow(clippy::enum_variant_names, clippy::large_enum_variant, dead_code)]
mod api {
    // Only a small part of GoBGP's sixty-RPC surface is used, so most of the
    // generated code is unreferenced by design.
    tonic::include_proto!("api");
}

use api::go_bgp_service_client::GoBgpServiceClient;

// Protocol constants come from the **generated** enums, never from
// hand-written integers.
//
// 2026-08: `LOOKUP_EXACT` was written as a literal `0`, which in this proto is
// `TYPE_UNSPECIFIED` — `TYPE_EXACT` is 1. Every confirmation query was
// therefore asking for the wrong lookup option. The file already argued that
// GoBGP v4's typed oneof means "a field that moves is a compile error here
// rather than a wire disagreement discovered during an incident"; a numeric
// literal opts straight back out of that protection, so there are none left.

/// GoBGP's table type for the global RIB.
const TABLE_TYPE_GLOBAL: i32 = api::TableType::Global as i32;
/// GoBGP's table type for a peer's adjacency-out.
const TABLE_TYPE_ADJ_OUT: i32 = api::TableType::AdjOut as i32;
/// AFI for IPv4, per the BGP registry.
const AFI_IP: i32 = api::family::Afi::Ip as i32;
/// AFI for IPv6.
const AFI_IP6: i32 = api::family::Afi::Ip6 as i32;
/// SAFI for unicast. filterframe originates unicast only — FlowSpec is a
/// separate tier that does not exist yet.
const SAFI_UNICAST: i32 = api::family::Safi::Unicast as i32;
/// `TableLookupPrefix` match type for an exact prefix.
const LOOKUP_EXACT: i32 = api::table_lookup_prefix::Type::Exact as i32;

/// How long to wait for one RPC.
///
/// Short: every call here is a local unix-domain-ish hop to a sidecar, and a
/// call that has not returned in this long is not going to. The reconcile tick
/// retries anyway, and a slow call that eventually succeeds is worse than a
/// fast failure — it delays the tick behind it.
const RPC_TIMEOUT: Duration = Duration::from_secs(3);

/// A session established more recently than this contributes `Unknown` rather
/// than a verdict.
///
/// Closes the race where an adjacency computed on demand reports a path as
/// eligible for a session that came up milliseconds ago and has sent nothing.
/// One keepalive interval is the shortest window in which a real UPDATE could
/// plausibly have gone out.
const MIN_ESTABLISHED: Duration = Duration::from_secs(30);

/// Client for a GoBGP sidecar.
pub struct GoBgpSpeaker {
    client: GoBgpServiceClient<Channel>,
    /// Attached to every path filterframe originates, and the only thing that
    /// distinguishes our work from another controller's in a shared RIB.
    origin_community: Option<Community>,
}

impl GoBgpSpeaker {
    /// Connect lazily to `endpoint`.
    ///
    /// **Lazily on purpose.** The reference implementation this replaces
    /// connected eagerly at startup and exited if the sidecar was not yet up,
    /// which turns an ordering problem at boot into a daemon that will not
    /// start. It also stored the channel once and never reconnected, so a
    /// sidecar restart left it handing out a dead client forever.
    ///
    /// `connect_lazy` returns immediately and tonic's channel reconnects per
    /// request, which fixes both.
    pub fn connect(endpoint: &str, origin_community: Option<Community>) -> Result<Self, BgpError> {
        let uri = if endpoint.contains("://") {
            endpoint.to_string()
        } else {
            format!("http://{endpoint}")
        };

        let channel = Endpoint::from_shared(uri)
            .map_err(|e| BgpError::Rejected(format!("bad grpc endpoint: {e}")))?
            .connect_timeout(RPC_TIMEOUT)
            .timeout(RPC_TIMEOUT)
            // Without keepalives a channel to a sidecar that vanished can sit
            // apparently healthy until the first write fails, which would be
            // mid-sequence.
            .http2_keep_alive_interval(Duration::from_secs(10))
            .keep_alive_timeout(Duration::from_secs(5))
            .keep_alive_while_idle(true)
            .connect_lazy();

        Ok(Self {
            client: GoBgpServiceClient::new(channel),
            origin_community,
        })
    }

    fn family(prefix: IpNet) -> api::Family {
        api::Family {
            afi: match prefix {
                IpNet::V4(_) => AFI_IP,
                IpNet::V6(_) => AFI_IP6,
            },
            safi: SAFI_UNICAST,
        }
    }

    /// Build the path GoBGP will hold.
    ///
    /// The origin community is appended to whatever the tier asked for, so that
    /// a restarted daemon can tell its own orphans from another controller's
    /// paths in the same RIB.
    fn build_path(&self, req: &OriginateRequest) -> api::Path {
        let prefix = req.key.prefix;
        let mut communities: Vec<u32> =
            req.communities.iter().filter_map(encode_standard).collect();
        if let Some(c) = self.origin_community.as_ref().and_then(encode_standard) {
            communities.push(c);
        }

        let large: Vec<api::LargeCommunity> = req
            .communities
            .iter()
            .filter_map(|c| match c {
                Community::Large {
                    global,
                    local1,
                    local2,
                } => Some(api::LargeCommunity {
                    global_admin: *global,
                    local_data1: *local1,
                    local_data2: *local2,
                }),
                _ => None,
            })
            .collect();

        // GoBGP v4 carries attributes in a typed oneof rather than a
        // protobuf `Any`, so each is built as its own variant. That is a
        // better contract for us: a field that moves is a compile error here
        // rather than a wire disagreement discovered during an incident.
        let mut pattrs = vec![api::Attribute {
            attr: Some(api::attribute::Attr::Origin(api::OriginAttribute {
                // IGP. filterframe originates these prefixes; it did not learn
                // them from anywhere.
                origin: 0,
            })),
        }];
        if !communities.is_empty() {
            pattrs.push(api::Attribute {
                attr: Some(api::attribute::Attr::Communities(
                    api::CommunitiesAttribute { communities },
                )),
            });
        }
        if !large.is_empty() {
            pattrs.push(api::Attribute {
                attr: Some(api::attribute::Attr::LargeCommunities(
                    api::LargeCommunitiesAttribute { communities: large },
                )),
            });
        }

        api::Path {
            nlri: Some(api::Nlri {
                nlri: Some(api::nlri::Nlri::Prefix(api::IpAddressPrefix {
                    prefix_len: u32::from(prefix.prefix_len()),
                    prefix: prefix.addr().to_string(),
                })),
            }),
            pattrs,
            family: Some(Self::family(prefix)),
            ..Default::default()
        }
    }
}

/// Encode a community into its 32-bit wire form, if it has one.
///
/// Large communities are carried in their own attribute and are skipped here —
/// returning something plausible for them would silently send the wrong value.
fn encode_standard(c: &Community) -> Option<u32> {
    match c {
        Community::Standard { asn, value } => Some((u32::from(*asn) << 16) | u32::from(*value)),
        Community::WellKnown(w) => Some(w.value()),
        Community::Large { .. } => None,
    }
}

/// Map GoBGP's numeric session state onto ours.
fn session_state(raw: i32) -> SessionState {
    match raw {
        1 => SessionState::Idle,
        2 => SessionState::Connect,
        3 => SessionState::Active,
        4 => SessionState::OpenSent,
        5 => SessionState::OpenConfirm,
        6 => SessionState::Established,
        // An unrecognised state is not Established, which is the conservative
        // reading: it will contribute Unknown rather than a verdict.
        _ => SessionState::Idle,
    }
}

/// Classify a transport error.
///
/// The distinction matters: an unknown outcome means the request may well have
/// landed and the caller must re-verify, where a rejection means retrying only
/// hides a bug.
fn classify(status: &tonic::Status) -> BgpError {
    use tonic::Code;
    match status.code() {
        Code::InvalidArgument | Code::FailedPrecondition | Code::Unimplemented => {
            BgpError::Rejected(status.message().to_string())
        }
        Code::DeadlineExceeded | Code::Cancelled => {
            // Deliberately not a failure. The sidecar may have applied it.
            BgpError::Unknown(status.message().to_string())
        }
        _ => BgpError::Unreachable(format!("{}: {}", status.code(), status.message())),
    }
}

impl RouteOriginator for GoBgpSpeaker {
    async fn originate(&self, req: &OriginateRequest) -> Result<Submitted, BgpError> {
        let mut client = self.client.clone();
        let request = api::AddPathRequest {
            table_type: TABLE_TYPE_GLOBAL,
            vrf_id: String::new(),
            path: Some(self.build_path(req)),
        };
        client.add_path(request).await.map_err(|e| classify(&e))?;
        Ok(Submitted {
            key: req.key.clone(),
            at: std::time::Instant::now(),
        })
    }

    async fn withdraw(&self, key: &PathKey) -> Result<Submitted, BgpError> {
        let mut client = self.client.clone();
        // Delete by path, never by a server-assigned identifier: GoBGP's own
        // path UUIDs do not survive it restarting, which would leave a
        // restarted daemon unable to withdraw its own work.
        //
        // The path carries family and NLRI and **no attributes**. It used to be
        // built through `build_path`, which meant the delete request advertised a
        // different attribute set than the origination did — the tier's
        // communities were absent (`PathKey` does not carry them and cannot
        // reconstruct them) while the origin community was present. Sending a
        // near-miss attribute set to a matcher is worse than sending none: an
        // identifying field that is *wrong* can fail to match, where one that is
        // absent is simply not part of the match.
        let request = api::DeletePathRequest {
            table_type: TABLE_TYPE_GLOBAL,
            vrf_id: String::new(),
            family: Some(Self::family(key.prefix)),
            uuid: Vec::new(),
            path: Some(api::Path {
                nlri: Some(api::Nlri {
                    nlri: Some(api::nlri::Nlri::Prefix(api::IpAddressPrefix {
                        prefix_len: u32::from(key.prefix.prefix_len()),
                        prefix: key.prefix.addr().to_string(),
                    })),
                }),
                family: Some(Self::family(key.prefix)),
                ..Default::default()
            }),
        };
        client
            .delete_path(request)
            .await
            .map_err(|e| classify(&e))?;
        Ok(Submitted {
            key: key.clone(),
            at: std::time::Instant::now(),
        })
    }

    /// **Not implemented, and therefore this backend converges nothing.**
    ///
    /// Reading ownership back out of a shared RIB is the one piece missing
    /// before `mode enforce` can do anything, and it is missing for a specific
    /// reason rather than for lack of time: **the tier is not recoverable from
    /// what goes on the wire.** A path carries a prefix and the origin
    /// community, and that is enough to answer "is this ours" but not "which of
    /// our tiers is it". `Tier::Divert` and `Tier::DivertSignal` are the same
    /// prefix with the same origin community, so they are indistinguishable —
    /// and they are exactly the pair whose confusion suppresses transit for a
    /// prefix nobody is scrubbing. Fixing this means deciding on a per-tier
    /// wire marker (a distinct community per tier is the obvious candidate) and
    /// validating it against a live sidecar.
    ///
    /// Until then this returns an error, and the honest consequence is spelled
    /// out here because the comment that used to sit in its place got it
    /// backwards. It claimed "the reconciler will re-originate what it wants and
    /// never withdraw what it does not recognise", which reads like a safe
    /// degraded mode. It is not what happens. `Reconciler::tick` treats a failed
    /// read as *no information about the world* and returns without originating
    /// or withdrawing anything at all — the only safe response, since a
    /// difference computed against nothing withdraws everything. So a daemon on
    /// this backend would log one warning per tick, forever, and converge
    /// nothing: not a degraded mode, a no-op.
    ///
    /// Nothing reaches it today — `mode enforce` refuses to start and is the
    /// only way to select a real speaker — but whoever wires enforce up needs
    /// this to be the first thing they read.
    async fn list_originated(&self) -> Result<Vec<PathKey>, BgpError> {
        Err(BgpError::Unknown(
            "reading existing state from GoBGP is not implemented: a path's tier cannot be \
             recovered from its prefix and origin community, and every reconcile tick will \
             refuse to converge until it can"
                .into(),
        ))
    }
}

impl RibObserver for GoBgpSpeaker {
    async fn peers(&self) -> Result<Vec<PeerStatus>, BgpError> {
        let mut client = self.client.clone();
        let mut stream = client
            .list_peer(api::ListPeerRequest::default())
            .await
            .map_err(|e| classify(&e))?
            .into_inner();

        let mut out = Vec::new();
        while let Some(item) = stream.message().await.map_err(|e| classify(&e))? {
            let Some(peer) = item.peer else { continue };
            let Some(conf) = peer.conf.as_ref() else {
                continue;
            };
            let Ok(address) = conf.neighbor_address.parse() else {
                continue;
            };
            let state = peer.state.as_ref();
            out.push(PeerStatus {
                name: conf.neighbor_address.clone(),
                address,
                state: state.map_or(SessionState::Idle, |s| session_state(s.session_state)),
                // Flap count doubles as the epoch: it increments exactly when a
                // confirmation taken before it stops being about this session.
                epoch: state.map_or(0, |s| u64::from(s.flops)),
                established_for: peer
                    .timers
                    .as_ref()
                    .and_then(|t| t.state.as_ref())
                    .map(|s| Duration::from_secs(s.uptime.map_or(0, |u| u.seconds.max(0) as u64))),
            });
        }
        Ok(out)
    }

    async fn advertised(&self, peer: &str, prefix: IpNet) -> Result<Advertisement, BgpError> {
        // A session that is not established, or is too young to have sent
        // anything, cannot answer the question — and Unknown never counts
        // toward a quorum.
        let peers = self.peers().await?;
        let Some(status) = peers.iter().find(|p| p.name == peer) else {
            return Ok(Advertisement::Unknown {
                reason: UnknownReason::NotSupported,
            });
        };
        if status.state != SessionState::Established {
            return Ok(Advertisement::Unknown {
                reason: UnknownReason::SessionDown,
            });
        }
        if status.established_for.is_some_and(|d| d < MIN_ESTABLISHED) {
            return Ok(Advertisement::Unknown {
                reason: UnknownReason::SessionTooYoung,
            });
        }

        let mut client = self.client.clone();
        let request = api::ListPathRequest {
            table_type: TABLE_TYPE_ADJ_OUT,
            name: peer.to_string(),
            family: Some(Self::family(prefix)),
            // Scoped to one prefix. A full-table scan per confirmation poll is
            // unacceptable at the rate the gate runs.
            prefixes: vec![api::TableLookupPrefix {
                prefix: prefix.to_string(),
                r#type: LOOKUP_EXACT,
                ..Default::default()
            }],
            // Makes GoBGP mark paths its export policy rejected, which is what
            // distinguishes "policy says no, waiting is futile" from "not there
            // yet, keep waiting".
            enable_filtered: true,
            ..Default::default()
        };

        let mut stream = client
            .list_path(request)
            .await
            .map_err(|e| classify(&e))?
            .into_inner();

        // A destination can carry several paths. One that is not filtered is
        // enough to answer yes; only if *every* path is filtered is the answer
        // a suppression, and taking the first path's verdict would report a
        // policy rejection while another path was being advertised perfectly
        // well.
        let mut policy_filtered = false;
        let mut limit_reached = false;

        while let Some(item) = stream.message().await.map_err(|e| classify(&e))? {
            let Some(dest) = item.destination else {
                continue;
            };
            for path in dest.paths {
                if path.filtered {
                    policy_filtered = true;
                } else if path.send_max_filtered {
                    limit_reached = true;
                } else {
                    return Ok(Advertisement::Advertised {
                        // Never higher: see the module docstring. This
                        // establishes eligibility, not transmission.
                        fidelity: Fidelity::PolicyEligible,
                        peer_epoch: status.epoch,
                    });
                }
            }
        }

        Ok(if policy_filtered {
            Advertisement::Suppressed {
                reason: SuppressReason::PolicyFiltered,
            }
        } else if limit_reached {
            Advertisement::Suppressed {
                reason: SuppressReason::LimitReached,
            }
        } else {
            Advertisement::Absent
        })
    }

    fn max_fidelity(&self) -> Fidelity {
        Fidelity::PolicyEligible
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use filterframe_common::config::WellKnown;

    /// Every protocol constant must equal the generated enum it names.
    ///
    /// `LOOKUP_EXACT` was a hand-written `0`, which is `TYPE_UNSPECIFIED` in
    /// this proto — so every confirmation query asked for the wrong lookup
    /// option, and nothing caught it because an `i32` matches any `i32`. These
    /// are now derived from the enums, and this test fails loudly if anyone
    /// writes a literal back in.
    #[test]
    fn protocol_constants_match_the_generated_enums() {
        assert_eq!(TABLE_TYPE_GLOBAL, api::TableType::Global as i32);
        assert_eq!(TABLE_TYPE_ADJ_OUT, api::TableType::AdjOut as i32);
        assert_eq!(AFI_IP, api::family::Afi::Ip as i32);
        assert_eq!(AFI_IP6, api::family::Afi::Ip6 as i32);
        assert_eq!(SAFI_UNICAST, api::family::Safi::Unicast as i32);
        assert_eq!(LOOKUP_EXACT, api::table_lookup_prefix::Type::Exact as i32);

        // The one that was wrong, stated as the thing it must not be.
        assert_ne!(
            LOOKUP_EXACT,
            api::table_lookup_prefix::Type::Unspecified as i32,
            "an exact lookup must not be sent as TYPE_UNSPECIFIED"
        );
    }

    /// A confirmation query is scoped to one prefix, exactly. A full-table scan
    /// at the rate the quorum gate runs is not affordable, and a non-exact
    /// lookup would answer about the wrong prefixes.
    #[test]
    fn a_lookup_prefix_is_exact_and_carries_the_prefix_asked_for() {
        let p: IpNet = "198.51.100.0/24".parse().unwrap();
        let lookup = api::TableLookupPrefix {
            prefix: p.to_string(),
            r#type: LOOKUP_EXACT,
            ..Default::default()
        };
        assert_eq!(lookup.prefix, "198.51.100.0/24");
        assert_eq!(
            api::table_lookup_prefix::Type::try_from(lookup.r#type),
            Ok(api::table_lookup_prefix::Type::Exact)
        );
    }

    #[test]
    fn standard_communities_encode_to_their_wire_value() {
        assert_eq!(
            encode_standard(&Community::Standard {
                asn: 65535,
                value: 666
            }),
            Some(0xFFFF_029A)
        );
        assert_eq!(
            encode_standard(&Community::Standard {
                asn: 64510,
                value: 1
            }),
            Some(0xFBFE_0001)
        );
    }

    #[test]
    fn well_known_communities_encode_to_their_rfc_values() {
        assert_eq!(
            encode_standard(&Community::WellKnown(WellKnown::Blackhole)),
            Some(0xFFFF_029A)
        );
        assert_eq!(
            encode_standard(&Community::WellKnown(WellKnown::NoExport)),
            Some(0xFFFF_FF01)
        );
    }

    /// A large community has no 32-bit form. Returning something plausible
    /// would silently send the wrong value to a provider.
    #[test]
    fn large_communities_are_not_squeezed_into_the_standard_attribute() {
        assert_eq!(
            encode_standard(&Community::Large {
                global: 4_200_000_000,
                local1: 666,
                local2: 0
            }),
            None
        );
    }

    #[test]
    fn session_states_map_to_the_registry_values() {
        assert_eq!(session_state(6), SessionState::Established);
        assert_eq!(session_state(1), SessionState::Idle);
        // Anything unrecognised must not read as established.
        assert_ne!(session_state(99), SessionState::Established);
        assert_ne!(session_state(0), SessionState::Established);
    }

    /// The distinction the whole retry policy rests on: a cancelled request may
    /// have landed, so the caller must re-verify rather than assume failure.
    #[test]
    fn a_cancelled_call_is_unknown_not_a_failure() {
        let e = classify(&tonic::Status::new(tonic::Code::Cancelled, "gone"));
        assert!(matches!(e, BgpError::Unknown(_)));
        let e = classify(&tonic::Status::new(tonic::Code::DeadlineExceeded, "slow"));
        assert!(matches!(e, BgpError::Unknown(_)));
    }

    /// Retrying these only hides a bug.
    #[test]
    fn malformed_requests_are_rejected_rather_than_retried() {
        for code in [
            tonic::Code::InvalidArgument,
            tonic::Code::FailedPrecondition,
            tonic::Code::Unimplemented,
        ] {
            assert!(matches!(
                classify(&tonic::Status::new(code, "bad")),
                BgpError::Rejected(_)
            ));
        }
    }

    #[test]
    fn transport_failures_are_unreachable() {
        assert!(matches!(
            classify(&tonic::Status::new(tonic::Code::Unavailable, "down")),
            BgpError::Unreachable(_)
        ));
    }

    #[test]
    fn families_follow_the_address_family() {
        let v4 = GoBgpSpeaker::family("198.51.100.0/24".parse().unwrap());
        assert_eq!((v4.afi, v4.safi), (AFI_IP, SAFI_UNICAST));
        let v6 = GoBgpSpeaker::family("2001:db8::/48".parse().unwrap());
        assert_eq!((v6.afi, v6.safi), (AFI_IP6, SAFI_UNICAST));
    }

    /// Lazily, so a sidecar that is not up yet does not stop the daemon
    /// starting.
    #[tokio::test]
    async fn connecting_does_not_require_a_live_sidecar() {
        assert!(GoBgpSpeaker::connect("127.0.0.1:50051", None).is_ok());
        assert!(GoBgpSpeaker::connect("http://127.0.0.1:50051", None).is_ok());
    }

    #[tokio::test]
    async fn a_malformed_endpoint_is_rejected_at_construction() {
        assert!(GoBgpSpeaker::connect("not a uri at all", None).is_err());
    }

    /// This backend can never claim more than eligibility, and a quorum built
    /// on it means "N peers would send this", not "N peers received it".
    #[tokio::test]
    async fn the_backend_reports_only_what_it_can_establish() {
        let s = GoBgpSpeaker::connect("127.0.0.1:50051", None).unwrap();
        assert_eq!(s.max_fidelity(), Fidelity::PolicyEligible);
        assert!(Fidelity::PolicyEligible < Fidelity::Written);
    }
}
