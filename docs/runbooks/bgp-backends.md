# BGP backends: what each one can actually prove

## Contents

- [Choosing](#choosing)
- [What a confirmation means](#what-a-confirmation-means)
- [What happens when filterframe dies](#what-happens-when-filterframe-dies)
- [The origin community](#the-origin-community)

## Choosing

| `bgp mode` | Sessions owned by | Survives a filterframe restart | Status |
|---|---|---|---|
| `gobgp` | An external GoBGP sidecar | **Yes** | Default. Compile- and unit-tested; not yet exercised against a live sidecar. |
| `embedded` | filterframe itself | No | **Not implemented.** See below. |

In `mode observe` neither is contacted: the whole loop runs against an in-memory
speaker, which is how filterframe is meant to arrive on a node.

## What a confirmation means

This is the most misread part of the system, so it is stated plainly.

**BGP has no application-layer acknowledgement.** There is no message a peer
sends to say "I received and accepted your UPDATE". No implementation can report
one, so every confirmation is evidence of something weaker.

The backend reports how strong its evidence is, and the divert quorum is built
on that:

| Fidelity | Means | Which backend |
|---|---|---|
| `Synthetic` | Nothing was established | mock (`observe` mode) |
| `PolicyEligible` | The path is best for this peer and passes its export policy | gobgp |
| `Written` | The bytes left our socket and the session stayed up | embedded (not implemented) |
| `Flushed` | …and the peer's kernel acknowledged them | embedded (not implemented) |

**On the gobgp backend, a quorum of 2-of-3 means "two reflectors would send
this", not "two reflectors received it."** GoBGP derives its adjacency-out on
demand and has no record of transmission to consult. That is the honest ceiling,
and it is why the settle dwell after a quorum exists: the quorum establishes
eligibility, and the dwell covers the propagation it says nothing about.

Even `Flushed` does not prove the peer's BGP process *acted* on the update. It
proves its TCP stack received the bytes.

## What happens when filterframe dies

**gobgp**: nothing changes on the wire. GoBGP holds every announcement and
withdrawal exactly as they were. A restarted filterframe re-asserts desired state
idempotently. This is the main reason it is the default — the moment a
half-completed divert is most fragile is precisely when a process is dying.

**embedded**: every session drops with the process. Announcements vanish, which
for RTBH is the safe direction (a dead filterframe un-blackholes a victim) but
for a divert means the signal route ages out and transit returns — also safe, by
the design in [edge-policy](edge-policy.md), but only because the edge owns the
prefix.

That asymmetry is the single most surprising thing about the two backends, which
is why it is here rather than in a docstring.

## The origin community

In `gobgp` mode the sidecar outlives filterframe, so a restarted daemon finds
paths already in the RIB and has to decide which are its own.

`bgp origin-community` is attached to everything filterframe originates. Paths
carrying it are ours — adopt or withdraw them. Paths without it belong to
somebody else and are **never touched**, whatever the desired state says.

Set it. Without it, filterframe cannot distinguish its own crash orphans from
another controller's work, and the conservative behaviour it falls back to is to
leave everything alone.

## On the embedded backend

It is not implemented, and shipping it prematurely would be worse than not
having it.

The research behind the decision: `netgauze-bgp-speaker` 0.13.0 has no public
route-origination path — `PeerHandle`'s send channel is private, and the workable
route is driving `Peer` directly through a six-parameter generic whose
cancel-safety is undocumented. That crate had 24 downloads on that version and
26% documentation coverage.

Being the first production user of a Rust BGP originator, inside a DDoS
mitigation path, is a bad place to be first. If you need a pure-Rust speaker, the
better move is `rustybgp`, which implements GoBGP's gRPC API deliberately — so
it is a configuration change here, not a rewrite.
