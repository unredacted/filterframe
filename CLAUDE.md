# filterframe — working notes

Keep this file tight: skim it first, then dive in.

## Project overview

A DDoS mitigation control plane. filterframe polls a policy engine for active mitigations and
executes them as BGP announcements — a host route with a blackhole community for the fast tier, a
scrubbing-provider diversion for the slow one. It never detects an attack, never forwards a packet,
and never configures an interface.

Sibling projects, same conventions: **packetframe** (XDP data plane) and **prefixd** (policy engine).

## Repo layout

- `crates/common/` — config grammar, shared types, trait definitions. No async runtime, no I/O.
- `crates/cli/` — the `filterframe` binary: CLI, daemon loop, signals, metrics, the reconciler.
- `conf/example.conf` — the annotated reference config. It is a primary document, not a sample.
- `docs/runbooks/` — operator-facing procedures, one per subsystem.

Tier modules depend only on `crates/common`, never on each other. The CLI is the only crate that
knows all of them.

## Build and test

`make help` lists everything. `make lint` is what CI gates on.

## License

GPL-3.0-or-later. Every source file inherits it; do not add per-file headers.

## Platform constraints

Linux is the deployment target. Development on macOS must work, so anything touching netlink, sysfs,
or signals sits behind `#[cfg(target_os = "linux")]` and the test suite passes on both.

## Toolchain

`rust-toolchain.toml` pins the exact stable. `rust-version` in `Cargo.toml` is deliberately lower —
it is the MSRV contributors are held to, not what CI builds with.

## Error handling

Scoped `thiserror` enums at each boundary. A variant exists to drive a decision — an exit code, a
refusal, a retry-or-not — never merely to carry a string. Internal helpers may return
`Result<T, String>`. **Do not add `anyhow`.**

Validate at system boundaries: config parse, HTTP responses, sysfs reads, gRPC replies. Trust
framework guarantees inside. No fallbacks for conditions that cannot occur.

## The invariant

**filterframe only ever *adds* BGP objects. It never withdraws a route that is carrying traffic.**
Its own death must degrade toward normal routing, never toward an outage. If a change appears to
require withdrawing something load-bearing, the design is wrong, not the invariant.

## Clippy policy

`-D warnings` in CI. A targeted `#[allow(...)]` needs a comment saying why the thing stays.

## Comments

Every file opens with a `//!` docstring: one sentence of what, then why. Every magic number is a
named `const` with a docstring arguing the value. Record rejected alternatives and the incident that
motivated a choice, with dates.

## PR workflow

One branch per slice, named `type/kebab-summary`. Conventional Commits with a scope, and a subject
that states the conclusion after an em dash. CI green before review.

## What not to change casually

- The additive-only invariant above.
- `Instant` for every damping timer; wall clock only for facts derived from another system's
  timestamps, or for a value written down for a human to read later. Nothing enforces this
  mechanically — it is a review rule, so check it by hand. (A `clippy.toml` with
  `disallowed-methods` for `SystemTime::now` would do it, at the cost of a justified `#[allow]` at
  each of the half-dozen legitimate uses. Worth doing; not done.)
- Metric names, which are an operator-facing contract — append-only once shipped.
- The `.deb` and systemd unit's empty capability set. filterframe needs no privilege; that emptiness
  is what makes the invariant enforceable rather than merely intended.
