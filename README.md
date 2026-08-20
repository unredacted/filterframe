# filterframe

**DDoS mitigation control plane for Linux.** filterframe takes mitigation decisions from a policy
engine and carries them out as BGP announcements — blackholing a host upstream, or diverting a prefix
to a scrubbing provider and bringing it back. It runs on any Linux box that can hold BGP sessions and
is agnostic about which router or provider is on the other end.

GPL-3.0-or-later. Single static binary, no runtime dependencies, systemd unit and `.deb` provided.

> **Status: early development.** The workspace skeleton is in place; the mitigation tiers are not yet
> implemented. Not ready for production use.

## What it does

filterframe never detects an attack, never forwards a packet, and never configures an interface. It
polls a policy engine for the set of currently active mitigations, works out which prefixes should be
under which mitigation, compares that against what is actually announced, and converges the
difference.

Two tiers ship, selected per mitigation by an operator-defined rule table:

**RTBH** — announce a host route to transit carrying a blackhole community, so the attack is dropped
upstream before it reaches your edge. Seconds to take effect. Sacrifices the victim address, which is
the right trade for short, sharp attacks and the only option that works when your own pipe is already
saturated.

**Scrubber diversion** — announce the covering prefix to a scrubbing provider, confirm it reached a
quorum of their route reflectors, then have your edge stop advertising it to transit. Clean traffic
returns over a tunnel. Tens of seconds, and reserved for attacks that are both large and persistent.

## The design rule

**filterframe only ever *adds* BGP objects. It never withdraws a route that is carrying traffic.**

This is why it does not originate your protected prefixes. Your edge keeps announcing those
unconditionally; filterframe announces a separate *signal* route, and your edge's export policy
suppresses the protected prefix while that signal is present. If filterframe crashes, is killed, or
is simply stopped, the signal ages out and normal routing returns on its own.

The daemon's contract is therefore router-agnostic: announce a signal, and the upstream policy does
the rest. FRR implements it with conditional advertisement, Junos with a policy statement matching the
community, IOS-XR with RPL.

A consequence worth stating plainly, because it looks like a bug otherwise: filterframe and its policy
engine have **deliberately opposite failure biases**. A policy engine should fail open, so a dead one
stops mitigating. filterframe holds, because a dropped diversion is an outage. Both are correct, and
they compose because the policy engine announces nothing itself.

## Safety properties

- **An unreachable policy engine never causes a teardown.** This is enforced in the type system, not
  by convention — the view of active mitigations is either fresh or stale, and the stale variant
  carries no list to act on.
- **Diversion is journaled before each step**, so a process killed mid-sequence resumes in the
  direction that preserves reachability. Announced to both transit and scrubber is always safe;
  announced to neither is the outage, and no reachable state leads there.
- **Damping is layered** — minimum hold, drop-out grace, cooldown, and a flap budget that holds
  rather than oscillates. Every divert cycle is real BGP churn, and the cure must not be worse.
- **Observe mode is the default.** The whole loop runs and computes decisions; nothing is announced.

## Install

No release has been cut yet. Every pull request builds an installable `.deb` as
a CI artifact, and `make deb` builds one locally.

```
sudo dpkg -i filterframe_*_amd64.deb
```

The package installs **disabled and stopped**. filterframe needs an
operator-supplied peer list and a policy-engine token before it can do anything,
so auto-starting would only produce a first-boot failure everyone learns to
ignore. Copy `/etc/filterframe/example.conf` to `filterframe.conf`, edit it, run
`filterframe preflight`, then enable the unit.

It starts in **observe mode**: the whole loop runs and every decision is
computed, and nothing is announced. Read `filterframe status` until the
decisions match what you expect before switching to `enforce`.

The unit ships with an **empty capability set**. filterframe needs no privilege
to hold BGP sessions and read sysfs, and that emptiness is what makes the
additive-only rule enforceable rather than merely intended — a daemon without
`CAP_NET_ADMIN` cannot install a route or rewrite a firewall rule however wrong
its inputs are.

## Documentation

| Runbook | Covers |
|---|---|
| [policy-loss](docs/runbooks/policy-loss.md) | What happens when the policy source is unreachable, and why holding is correct |
| [edge-policy](docs/runbooks/edge-policy.md) | How transit suppression works, per platform, and the one test that matters |
| [bgp-backends](docs/runbooks/bgp-backends.md) | What a confirmation actually proves, and what dying does to each backend |
| [return-path](docs/runbooks/return-path.md) | Why diversion is gated on the tunnel, and the `operstate` trap |

## Development

```
make help
```

`make lint` is what CI gates on: `rustfmt --check` followed by clippy with warnings denied.
