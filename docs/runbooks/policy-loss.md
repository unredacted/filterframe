# The policy source is unreachable

## Contents

- [What is happening](#what-is-happening)
- [Why filterframe holds](#why-filterframe-holds)
- [What you will see](#what-you-will-see)
- [What to do](#what-to-do)
- [The one thing that still releases](#the-one-thing-that-still-releases)

## What is happening

filterframe cannot read the active mitigation list. It is holding every
engagement it already had and withdrawing nothing.

This is the design working, not failing.

## Why filterframe holds

"The policy engine is down" and "no mitigations are active" produce the same
thing over HTTP: an empty answer. A client that acts on the second when the
first is true withdraws protection during exactly the kind of event that takes a
policy engine offline.

So filterframe treats a failed poll as *no information*, never as *no attacks*.
This is enforced structurally rather than by discipline: the view of the world
is either fresh or stale, and the stale variant carries no mitigation list at
all. There is nothing to iterate, so there is no expression anywhere in the
daemon that computes a withdrawal from a failed poll.

**There is no age at which "I cannot reach my policy engine" becomes "there is
no attack."** filterframe has no give-up timer, and adding one would be a bug.

## What you will see

In the log, once per tick at WARN:

```
policy source is stale; holding every engagement and releasing nothing
except what its own ceiling has expired
  reason=unreachable: error sending request ...  holding=2
```

In `filterframe status`, an ATTENTION line naming the reason.

In metrics, `filterframe_policy_stale_seconds` climbing. **This is the series to
alert on.** It is the only thing that distinguishes "quiet because nothing is
happening" from "quiet because we cannot see anything" — every other metric
looks identical in both cases.

## What to do

Read the reason; each means something different.

| Reason | What it means |
|---|---|
| `unreachable` | Network, DNS, or the engine is down. Check the engine first. |
| `unauthorized` | The token, **or** the engine is running in credentials auth mode, which rejects bearer tokens outright before checking them. The message says so. |
| `rate limited` | The engine's bucket is shared with its dashboard and every detector. Something else is hammering it. filterframe is already backing off. |
| `malformed response` | Something other than the engine answered — a proxy error page, usually. The message says when it looks like HTML. |
| `pagination` | The engine returned an inconsistent page set. filterframe refused to treat a truncated list as a complete one. |
| `empty result not yet confirmed` | Not an error. The list went from non-empty to empty and is being confirmed over three polls before it is believed. |

Nothing needs doing to filterframe. When the engine returns, the next successful
poll converges normally and re-announces nothing that is already held.

## The one thing that still releases

A module's own ceiling. `max-lifetime` in the `rtbh` module measures how long an
engagement has stood *unconfirmed*, and it keeps running while the policy source
is unreachable — otherwise an engine that never came back would leave an address
dark forever.

It is bounded, operator-configured, and deliberately the only exception. Absence
of demand never releases anything on this path; only the expiry of a clock you
set.

If you need engagements to outlive a long outage, raise `max-lifetime`. If you
need them gone, use `filterframe drain` — explicit, never implicit.
