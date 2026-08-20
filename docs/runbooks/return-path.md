# The return path

## Contents

- [Why it gates diversion](#why-it-gates-diversion)
- [The check, and the bug it avoids](#the-check-and-the-bug-it-avoids)
- [Hysteresis](#hysteresis)
- [When it dies mid-divert](#when-it-dies-mid-divert)
- [Building the tunnel](#building-the-tunnel)

## Why it gates diversion

Scrubbed traffic comes back over a tunnel. If that tunnel is not carrying, the
diversion is not a mitigation — it is a hole you built by hand, and a worse one
than the attack, because it affects the whole prefix rather than one address.

So `scrub-divert` refuses to engage while the return path is not usable, and the
mitigation falls through to the fast tier instead. **"We cannot divert" never
means "we do nothing."**

## The check, and the bug it avoids

filterframe reads `IFF_UP` from `/sys/class/net/<iface>/flags`. It does **not**
read `operstate`.

GRE tunnels have no carrier, so the kernel never sets an RFC 2863 operational
state for them and reports `unknown` forever. The kernel's own documentation
defines `unknown` as meaning the interface must be considered usable. A gate
written the obvious way — `operstate == "up"` — refuses to divert on a perfectly
healthy tunnel, in production, only during an attack, which is the worst possible
time to discover it.

`operstate` is still consulted, but only a value that actively contradicts the
admin flag (`down`, `lowerlayerdown`) counts as a failure.

Related: **Linux has no GRE keepalives.** A tunnel whose far end has vanished
stays `UP` forever, so the admin flag alone establishes very little. Treat it as
necessary, not sufficient.

## Hysteresis

Three consecutive failures to declare it down; five consecutive successes to
trust it again. Asymmetric on purpose: a flapping tunnel that is trusted quickly
produces a divert loop, and every cycle is real BGP churn at every peer involved.

The signal is three-valued, and the distinction matters:

| State | New diversions | Existing diversion |
|---|---|---|
| `Up` | allowed | untouched |
| `Blocked` (degraded, or unreadable) | **blocked** | **untouched** |
| `Down` (confirmed) | blocked | **emergency return** |

An unreadable sysfs file blocks engaging and nothing more. It is a bad reason to
move a customer's prefix across the Internet.

## When it dies mid-divert

This is the most urgent condition in the daemon. Clean traffic is being sent into
a tunnel that goes nowhere.

filterframe drops the divert signal immediately, restoring transit. Traffic comes
back dirty, which is worse than scrubbed and enormously better than gone. The
probe runs on its own cadence rather than the reconcile tick, because waiting out
a tick to notice is a second too long.

The prefix then sits blocked until the return path has been up for long enough to
be trusted again.

## Building the tunnel

filterframe does not create it. `filterframe tunnel-render` emits the
systemd-networkd units with the arithmetic and the traps handled:

```bash
filterframe tunnel-render gre-scrub0 \
  --local <your endpoint> --remote <provider endpoint> \
  --key <provider key> --address <your side of the /30>
```

Three things it gets right that are easy to get wrong by hand:

- **MTU.** 1476 for plain GRE over IPv4, and every option comes off that — a key
  costs four more bytes. Enabling one without lowering the MTU gives intermittent
  large-packet loss that looks exactly like congestion.
- **`rp_filter`.** A scrubbing return path is asymmetric by construction, so
  strict reverse-path filtering drops it. The kernel takes
  `max(all, <iface>)`, so setting it on the tunnel alone does nothing while
  `net.ipv4.conf.all.rp_filter` is 1.
- **MSS clamping.** Mandatory, not optional. PMTUD depends on ICMP surviving, and
  ICMP is what gets dropped during an attack.

One hazard only filterframe can check: **the provider's tunnel endpoint must not
be inside any prefix you divert.** If it is, the outer packets get routed into
the tunnel — an instant loop and a total outage.
