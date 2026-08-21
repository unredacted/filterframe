# Edge policy: how transit suppression actually works

## Contents

- [The mechanism](#the-mechanism)
- [Why not just withdraw the prefix](#why-not-just-withdraw-the-prefix)
- [FRR](#frr)
- [Junos](#junos)
- [IOS-XR](#ios-xr)
- [Verifying it](#verifying-it)
- [If your platform cannot do this](#if-your-platform-cannot-do-this)

## The mechanism

filterframe never announces your protected prefix, and therefore never withdraws
it. Your edge router announces it to transit unconditionally, exactly as it does
today.

To divert, filterframe announces a separate **signal route** carrying a divert
community. Your edge's export policy suppresses the protected prefix while that
signal is present.

```
        filterframe                         edge router
             │                                   │
             │ ── signal route ─────────────────▶│  export policy sees it
             │    (community DIVERT-ACTIVE)      │  → stops advertising the
             │                                   │    protected prefix to transit
```

Signal present → transit stops carrying the prefix.
Signal absent → transit carries it.

**Including when the signal is absent because filterframe died.** The route ages
out with the session and normal routing returns on its own. That is the entire
point.

## Why not just withdraw the prefix

If filterframe originated the protected prefix and withdrew it to divert, then
filterframe crashing would withdraw it too — darkening the whole block. The
daemon would be a single point of failure for the thing it exists to protect.

Additive signalling inverts that. filterframe only ever *adds* BGP objects, so
its worst failure is that it stops adding.

## FRR

```
router bgp <ASN>
 bgp conditional-advertisement timer 5
 address-family ipv4 unicast
  network <PROTECTED_PREFIX>
  neighbor <TRANSIT> advertise-map PROTECTED-PFX non-exist-map DIVERT-SIGNAL
 exit-address-family
!
ip prefix-list PROTECTED seq 5 permit <PROTECTED_PREFIX>
ip prefix-list SIGNAL    seq 5 permit <SIGNAL_PREFIX>
!
bgp community-list standard DIVERT-ACTIVE permit <YOUR_ASN>:666
!
route-map PROTECTED-PFX permit 10
 match ip address prefix-list PROTECTED
!
route-map DIVERT-SIGNAL permit 10
 match ip address prefix-list SIGNAL
 match community DIVERT-ACTIVE
```

**Reaction latency is bounded by `bgp conditional-advertisement timer`.** The
default is 60 seconds; the minimum is 5. Set it low — diversion is a
tens-of-seconds operation and a 60-second scan is most of that budget spent
waiting.

FRR has had bugs in conditional advertisement (see FRRouting/frr#14598). **Lab
verify on your exact build, including a SIGKILL test**, before depending on it.

## Junos

```
policy-statement EXPORT-TRANSIT {
    term suppress-while-diverted {
        from {
            route-filter <PROTECTED_PREFIX> exact;
            condition divert-active;
        }
        then reject;
    }
}
condition divert-active {
    if-route-exists {
        <SIGNAL_PREFIX>;
        table inet.0;
    }
}
```

## IOS-XR

Use RPL with an `if rib-has-route` condition on the signal prefix, rejecting the
protected prefix in the transit export policy when it is satisfied.

## Verifying it

This is the prerequisite filterframe **cannot check for you**, and `preflight`
says so rather than implying a clean bill of health. Verify it by hand:

1. With no signal announced, confirm the edge is advertising the protected
   prefix to transit.
2. Announce the signal route by hand, with the community. Confirm the edge stops
   advertising the protected prefix, within the conditional-advertisement timer.
3. Withdraw the signal. Confirm the prefix returns.
4. **Announce the signal, then `kill -9` whatever is announcing it.** Confirm the
   prefix returns on its own. This is the test that matters; the rest is
   plumbing.

## If your platform cannot do this

The fallback is filterframe originating the protected prefix directly and
withdrawing it, with a watchdog. That is a materially weaker posture: process
death during a divert leaves the prefix unannounced until restart.

Do not take that fallback silently. It should be a written, signed-off risk
acceptance, because it converts filterframe from a component that fails safe
into one that can cause the outage it was installed to prevent.
