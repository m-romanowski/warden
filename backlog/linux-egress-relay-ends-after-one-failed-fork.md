---
title: on Linux a session loses all egress for good when the relay cannot fork once
area: linux
kind: bug
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

Inside a Linux session one `socat TCP-LISTEN:18080,bind=127.0.0.1,fork` carries every connection of the payload to the
proxy's socket. Its first fork that fails with `EAGAIN` ends it, and nothing starts it again. Until the session closes,
each request of the payload is then refused at connect, and no diagnostics line says why. Measured on Ubuntu 26.04,
December 2026, with socat alone. That the bridge script starts the relay once and never looks at it again is read in the
code.

`fork` fails when the user is at his process limit. That limit counts his own programs and every session together, and
warden sets no limit for one session. So a build that starts many processes, or another program of the user, can cost a
session its network. It fails closed.

## Where

- `BwrapNetworkBridgeScript.egressBridge` and `generate`. The control-plane relays beside it run in a `while` loop,
  which brings back a `socat` that ended and not a loop whose own shell cannot fork.
- `network-egress.md`, the parts on the bridge.

## Task

1. Reproduce it in the Linux guest through a real launch: a low process limit for a user of its own, a payload that
   fills it, then lets go and asks the proxy again.
2. Replace the relay by one that goes on after a failed `fork` or needs none. The loop of the control-plane relays is
   not enough: while the limit is reached its shell cannot fork either and ends, as `network-egress.md` says of them.
   A relay that is started again needs `reuseaddr`, or it cannot bind while old connections wait out their end.
3. Keep as it is: the relay's standard streams on `/dev/null`, `-t` at the proxy's idle timeout, that the plumbing
   runs without the descriptors 3 and 4, and that it is not in the payload's process group in an EMBEDDED launch.

A limit of processes for each session is a separate matter and not part of this.

## Done when

A kernel row lets the relay's fork fail once, frees the process limit and gets an answer through the proxy in the same
session. It is red on the present script.
