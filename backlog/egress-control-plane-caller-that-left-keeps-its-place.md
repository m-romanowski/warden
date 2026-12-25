---
title: on Linux a control-plane caller that has gone away still takes the place of the next one
area: egress
kind: gap
target: later
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

On Linux a session has a small number of connections to the payload's control plane, 4 by default. Callers beyond it wait
in a queue. A caller that closes its socket while it waits keeps its place until its own wait ends, 10 seconds by default,
or until a connection comes free and is paired with it. A caller behind it can run out of its own wait and is closed
without a byte. *Read* in the code.

What happens after the pairing is stated in
[limits.md](../docs/limits.md#a-bridged-control-plane-holds-a-bounded-number-of-callers-at-a-time): the connection frees
when the payload ends its side, not when the caller leaves. The part in the queue is not stated.

## Where

`ControlPlaneRelay.relay` and `awaitPairing`, `ControlPlanePairings.run`, which takes the callers one after the other,
`ControlPlanePairing`.

## Task

1. While a caller waits, find out whether it left. Its first bytes may already lie in the socket, so a read has to keep them
   for the exchange. A half close is not a leave: a client may send its request, close its sending side and wait for the
   answer.
2. Take a caller that is gone out of the queue at once.
3. If it cannot be told apart from a half close without a write, state the queue in the limits page.

## Done when

A row with one connection taken, a second caller that resets and a third behind it: the third one is served as soon as the
connection frees and within its own wait. Or limits.md states the queue and why a caller that left cannot be told apart.
