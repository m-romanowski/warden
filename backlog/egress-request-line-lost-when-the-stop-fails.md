---
title: a request loses its diagnostics line when the proxy cannot be stopped in time
area: egress
kind: bug
target: later
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

Each request to the sandbox proxy gives one line for the diagnostics consumer. When the stop of the proxy takes longer
than its bound while a write of an answer is still open, its head for example, the line of that request is not written by the
close. The proxy reports the failed stop itself, so the user knows that something went wrong, but not which request it was.
Read in the code, never met.

## Where

`SandboxProxyServer.stopServing` calls `endEveryUnsettled` behind `stopServer`, also when that threw.
`ClientExchange.ended` then calls `settle`, which returns as long as `sending` is above 0. Only the callback of that write can
settle it later. The stop goes on on its own thread behind the bound, so that can come after the close returned, or never.

## Task

1. A row in `SandboxProxyServerTest`: the stop of a server outlasts its bound while the head of a 502 is being
   written. It expects the line of the request and is red today.
2. Let the end behind the stop settle the exchange whatever is still being sent. The line says that the answer was not
   written whole, with the words that [network-egress.md](../docs/network-egress.md) has for it.
3. A callback that comes later must not write a second line. `settled` already holds that.

## Done when

The new row is green, and each request in it has exactly one line.
