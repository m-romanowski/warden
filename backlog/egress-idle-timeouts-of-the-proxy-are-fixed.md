---
title: the two idle timeouts of the proxy are fixed, and one of them ends a slow plain HTTP answer after 30 seconds
area: egress
kind: gap
target: later
breaking: no
size: M
needs: [linux-start-and-end-bounds-are-fixed]
checked: v5.0.0
---

## Fact

Two bounds of the session's proxy are constants, while most other waits of warden are in `SandboxTimeouts`:

- **Towards the client, 5 minutes** (`SandboxProxyServer.IDLE_TIMEOUT_MILLIS`), on both connectors and on a tunnel. It
  also bounds a brokered answer: a client that reads nothing for 5 minutes is cut, whatever the timeouts of the
  upstream are, and those go up to an hour. The Linux bridge gets the value as `socat -t`.
- **Towards the origin, 30 seconds.** warden sets nothing there, it is the default of Jetty's client. A plain HTTP
  origin that computes for longer before its first byte gets its request ended with 504. HTTPS goes through a tunnel
  and has the 5 minutes, so one service works over one and fails over the other. The same bound ends an upload whose
  origin stopped reading: 35 s were measured on macOS 26 and Ubuntu 26.04, December 2026.

`network-egress.md` states both values and says that no test holds them. `decisions.md` leaves the first for later.

## Where

`SandboxProxyServer`, `ProxyAssembly`, `SandboxForwardProxyHandler.configureHttpClient`,
`BwrapNetworkBridgeScript.HALF_CLOSED_SECONDS`, `SandboxTimeouts`. Pages: "The connector idle timeout stays fixed" in
`decisions.md`, `network-egress.md`, `limits.md`.

## Task

1. Add both to `SandboxTimeouts` with the present values as defaults, a lower and an upper bound and a name in each
   refusal, as the others there have it. The change of that record belongs to `linux-start-and-end-bounds-are-fixed`, put them
   into the same release.
2. Find the lower bound of the one towards the origin by a measurement: it must not cut an upload that is slow and
   still moves.
3. Say in the documentation of the other what it bounds beside a silent client: a tunnel, a kept connection, which
   lives for two of them, a client that reads slowly, a brokered upload. Name the brokered timeouts there.
4. Let the bridge follow the value.

## Done when

A caller sets each one on the request, a row for each shows the cut at the set value on both connectors and none before
it, and the pages no longer call them fixed.
