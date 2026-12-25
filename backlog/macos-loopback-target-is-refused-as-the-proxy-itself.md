---
title: on macOS a request to another port of 127.0.0.1 is refused with the words "the target is the sandbox proxy itself"
area: macos
kind: bug
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

On macOS a payload asks for `http://127.0.0.1:11435/`, where a service of the user listens, and a rule allows that host
and port. The proxy refuses with 403 and the line `refused=403 the target is the sandbox proxy itself`. That is not the
proxy's port. The refusal is right, since warden connects to no loopback address, and the reason is wrong. It sends the
user to look for a wrong proxy setting. On Linux the same request is decided and then refused with
`refused=private-or-local-address 127.0.0.1`, which says what is the case. Measured on macOS 26, December 2026, and the
code is the same.

## Where

- `ProxyOwnAddress.namesTheListener`: on the TCP listener it is enough that the port is one of the proxy's or that the
  host is the local address of the connection.
- `network-egress.md`, the paragraph on a request that names the proxy itself
- `SandboxProxyServerTest.refusesRequestNamingTheProxyItselfBeforeAnyDecisionOrAsk`, whose cases with another port state
  the present words

## Task

1. Where the host is the local address and the port is none of the proxy's, write the words for a private or local
   address. Refuse it before any decision or ask as today, so that nobody is asked about a target that is never
   connected.
2. Leave the match on the port alone as it is. It stops a page of the host that gives a name a loopback address.
3. Answer a tunnel in the same way as a request, both go through this class.

## Done when

The cases of the row with another port expect the new words for a request and for a tunnel, the ones with the proxy's
port expect the old words, and the page says which is written when.
