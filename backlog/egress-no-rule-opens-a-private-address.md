---
title: no rule lets a payload reach a service on this machine or in the private network
area: egress
kind: gap
target: later
breaking: no
size: L
needs: []
checked: v5.0.0
---

## Fact

The proxy refuses every target that resolves to a loopback, private, link-local or carrier address, to an address this machine holds
and to one in the prefix of a global address it holds. No rule lifts that, also not one that names the address (read, and
held by `theStartedProxyRefusesAnAllowedHostThatResolvesToLoopback` and `refusesAnOnLinkNeighbourInsideaGlobalPrefixOfThisMachine`).
So a payload has no direct way to a model server on `localhost`, a package mirror in the company network or a neighbour in the
subnet of a cloud machine. The refusal is on purpose, it keeps a payload from the services that trust the local network.

What a caller has today is a [brokered upstream](../docs/network-egress.md#a-brokered-upstream): a hook outside the sandbox answers
plain http for a sentinel host and can itself talk to such a service. That covers one http service with known routes. It
does not cover TLS end to end, a protocol other than http, or a client that insists on the real name.

## Where

`NetworkRule` and `SandboxLaunchRequestBuilder` in warden-api. `SandboxDnsResolution.isPrivateOrLocal`, `OwnAddressCheck`,
`AddressRules` and `AddressRuleResolver` in warden-core. The reasons stand in
[network-egress.md](../docs/network-egress.md#resolve-once-validate-then-connect).

## Task

1. Find out first who needs it and whether the brokered upstream is enough. If it is, document that recipe and stop.
2. Design a type of its own, not a new meaning of `allowNetwork`. It names one address literal or one prefix with a port and
   lifts only the refusal of that address. Points the design has to settle:
   - never by host name and never by `*`. It is compared with the resolved address, so a DNS answer cannot widen it
   - the default is none, and a use is logged with a word of its own
   - whether loopback is allowed at all. It opens a service of the host to the payload, and services on loopback often ask for
     no login
   - how it meets a `DENY` over the same address, and the check of the proxy's own port, which has to stay refused

   The maintainer decides the last two. We recommend no loopback, and that a `DENY` wins.
3. Have the design attacked by somebody else before any code, on both systems.

## Done when

- Rows on both kernels: the named address and port are reached, the next port and the next address are not, a name that
  resolves there is reached only under the exception, and the proxy's own port stays refused.
- `docs/limits.md` states what a caller gives away with it.
- Or network-egress.md has the recipe with the brokered upstream, and nothing else changes.
