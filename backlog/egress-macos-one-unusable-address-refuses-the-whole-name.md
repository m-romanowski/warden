---
title: on macOS a name can be refused although one of its addresses is reachable
area: egress
kind: question
target: later
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

Before the proxy connects on macOS it asks the kernel which source address it would use, by connecting a UDP channel to each
resolved address. An address for which the JDK fails with `NoRouteToHostException` or with the text `Network is unreachable` is
dropped, and the name goes on with the others. Every other failure refuses the whole name (read in `SystemUdpSourceProbe`).

A Mac whose IPv6 default route leads into a tunnel without a global address, as some VPN clients set up against leaks, can answer
with another error, `Can't assign requested address` for example. Then every name with an IPv4 and an IPv6 address is refused,
and the payload has hardly any network while the browser beside it works. This is inferred from the code. Nobody measured it and
nobody reported it. The diagnostics would show `udp-source-probe-failed`.

## Where

- `SystemUdpSourceProbe.localAddressAfterConnect`, `OwnAddressCheck.sourceDropReason`
- `OwnAddressCheckTest`, `OwnAddressDualStackTest`
- [network-egress.md](../docs/network-egress.md#resolve-once-validate-then-connect), "The source the kernel picks, macOS"

## Task

1. In the macOS guest, make the state: an IPv6 default route into a `utun` or `feth` interface that carries no global address.
   Read `route -n get -inet6 <address>` and what `DatagramChannel.connect` of the JDK throws, class and text.
2. If it is another failure than the two known ones, and a TCP connect to the same address fails too, map exactly that failure
   to a drop with the reason `no-route`.
3. Do not drop on every failure. A failure whose meaning is unknown has to refuse, because the probe also finds the machine's
   own addresses.

## Done when

- A row in the macOS guest reaches a name through its IPv4 address in that state, or this file is deleted because the state
  gives one of the two known failures. In both cases the page says which failure was measured.
