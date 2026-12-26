---
title: on Linux any process of a session can take a caller of the control plane through warden's own socket
area: linux
kind: gap
target: 5.1
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

The profile of the payload grants `rw` on `control.sock` in the bridge directory. The relay on the host gives a caller the
next connection it accepted there and does not ask who made it. So a command that an agent runs can connect to that socket,
receive a request that was meant for the agent, a password in it too, and answer it. It can also keep silent connections
open until no caller is served. [limits.md](../docs/limits.md#a-bridged-control-plane-holds-a-bounded-number-of-callers-at-a-time)
states that a payload can connect there.

*Held* by `OsSandboxedProcessLauncherLinuxControlPlaneRelayTest.payloadReachesTheControlSocketDirectly`. *Read*: only the
bridge script and its socats need the socket, and they run under other profiles than the payload. No page says why the
payload has the grant. macOS has no such socket.

## Where

- `AppArmorProfileGenerator.appendReservedClauses` and `requireNoDenyOverReservedPaths`, `BwrapSessionPaths.all`
- `BwrapNetworkBridgeScript`, `ControlPlanePairings`
- "warden's own control plane" in [linux-apparmor.md](../docs/linux-apparmor.md)
- `AppArmorProfileGeneratorTest.grantsWardensOwnReservedFilesWithoutOutrankingAnythingTheCallerWrote`

## Task

1. Leave the two clauses for `control.sock` out of the payload's profile and run the control-plane rows in the Linux guest.
   If a launch needs one of them, write down what for and stop here.
2. A caller's own allow, `/tmp/**` with `WRITE` for example, would grant the socket again. Refuse it in the payload's
   profile alone, so that the plumbing keeps its connect. A deny or an exception of the caller over the socket stays refused.
3. Five rows of `OsSandboxedProcessLauncherLinuxControlPlaneRelayTest` use the socket from inside to test the relay. Move
   what they hold to rows that connect from outside. The bounds of the relay stay.
4. The proxy's socket keeps its grant, a payload needs it.

## Done when

A row on Linux shows that a child gets `EACCES` at `control.sock`, with and without a broad allow of the caller, while a
caller outside is answered by the server of the parent. `limits.md` no longer says that a payload can connect to the control
socket or answer in its parent's place. Or the clause stays, and `linux-apparmor.md` says what needs it.

## Rejected

Refusing the payload the TCP port it serves. A child has the parent's files and signals all the same, and local servers
that a program starts for its own children would stop working.
