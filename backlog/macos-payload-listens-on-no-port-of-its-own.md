---
title: on macOS a payload cannot listen on a loopback port of its own and connect to it
area: macos
kind: limit
target: next
breaking: no
size: L
needs: [macos-what-build-tools-need-on-loopback]
checked: v5.0.0
---

## Fact

A macOS payload may bind one TCP port, the one of the `controlPlaneHint`, and none without a hint. It may connect to
one, the proxy's. So a program that starts a server for itself fails: `bind` to port 0 is refused, and a server on the
hinted port cannot be reached by the payload that started it. Command-line tools that start a child server and talk to
it, development servers with a test client and test suites that open a local socket all do this. On Linux they work,
because a session has a loopback interface of its own.

Measured on macOS 26, December 2026, with a coding agent that starts its own server on port 0. The clauses are unchanged
since. [limits.md](../docs/limits.md#what-the-sandbox-does-not-hold) states the limit. A Unix socket in `WARDEN_SOCKET_DIR`
works for a program that can use one.

## Where

`SeatbeltProfileGenerator.networkClauses`, `MacOsPortKeeper`, `SandboxControlPlaneBindGuard`, "Network clauses" in
`macos-seatbelt.md`, and the row
`OsSandboxedProcessLauncherProxyRouteTest.refusesaDirectConnectionToAnotherLoopbackPortOrAnAddressOfThisMachineOffLoopback`.

## Task

1. Take what the programs need from the task before: port 0 or a fixed port, one or several, IPv4 or IPv6, UDP. Known so far
   for Gradle: a UDP socket bound to port 0 on every address, and TCP listeners on port 0, in the build for its compiler
   process and in the daemon for the client that started it. Who connects is read from stack traces, not seen.
2. Design it with this condition: the payload reaches only listeners of its own session, for the whole life of the
   session, also after its listener ended and another program took the port. Seatbelt names ports and not their owners.
3. Measure the design in the macOS guest against a program outside that takes the port at the worst moment. **The maintainer
   accepts the design before it is built.**

## Done when

A row on macOS lets a payload serve on its own loopback port and read the answer, and another one shows that a listener
of a second session and one of a program outside stay out of reach under the same port number. Then the
sentence in `limits.md` goes. If no design holds, this file is deleted and the sentence stays.

## Rejected

- **Allow the payload to connect to the hinted port.** It is safe only as long as the payload surely owns the listener
  there, and nothing holds that for a whole session.
- **Allow every loopback port.** It opens every local service of the user.

Of the shapes that were tried, only a relay for each session that warden holds kept "own listener only" to the end of
the session.
