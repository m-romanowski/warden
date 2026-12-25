---
title: a JVM payload reaches no host on macOS unless it is told to prefer IPv4
area: macos
kind: limit
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

On macOS a Java program in the sandbox gets `SocketException: Operation not permitted` when it connects to warden's
proxy, for every host and whatever the rules allow. So Gradle, Maven and every other JVM tool has no network there.
Measured on macOS 26 and held by `DefaultStackJvmProxyRouteTest.defaultStackJvmIsRefusedItsConnectToWardensProxyOnMacOs`, which also
finds the kernel's refusal of `network-outbound` to the proxy's port. With
`JAVA_TOOL_OPTIONS=-Djava.net.preferIPv4Stack=true` the same program works. On Linux it works without. The program of the
row reads `HTTPS_PROXY` itself. The JDK does not, so a tool needs `https.proxyHost` and `https.proxyPort` as well.

The likely cause, not proved: such a JVM opens an IPv6 socket and connects to `127.0.0.1` as the mapped address
`::ffff:127.0.0.1`. The profile allows `(remote tcp "localhost:<port>")` alone, and that filter does not cover the mapped form.

## Where

- `SeatbeltProfileGenerator.networkClauses`, `ProxyPortHold`, `SandboxProxyEnvironment.proxyUrl`
- [limits.md](../docs/limits.md#a-jvm-on-its-default-dual-stack-has-no-network-on-macos),
  [macos-seatbelt.md](../docs/macos-seatbelt.md#network-clauses)

## Task

Measure these in the macOS guest, and take the first that holds:

1. A proxy URL with `[::1]`. The profile already admits `::1` at the proxy's port, and warden listens there when the
   launching JVM prefers IPv6. Try whether a JVM payload with default settings reaches it, and whether curl, git, node, Go
   and Python still do. If all do, the proxy could listen on both loopback addresses. It holds the port on the
   second one without listening today, so count what that adds to the budget of a session.
2. A second clause for the mapped address, if the profile language can spell one. `*` or `localhost` are the only hosts the
   filter took so far.
3. If neither works, tell the caller. A line in the diagnostics when the command is a `java` launcher and the environment lacks
   the option costs little. Setting `JAVA_TOOL_OPTIONS` for the caller is worse: every JVM then prints a line about it to its
   error output, and the caller may have a value of his own there.

What has to stay: no address but the proxy's is reachable at that port, and every other address keeps being held.

## Done when

- `defaultStackJvmIsRefusedItsConnectToWardensProxyOnMacOs` is replaced by its opposite and the limit leaves `docs/limits.md`, or
  `macos-seatbelt.md` says what was measured for each way, and a row holds the line of step 3.
