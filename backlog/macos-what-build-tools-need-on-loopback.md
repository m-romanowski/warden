---
title: Gradle does not run in a macOS session, and it is not known which other tools with local sockets fail there
area: macos
kind: question
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

A macOS payload may bind one TCP port, that of the `controlPlaneHint`, and connect to the proxy's. All other network
operations are refused, UDP too. On Linux a session has a loopback interface of its own.

Measured in December 2026 with warden 5.0.0 and JDK 25: real launches of small projects, offline, `java.io.tmpdir` in a
granted directory, each command outside first. Every control ran. For downloads see `macos-jvm-payload-needs-ipv4-option`.

| Tool | macOS 26.6 | Ubuntu 26.04 |
|---|---|---|
| Gradle 9.8.2: `help`, a Java build, several workers, an included build, tests with one worker and two, with and without the daemon, the configuration cache | none runs | all run |
| Maven 3.10.0: `test-compile`, `test` with one fork, two and none, `verify` with Failsafe 3.7.0 | all run | all run |
| Maven with Surefire 3.7.0 over TCP (`SurefireForkNodeFactory`) | does not run | runs |

- **Gradle stops at the bind of a UDP socket**, port 0 on every address, in `DefaultFileLockCommunicator`, in all twelve cases,
  `help` with `preferIPv4Stack` too. *Reported* from the source of 9.2 to 9.6.1: the same, and no setting that avoids it.

## Where

`SeatbeltProfileGenerator.networkClauses`, "Network clauses" in [macos-seatbelt.md](../docs/macos-seatbelt.md),
`scripts/provision-macos-test-payloads.sh`, and the limit in [limits.md](../docs/limits.md#what-the-sandbox-does-not-hold).

## Task

1. Run each of these through a real launch in the macOS guest, with a control outside, and the same on Linux:
   - mvnd
   - tests with a local server: Spring Boot on a random port, WireMock, Jetty or Netty on port 0, a client to `127.0.0.1`,
     `localhost` and `::1`, a WebSocket
   - JavaScript: vitest and jest with workers, Vite with a client, a browser driver, a TypeScript server
   - pytest with a local server, `go test` with httptest, `cargo test` with a listener, a debugger port, RMI, a scanner
     that starts its own node process, and Unix sockets as a comparison
   - Testcontainers, which is expected to fail, for the sentence alone
2. Write down for each the first refused operation, and whether a setting of the tool avoids it.
3. Where a tool fails at a bind alone, try one more rule: `(allow network-bind (local tcp "localhost:*"))`, and for UDP one
   that also sends and receives. Neither was measured. Say which tools it lets through and what else a payload gets by it.
4. Provision the tools at pinned versions with their dependencies, so that no run needs a rule for a repository.

## Done when

A page holds the table of tools, results and the settings that help, and limits.md names the tools that do not run.
`macos-payload-listens-on-no-port-of-its-own` says what its design has to meet, or a rule of step 3 is enough and has its row.

## Rejected

**A rule for the UDP bind alone**, `(allow network-bind (local udp "localhost:*"))` or with `*:*`. Of Gradle only `help` runs,
with an error because receiving stays refused. A build and the test case ended at `compileJava` and the daemon at its start,
at a TCP bind on port 0 in `TcpIncomingConnector`. What test workers need was not seen. `localhost:*` refused a JVM the bind
to 127.0.0.1 and allowed the one to every address. With `*:*` a payload also took a UDP port that a program outside held.
