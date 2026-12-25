---
title: it is not known which build and test tools run in a macOS session, and what the others need on loopback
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
operations are refused, UDP too. Tools that talk to their own child processes over loopback should fail there. An embedding
application reads in Gradle's source, 9.2 to 9.6.1, that its first socket is UDP on loopback, opened at each start, with
no setting that avoids it. *Reported*, no row and no run of ours has a real Gradle, Maven or vitest in a macOS session.
On Linux a session has a loopback interface of its own, and these tools should work.

Whoever runs an agent on a Java project on a Mac meets this at the first build.

## Where

`SeatbeltProfileGenerator.networkClauses`, "Network clauses" in [macos-seatbelt.md](../docs/macos-seatbelt.md),
`scripts/provision-macos-test-payloads.sh`, and the limit in [limits.md](../docs/limits.md#what-the-sandbox-does-not-hold).

## Task

1. Run each of these through a real launch in the macOS guest, with a control outside, and the same on Linux:
   - Gradle: `help`, a Java build, tests in worker processes, with and without the daemon, one worker and several,
     included builds, the configuration cache
   - Maven: `test-compile`, `test`, `verify` with Failsafe, mvnd
   - tests with a local server: Spring Boot on a random port, WireMock, Jetty or Netty on port 0, a client to `127.0.0.1`,
     `localhost` and `::1`, a WebSocket
   - JavaScript: vitest and jest with workers, Vite with a client, a browser driver, a TypeScript server
   - pytest with a local server, `go test` with httptest, `cargo test` with a listener, a debugger port, RMI, a scanner
     that starts its own node process, and Unix sockets as a comparison
   - Testcontainers, which is expected to fail, for the sentence alone
2. Write down for each the first refused operation, and whether a setting of the tool avoids it.
3. Try the smallest rules one by one, first the bind of a UDP socket on loopback without sending and receiving. Say for
   each which tools it lets through and what else a payload gets by it.
4. Provision the tools at pinned versions with their dependencies, so that no run needs a rule for a repository.

## Done when

A page holds the table of tools, results and the settings that help, and limits.md names the tools that do not run.
`macos-payload-listens-on-no-port-of-its-own` says which needs its design has to meet, or a rule of step 3 is enough and has
its row on macOS.
