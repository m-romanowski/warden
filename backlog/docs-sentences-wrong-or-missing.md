---
title: a few sentences in the pages are wrong, outdated or missing
area: docs
kind: bug
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

Each one is small and was checked against the code.

**Wrong or outdated**

- [rule-model.md](../docs/rule-model.md): `targetPattern()` "names what was refused, always as the caller wrote it". For a reason with a
  line break, on Linux also with a brace or the word `include`, it holds the reason and not the pattern (`PolicyHalves.inert`,
  `SeatbeltProfileGenerator.requireSingleLineReason`). The javadoc of the accessor is right.
- README and the README of `warden-example-simple`: "no macOS test holds the same" about output that reaches a log file outside the root
  and every rule. `SeatbeltLogFileOutsideTheGrantsEnforcementTest.nodeStartsWhenTheLogFileLiesOutsideTheGrants` holds it.
- [linux-apparmor.md](../docs/linux-apparmor.md) speaks twice of "the supported floor" and of "the floor's own" wording, and no page says
  what the floor is. Name the system, Ubuntu 26.04.
- [network-egress.md](../docs/network-egress.md#claims-with-no-test-behind-them): the claim on the three address ranges that the JDK does
  not know. `SandboxProxyServerTest` refuses `100.64.0.1` and `fd00::1` on both paths. Left are the benchmark range `198.18.0.0/15`, one
  more value of `privateOrLocalAddresses`, and a public address as the control.

**Missing**

- **Broker, bounds against the client's own.** The answer and the gap timeout are 5 minutes by default. A client may give up at the
  same time and send the request again. Measured with OpenCode 1.19.3 on Linux, December: it closes after 300 s of silence and repeats
  up to 6 times. Say at `withAnswerTimeout`, `withBodyGapTimeout` and in network-egress.md that the hook's bounds and the client's have
  to be looked at together, and that `withLineInSilence` keeps such a client waiting.
- **Linux, back to an older release.** The notes say only how to go up. Measured on Ubuntu 26.04, December: 4.0.0 installed over a
  machine with a session of 5.0.0 leaves the profile `warden-denies-<id>` and its files. Close every session first. After a killed one
  only unloading by hand helps.
- **How to copy a hook.** The section on the brokered upstream in network-egress.md does not link the README of `warden-example-broker`,
  which says it.
- **Linux, a second close.** The exception names each resource other than the proxy once, and the proxy is tried again only while its stop
  fails. The javadoc of `SandboxedProcess.close()`, that of `SandboxCleanupIncompleteException` and the major version notes do not say what
  follows: a later close that returns says nothing about `SESSION_FILES`, `CONTROL_PLANE` or `RESERVATION`. A later launch tries to reclaim the files.

## Task

Correct the sentences. Take the semicolons out of the prose of deny-spellings.md, macos-seatbelt.md and the javadoc of
`SandboxedProcess` in the same commit, as [docs/README.md](../docs/README.md) asks.

## Done when

Each point above is gone from the pages, and `:build-logic:test` is green.
