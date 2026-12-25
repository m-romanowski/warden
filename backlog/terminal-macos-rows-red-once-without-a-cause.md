---
title: four macOS terminal rows were red once each, and their output does not say why
area: terminal
kind: test
target: later
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

Each was red once in the macOS guest (macOS 26, December 2026), without a change that explains it, and green in every
later run. None showed a payload that reached more than it should.

| row | what the red run said |
| --- | --- |
| `SessionSocketTerminalEnforcementTest.theInheritedTerminalRetainsItsForegroundModesAndJobControl`, mode `guard` | the harness ended with 1 after 8 s, 1 of 30 runs |
| the same, mode `rejoin-kill` | red once in a whole gate, 3 of 3 green alone |
| `SessionSocketTerminalEnforcementTest.suspendAndForegroundWorkThroughEachAvailableInteractiveShell`, `tcsh` | the file `paused`, which the shell writes with `stty -g`, was not there when the row read it, 1 of 20 |
| `EmbeddedTerminalControlEnforcementTest.publicStopObservationAndControlLeaveTheJvmItsProxyAndAnotherSessionRunning`, `self-tstp, close` | "JVM did not keep producing heartbeats while stopped", with no answer from the proxy and none from the other session, on a busy host. 60 of 60 green alone |

`SeatbeltLaunchInterruptEnforcementTest` is quiet instead: it checks that the payload's child ended only where the
payload wrote `child.pid`. For an interrupt between the open and the ready line nobody has counted whether that file
ever exists, so the check may never run.

## Where

`terminal-harness.py`, `terminal-probe.py`, `embedded-control-backend.py`, `SessionSocketTerminalMain`,
`EmbeddedControlMain`.

## Task

1. Let each harness print what it saw with times when it fails: the last event, the owner of the terminal, the
   heartbeats it read.
2. `tcsh`: wait for a whole `paused` before reading it. That one is a race of the row.
3. Loop the other rows on a busy guest until one is red again, and decide from the output. If the heartbeats stop
   because the JVM gets no processor, the row has to compare with a JVM beside it.
4. Interrupt row: count the runs in which the child existed and fail when there was none.

## Done when

Each row was green in 100 runs on a busy guest, or its red run names the cause.
