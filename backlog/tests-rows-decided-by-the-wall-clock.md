---
title: some rows go red on a busy machine because they compare or wait in real time
area: tests
kind: test
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

These rows were red with nothing wrong while the machine was busy, or have a bound that a busy machine passes. Each such red
costs a run of a gate and teaches people to run again.

| row | what the clock decides | seen |
| --- | --- | --- |
| 1. `ServiceRouteListenerTest.recordsEveryConnectionOfBurstThatArrivesJustBeforeTheWindowEnds` | twelve connections are sent 400 ms before a window of 4 s ends, and all have to be recorded | red 3 times, on macOS |
| 2. `ServiceRouteExchangeTest.headOfBareLineFeedsUpToTheLimitCostsWhatItsLengthCostsAndNoMore` | 64,000 bytes, best of ten times, cost less than eight times what 16,000 cost. It is about 4 | not itself. Rows of this class gave 8.85 and 33.47 in a full run, and passed 5 of 5 alone |
| 3. `PayloadPtyEnforcementTest.anOwnPtyLeavesNoLiveHolderOrMasterAfterCloseOrRootExit` | `pty-lifetime-audit.py` gives the launch 3 s to write its files | red once on Linux, "no held-PTY manifest" |
| 4. `SetupProgressEnforcementTest`, the two rows whose launcher is starved | close must end the proxy within 6 s or the probe loses its outcome | reported on Linux: no outcome when the proxy's stop runs out of time |
| 5. `BrokeredUpstreamChainTest.answers413ToAnUploadPastTheLimitThatDecidesWhileTheHeadWaitsForTheLock` | the upload decides within a pause of 100 ms, and its second half is sent after 50 ms | no |
| 6. `PolicyHelperDecisionEnforcementTest.deadlineAboveTheRangeIsReadAsItsMaximumAndOneBelowAsItsMinimum` | a call with a deadline of 1 s ends in 2.5 s, start of sudo, shell and perl included | no |
| 7. `BrokeredTimingTest`: `answers504WithinTheAnswerTimeoutCancelsTheFutureAndInterruptsaBlockedHook`, `answers408ToaSilentUploadAndFailsTheHooksSubscriber`, `cutsaClientThatStopsReadingAtTheConnectorIdleTimeoutWithTheLineOfTheEndedConnection` (32 MiB in flight) | a bound of 1 s ends within 1 to 2 s, measured from outside | no |
| 8. `BrokeredTimingTest`: `cutsaHookSilentAfterItsHeadWithinTheGapTimeout`, `endsaSilentHookWithinTheAnswerTimeoutOnceItsClientLeft` | 0.9 to 2 s, and under 2.5 s for a bound of 2 s | no |

A second kind (9): a shell with a handler for `TERM` forks a child, and the child can take a `TERM` in that handler before its
own exec and lose it. Measured with bash on macOS 26 under load, December 2026, and fixed in the unit row where it showed. Kernel
rows of that shape were not measured: `BwrapSessionReleaseEnforcementTest` (`trap ... TERM; /bin/sleep ... & wait`, and the
payloads named `trap-helper`) and `OsSandboxedProcessLauncherReleaseEnforcementTest` (`trap : TERM; /bin/sh -c "$0" &`).

## Task

1. Read from the listener when each connection was accepted. Hold that all accepted inside the window are recorded.
2. Count the work as the neighbour `scanOfTheLongestLegalLineRunsInSmallStackAtCostThatGrowsWithTheLineAndNoFaster` does through
   `CountedReads`: the bytes `ServiceRouteExchange.takeHead` looks at for each byte it is given. Then remove `nanosToFeed`.
3. Wait for the files as long as the launch may take, and end early when the process ended.
4. Decide whether a close whose proxy did not stop in its bound may cost the row its outcome. The stalled refusal's upper
   bound is 15 s from counted-ms. One busy process per core keeps SCHED_IDLE starvation, and completed rows must show a
   clamped sampling gap. A watchdog without a decision assumes only when all-thread launcher CPU from /proc stat is below
   the least of three successful runs of the same probe unstarved. Both times are printed. Enough CPU without an outcome,
   a known decision without cleanup, a wrong outcome or a late counted refusal stays red. Measure this on four cores and
   on the local guest under load, including the proxy-stop path. The current runner evidence has no CPU readings.
5. Let the seam of the upload's decision release the pause of the head.
6. Measure the time inside the helper, or take the start of an empty helper off.
7. and 8.: status and words tell already which bound acted, and the other bounds are 10 s or minutes. Take the upper end out or set it
   just below the next bound that could have acted. Keep the lower end, it shows that nothing ended too early. In the last row wait
   for the call of the hook and not 200 ms. `HeldAnswerTimers` of `BrokeredOutcomeTest` fires a timer by hand where order matters.
9. Go through the named rows. Where the `TERM` is meant to end the child, fork before the handler is set.

Do not raise a bound and leave it at that.

## Done when

Each row is green 50 times with every processor busy, and still red with the fault it was written for: a `takeHead` that scans the whole
head again for each byte, a bound taken out of `BrokeredExchange`. No assertion of `ServiceRouteExchangeTest` reads the clock.
