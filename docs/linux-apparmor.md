# Linux: AppArmor and bwrap

Linux enforcement is a per-session AppArmor profile the kernel evaluates at real access time, plus
bwrap for namespace isolation and reachability. The rule vocabulary is in
[rule-model.md](rule-model.md), the names a kernel may present in
[deny-spellings.md](deny-spellings.md), the limits both platforms share in [limits.md](limits.md),
and the root install step in [linux-apparmor-policy.md](linux-apparmor-policy.md).

## The conflict model, and why clause order decides nothing

AppArmor resolves an overlapping allow and deny by set subtraction, so the deny wins whichever is
more specific and wherever either sits. That is the model both platforms are held to, and macOS has
to build it out of grouping, see [macos-seatbelt.md](macos-seatbelt.md). `ALLOW_EXCEPTION` is emitted
with `priority=1`, one level above the default. The `w` denies on the directories above an exception
carry `priority=2`, so no second exception there gives back what they refuse. Nothing else in a
generated profile carries a priority, so nothing of warden's own can out-rank a caller's deny, and a
profile without an exception carries none.

> `denyStillWinsRegardlessOfEmissionOrder`, `ordinaryAllowWrittenBeforeDenyStillLosesToIt`,
> `qualifiesOnlyExceptionsAndTheLocksAboveThem`, `ExceptionAncestorProfileTest`,
> `declaredExceptionInsideDenyGlobActuallyAllowsTheRead`

## The caller's rules stand in two profiles

`warden-sandbox-<id>` holds what is granted: warden's bootstrap grants, the two includes and every
ordinary allow. `warden-denies-<id>` allows everything and holds every deny and every lock that a rule of
the caller causes. The payload carries both, and a stack grants only what each of its members grants. The
parser's time goes into denies that meet broad grants inside one profile, which [decisions.md](decisions.md)
has the figures for.

- warden's own denies stand beside the include they narrow, in `warden-sandbox-<id>`. So the denies profile
  holds nothing of its own, and a caller whose rules cause neither a deny nor an exception gets one that only
  allows.
- An exception stands in both with the same letters and the same priority. In the grants alone the
  denies would still refuse it, and in the denies alone nothing would grant it.
- A priority decides inside one profile and never across the two, so the locks above an exception stand
  beside the denies and a refusal of either profile is final.
- The denies profile says `ix` for every exec. Any other transition would let a program leave the stack.
- One class writes both, `PolicyHalves`. It takes one clause per call as a path, its letters and what the
  clause decides, and refuses every letter, path, include and peer it does not know. So a transition or a
  new kind of clause has to be added there first.
- A kind of access the denies profile's own allowances leave out is refused for every payload.

What bites: a path that a rule denies and no rule grants is now refused by the grants too, which hold no
deny for it, so the kernel logs that refusal where one profile kept silent. No test holds the log.

A file renamed between the two profiles' checks keeps its refusal where the rules already pin the
directories or the name goes with the file. A deny of `EXECUTE` or `LOCK` alone and an existing second
hard link stay open as they are in [limits.md](limits.md), split or not.

> `eachHalfHoldsItsOwnClausesOfTheSingleProfileAndEveryExceptionStandsInBoth`, `PolicyHalvesTest`,
> `deniesHalfHoldsWhatTheRulesOfTheCallerCauseAndNothingOfWardensOwn`,
> `pairRefusesWhatEachHalfAloneGrants`, `fileNoOrdinaryGrantCoversIsReadThroughItsExceptionAlone`,
> `exceptionMissingInEitherHalfIsNoException`, `payloadReadsThroughItsExceptionTheFileNoOrdinaryGrantCovers`,
> `payloadTwoExecsFurtherCarriesTheFourNamesAndIsRefusedWhatEitherHalfRefuses`,
> `fileWhoseDirectoryIsRenamedDuringItsReadsStaysDeniedUnderThePairAsUnderOneProfile`

## What bwrap owns, and what the profile owns

bwrap owns what AppArmor cannot express: the network, pid and IPC namespaces, and making a path
reachable at all. The profile owns access. One broad bind of the sandbox root is deliberate, because
the carve-outs inside it are the profile's job rather than the mount plan's.

`--unshare-ipc` gives each session its own System V IPC and POSIX message queue namespace. Without
it, the shared IPC namespace let a payload attach, read and use System V shared memory segments,
message queues and semaphore sets made outside the session, at mode 0600 as well as 0666, by key and
by id, and open POSIX message queues made there. `ipcs` in the payload listed the host's keys. This
held both ways: the host reached what a payload made, and so did another session. The System V
objects and message queues a session left behind outlived it, and the next session found them at
their keys. With the flag, none of this works, what a session leaves behind ends with it, and a
payload still makes, uses and removes its own System V objects and message queues. A payload creates
no POSIX shared memory or named semaphore with or without the flag: `shm_open` and `sem_open` read
EACCES.

> `unsharesTheIpcNamespaceThatKeepsEachSessionsOwnIpcObjectsToIt`,
> `payloadCannotAttachReadOrUseAnIpcObjectTheHostHolds`, `payloadCannotListAnIpcObjectTheHostHolds`,
> `hostCannotAttachReadOrUseAnIpcObjectThePayloadHolds`, `twoConcurrentPayloadsCannotMeetThroughAnIpcObject`,
> `oneSessionCannotSignalTheNextThroughAnIpcKeyItLeftBehind`,
> `linuxPayloadKeepsTheIpcItMakesInsideItsSessionWhileMacOsRefusesItAtTheGet`

The payload runs as pid 2 under bwrap's own init, not with `--as-pid-1`. A namespace's init ignores
every signal it installs no handler for, so a payload made pid 1 would be beyond the reach of a
graceful termination request. Whatever the bridge entrypoint backgrounds outlives its exec, and the
kernel reaps it with the namespace.

`--die-with-parent` is `PR_SET_PDEATHSIG`, which fires when the thread that started bwrap ends, not the JVM. A launch from an
executor's thread would die whenever that thread ended and leave an orphan unconfined. So one dedicated daemon
thread starts every session process, per class loader that loads warden. Dropping the flag would leave a session running
after every JVM exit. An interrupt of the caller ends its wait at once and refuses the launch as interrupted, and 30 s is
the bound otherwise. Either way that start is abandoned, the thread destroys what it makes if it ever finishes, and the
session is released only once that start ended. A dead thread is a
refusal naming it.

What bites: starts run one at a time. A start blocked in the kernel, such as one blocked in `open(2)` on a FIFO log
file, is refused at its 30 s bound, and a launch queued behind it is refused at its own. Once the blocked start ends, the
thread destroys what it made and the session is released, and a later start whose bound has not run out runs. The
release waits for that end and not for the refusal,
because a start still under way can exec the session's bwrap after its profile is gone, unconfined, and an init it
clones before the kill would outlive a tree walk that comes too late. Held until then, the profile keeps whatever it
started confined, and the release's scan finds it by the label. warden sets no bound on how long the kernel can block a
start, so while one start stays blocked every launch the JVM queues is refused at its own 30 s bound, including one
queued after the blocked start's own bound has run out. A JVM killed with `SIGKILL` within about 2 ms of the start can
leave the inner bwrap running, confined. That window is the sweep's job, on the next JVM's first open.

A graceful request goes to the descendants of the handle a launch returns and not to that process,
which is bwrap: it installs no handler, and `--die-with-parent` takes the namespace's init down with
it, so signalling it would kill the payload part way through its own handler. The forceful pass
signals bwrap too. Descendants are listed again on each pass, because a busy or hostile shell can
fork up to the moment it is killed.

A close in the first milliseconds after the launch can come before bwrap's namespace init has forked the payload. The
graceful pass then reaches only that init, and the init installs no handler, so the kernel drops a TERM sent to it from
outside its namespace, and a close with one listing would wait the whole graceful time. So while every listing has held
nothing but the init, the graceful wait lists the tree again, first after 10
ms and then at doubling intervals up to 160 ms, and the first listing that holds anything else asks each of those
processes once. A payload that forks at once is still reached within tens of ms. Once the init has been seen, a pass
reads only `/proc/<init>/task/<init>/children` and lists the whole tree only when that file shows a child, or cannot be
read, because a full listing scans every process on the host and its CPU cost grows with the host's process count. A
listing that fails does not end the listing again: the next one runs on the same
schedule. That holds for the first listing, every listing again and the follow-up, which is listed again at the next
interval when it fails. Whether and by which call the failure is thrown is the round's rule below. The init
is the process whose innermost `NSpid` level is 1, read by the same parser the session scan uses.

The listing that asks can miss a child the payload forks an instant after it, and a payload whose TERM trap waits for
all its children then costs the whole graceful time. So after
that listing and just before its TERM warden reads the host's last handed-out pid (`/proc/sys/kernel/ns_last_pid`) and
the clock tick, and 20 ms after the TERM lists the tree once more. A new process whose host pid is at or below that pid,
and whose start (`/proc/<pid>/stat` field 22) is not after that tick, was forked before the TERM and is asked once. One
above it was forked after, like a helper the payload starts inside its own TERM trap, and gets no TERM from warden.
The tick check rules out a pid that wrapped before the follow-up's listing. For one that wrapped in the read's
own tick, the follow-up reads the last pid again, and a value below the first read means the pid space wrapped: that
close then judges every new process by its start tick alone (`<`), which spares a helper forked after the wrap and also
a child forked in the read's tick before it. A second read that fails is not taken as a wrap, and the pid order
decides. A failed read means `/proc` is unreadable, and reaching every process forked before the TERM wins over sparing
a helper, so the cost is a TERM to a helper the trap forked after a wrap in the read's tick. The read comes before the
TERM because a trap forks its helper before a read taken after the TERM, so such a read would cover the helper and send
it a TERM, which breaks a TUI. A child forked after that read, or one whose fork
restarts after the shell's handler because the TERM landed during it, is after the TERM by any fork-order rule. It is
spared and that close ends at the graceful bound, never with a TERM to a helper. What bites: a trap that waits for all
its children still costs some of its closes the whole graceful time, and how many is held by no test. The kernel row
fails a run in which more than 66 of its 80 closes are slow, so a round that misses every child fails it, and it
requires each one's spared child to have a host pid above the read value, so a build without the follow-up, whose slow
closes name no spared child, fails it whatever the count. A partial rise in the rate passes the row, and only a
comparison over many runs would see one. A second kind of slow close names no spared child: the payload's child was in
the listing and asked, yet lives on, as when the TERM lands between its fork and its exec while the shell's handler is
still installed, which takes the TERM before exec drops it. It is rare, and when it happens that close too ends at the
graceful bound. How rare is held by no test. The row lets such a close
pass only on its own evidence: the launch host reads each child's `/proc/<pid>/status` signal masks and command line
right after the TERM is sent to it, and every live child must show the TERM pending, or a TERM handler installed, while
its command line was still the shell's. That handler bit comes from `SigCgt`, which says a handler is installed and not
that a TERM arrived: a shell's forked child carries its parent's trap whether or not the TERM reached it. So the record
shows a TERM sent while the child was still the shell with its trap, which is the fork-to-exec case, and it does not
prove delivery. A slow close with neither that record nor a spared child above the read fails the row, so does one
whose record shows neither a pending TERM nor the handler. The view hears of a TERM only when the signal was sent.
Production keeps the view's hook a no-op. The start tick alone (`<`) spares the same child and also one forked in the
read's own tick before it, so it cannot do better. Pid order was chosen over the start tick alone because a 10 ms tick
cannot tell a child forked in the same tick as the TERM from a trap helper. When the last pid cannot be read, the start
tick decides alone and that residual returns. `ns_last_pid` is read in one call with a buffer longer than any pid,
because a sysctl file reports size 0 and returns nothing past offset 0, so a read sized by the file gets its first
digit alone. Host rows on a plain file cannot see that, and only the kernel row
`lastPidReadOnTheKernelIsAtLeastThePidItJustHandedOut` holds it.

`destroy()` returns at once, so a single listing would meet the same first milliseconds and leave a payload launched an
instant before alive. So `destroy()` sends that first TERM and starts one daemon
thread that lists again on the close's schedule with the same follow-up. The thread ends at the follow-up, when bwrap
exits, or when the graceful time runs out, and it never forces anything, which stays the close's job. A process gets
one TERM round: the first `destroy()` or `close()` begins it, and a later `destroy()`, whether the round's thread still
runs, has ended or a close is under way, sends no TERM of its own. A second round would list the helpers the payload's
trap started on the first TERM as new and send them one. The cost is that a payload which ignores the first TERM never
gets another from `destroy()`, so a caller who wants it gone calls `destroyForcibly()` or `close()`. A `close()` after
a `destroy()` pays the same cost: it continues the destroy's round, so once that round's follow-up has ended it sends
no TERM to what the payload forked since, waits the graceful time and kills it. The round holds when callers
overlap because it is claimed under the monitor `destroy()` holds through its first listing, and `close()` calls run one
after the other on the round. A caller that did not begin the round does not wait for the beginner's listing to end,
because after a first `close()` that found the payload exited that listing never runs and a second `close()` would
wait forever. Without the claim a second close during the first close's listing, or a destroy racing the start of a
close, would send its own round, a helper's TERM included. Every TERM of a round, in its first listing and in its
follow-up, whichever call sends it, passes one gate per process that a kill shuts: `destroyForcibly()` shuts it before
its kill and a `close()` before it forces, so a TERM already being sent ends before the kill and none starts after it.
The kill waits only for a TERM already being sent, never for a listing: it marks the gate shut before it waits for that
TERM, and a TERM asked once it is marked never starts. The mark is taken without the gate's lock, because a round that
retakes the lock for each of its targets would keep the kill waiting behind the whole round while its TERMs went out.
The forced call shuts the gate, kills the namespace init the launch captured through its pidfd, then the outer bwrap
process, and then stops the destroy thread and joins it, so no thread of the process outlives `destroyForcibly()`. It
does not wait for the init or the outer to end: the init's kill can still be pending when
it returns, and a payload process can run until the kernel has emptied the namespace, which `waitFor()` reports. The
call returns only once that thread's listing in progress has ended. Its bound is one listing of the tree, which no
timer cuts, so a listing that hangs in `/proc` holds the return up.
`close()` and `destroyForcibly()` stop the thread and claim the round under the one lock `destroy()` claims it under,
so a `destroy()` racing the start of a close or a forced destroy, or coming after one, sends nothing.

A round's failures follow one rule on Linux. A failed listing or a failed TERM is not thrown by `destroyForcibly()`,
and `close()` decides it with its verdict: once the end is confirmed it becomes one diagnostics line, and while the
end is not confirmed it is suppressed onto `SandboxEndUnconfirmedException`. warden chose that because after a
confirmed end the tree is gone and a listing that failed on the way changed nothing, while an unconfirmed end is the
failure the caller has to act on. An `Error` is thrown as before, since it can mean the JVM itself cannot go on. A
listing failure counts only when no later listing reached past the init. What bites: with a single free descriptor
the JDK lists `/proc` as empty, without a failure, and the close returns within its graceful wait and one second and
leaves nothing. That it waits the whole graceful time and then kills the init through its pidfd is held by no test.
With no free descriptor every close and a forced destroy leave nothing, and a close whose first listing fails returns
before its graceful wait ends.
A confirmed end whose release left something behind throws `SandboxCleanupIncompleteException`, which names the resources
and carries the failures as suppressed. A close whose end is not confirmed remembers them, and the first confirmed close
names them, once. A later close kills and looks again while the end is not confirmed. Of the release it retries only the
proxy, and only while its stop fails. A scan that throws an exception keeps the session, tells every closer so with its line,
and its `SandboxEndScanOutcome` carries the exception. An `Error` from the scan is thrown. The closing thread delivers its
lines after the close, so a consumer sees them with the verdict decided. When closes overlap, the last of them to end
delivers the lines they share. A close from inside the same close, on its thread, throws `IllegalStateException`, and one from
the delivery of its lines repeats the verdict.

> `BwrapSandboxedProcessCleanupTest`: `eachReleaseStepFailsUnderItsOwnResource`,
> `failureOfAnUnconfirmedCloseIsRememberedAndSurfacesAtTheFirstConfirmedClose`,
> `proxyStopStillRunningIsRunAgainByEachLaterCloseUntilItStops`,
> `closeFromTheDeliveryOfItsOwnLinesRepeatsTheVerdictWithoutRunningAgain`.
> `BwrapSandboxedProcessVerdictTest`: `scanThatThrowsKeepsTheSessionWithTheKeptLineForEveryCloserAndTheOutcomeCarriesTheThrowable`,
> `scanThatThrowsAnErrorRethrowsItOnceTheLockIsClosed`, `consumerOfTheProxysStopLineSeesTheVerdictAlreadyDecided`,
> `consumerThatJoinsCloseOnAnotherThreadFromItsLineDoesNotDeadlock`

`destroy()` throws none of them and keeps the caller's interrupt status, so a caller who never calls `close()` or
`destroyForcibly()` after it never sees them. Anything else the destroy thread threw, an `Error` included, comes from
the call that stops the thread and never reaches the uncaught handler. A `close()` after `destroy()` continues the
destroy's TERM rather than starting its own: it keeps the destroy's read value, tick and what it asked, follows up if
that is still due, and forces at its own graceful bound. A fresh TERM round would list the helper the trap started on
the destroy's TERM as new and send it a TERM.

> `BwrapSessionReleaseEnforcementTest.namespaceInitHasNoTermHandlerSoTermSentToItAloneEndsNothingWhileTermToItsChildEndsTheSession`,
> `closeStraightAfterTheLaunchReachesThePayloadOnceItIsForkedAndEndsWithinOneSecond`,
> `helperThePayloadStartsInsideItsTermTrapGetsNoTermFromTheClose`,
> `closeAfterDestroySendsNoTermToHelperTheTrapStartedOnTheDestroysTerm`,
> `childTheTrapShellForksRightAfterTheListingIsAskedWhileHelpersTheTrapStartsAreNot`,
> `lastPidReadOnTheKernelIsAtLeastThePidItJustHandedOut`,
> `listingAgainWhileNoInitIsVisibleBacksOffToTheLongestIntervalWithBoundedCpuAtThousandProcesses`,
> `destroyStraightAfterTheLaunchLeavesNoProcessOfTheSessionAlive`,
> `termRacingForcedDestroyIsHandledByNoPayloadProcessOnceWaitForReportedTheEndAfterTheForcedCall`,
> `forcedDestroyTimedIntoTheDestroysListingThrowsNothingAndNeitherDoesTheCloseAfterIt`,
> `forcedDestroyBehindTheDestroysListingReturnsWithinItsListingAtThousandProcesses`.
> `SandboxedProcessTreeTest`: `gracefulPassListsAgainUntilItFindsMoreThanTheNamespaceInitAndAsksThoseOnce`,
> `gracefulPassThatFirstListsMoreThanTheNamespaceInitListsOnlyOnceMore`,
> `listingThatFailsOnceStillReachesThePayloadAtTheNextListing`,
> `listingThatFailsAndNoLaterListingReachingPastTheInitIsDeliveredAfterTheForcefulPass`,
> `directProcessGoneDuringTheGracefulWaitIsNotListedAgainSinceItsPidCanBeReused`,
> `listingAgainComesTenMillisecondsAfterTheFirstListingThenBacksOffToItsLongestInterval`,
> `followUpWithoutThePidOrderAsksWhatStartedInAnEarlierTickAndSparesTheRest`,
> `followUpAsksWhatWasForkedBeforeTheTermByPidOrderAndSparesWhatCameAfterOrWrapped`,
> `listingAgainWhileTheInitHasNoChildReadsOnlyItsChildrenAndNeverTheWholeTree`,
> `wholeTreeIsListedOnceTheInitShowsChildAndWhatItFindsIsAsked`,
> `lastPidIsReadOnlyOnceTheListingThatAsksHasEndedAndBeforeItsTerm`, `childWhosePidIsTheReadValueIsAskedInTheFollowUp`,
> `followUpListsTwentyMillisecondsAfterTheTermHoweverLongTheListingThatAskedTook`,
> `followUpListingThatFailsStillAsksTheChildForkedBeforeTheTermAtTheNextListing`,
> `firstListingThatFailsIsNotThrownOnceLaterListingReachedPastTheInit`,
> `helperForkedAfterThePidWrappedInTheReadsOwnTickGetsNoTerm`,
> `pidSpaceThatWrappedSinceTheReadLeavesEveryNewProcessToTheStartTickAlone`,
> `viewIsToldOfEachTermRightAfterItIsSentOnTheFirstListingAndTheFollowUp`, `viewIsToldOfNoTermThatWasNeverSent`,
> `SlowCloseTest.slowCloseIsLostBetweenForkAndExecOnlyWhenItsLiveChildTookTheTermWhileStillTheShellAndDidNotIgnoreIt`,
> `SlowCloseTest.slowCloseWhoseLiveChildIgnoredTheTermIsNotLostBetweenForkAndExecEvenWithTheTermPendingWhileBlocked`,
> `SlowCloseTest.slowCloseWhoseLiveChildsStatusWentUnreadIsNotLostBetweenForkAndExec`,
> `pidWrapBetweenTheFirstReadAndTheFollowUpListingIsSeenByTheSecondRead`,
> `secondPidReadThatFailsIsNoWrapSoThePidOrderStillDecides`,
> `failedWalkInDestroyOnLinuxAsksTheDirectProcessAndIsNeverThrownByTheForcedDestroy`,
> `destroyKeepsListingAfterItReturnedAndStopsWithTheGracefulTime`,
> `closeAfterDestroyLeavesNoListingGoingOnceItReturns`,
> `forcedDestroyAfterDestroyReturnsWithinOneSecondAndLeavesNoListingGoing`,
> `destroysListingEndsOnceItsFollowUpHasListedRatherThanWithTheGracefulTime`, `destroysListingEndsWhenTheDirectProcessEnds`,
> `secondDestroyWhileTheFirstStillListsSendsNoTermOfItsOwn`,
> `failureOfTheDestroysLaterListingIsNotThrownByTheForcedDestroy`,
> `errorTheDestroysLaterListingMeetsIsThrownByTheForcedDestroyAndNeverUncaught`,
> `closeAfterDestroyContinuesItsTermAndSendsNoTermToHelperTheTrapStartedOnIt`,
> `destroysListingThatReachesThePayloadOnceTheKillHasBegunSendsItNoTerm`,
> `forcedDestroyDuringTheClosesFirstListingIsFollowedByNoTermFromThatListing`,
> `closesFollowUpSendsNoTermOnceForcedDestroyHasBegunItsKill`,
> `forcedDestroyKillsWithoutWaitingForTheDestroysListingInProgress`,
> `secondCloseAfterTheFirstCloseOfAnExitedPayloadReturns`, `closeAfterForcedDestroyReturns`,
> `closeAfterDestroyOfAnExitedPayloadReturns`,
> `forcedDestroyOnInterruptedThreadKillsAndKeepsTheStatus`,
> `forcedDestroyDuringTheDestroysOwnFirstListingKillsAtOnceAndNoTermFollows`,
> `secondForcedDestroyWalksNothingAndThrowsNothing`,
> `listingFailureOfTheClosesFirstListingIsDeliveredOnceWhenForcedDestroyComesDuringIt`,
> `failureOfTheDestroysLaterListingIsDeliveredByTheCloseThatFollowsOnceThePayloadHasEnded`,
> `secondDestroyAfterTheFirstThreadEndedSendsNoTermOfItsOwn`, `destroyDuringTheCloseSendsNoTermOfItsOwn`,
> `secondCloseDuringTheFirstClosesListingSendsNoTermOfItsOwn`,
> `secondCloseReturnsOnlyAfterTheFirstAndNothingIsListedOnceTheFirstReturned`,
> `SignalGateTest`: `termAskedWhileTheKillWaitsForTheTermBeingSentNeverRunsNorWaits`,
> `termAskedBeforeTheKillButStillWaitingForTheGateDoesNotRunOnceTheKillWasEntered`,
> `killBetweenTwoTermsOfOneRoundStopsTheRoundsNextTerm`, `secondKillWhileTheFirstWaitsReturnsOnceTheTermUnderWayEnds`,
> `BwrapSandboxedProcessTermRoundRaceTest`: `firstDestroyRacingTheCloseGivesEachTargetOneTermAndNothingOnceTheCloseReturned`,
> `firstDestroyRacingTheForcedDestroySendsNoTermOnceTheKillHasBegun`,
> `closeRacingTheForcedDestroySendsNoTermOnceTheKillHasBegun`, `closeRacingCloseGivesEachTargetOneTermAndBothReturn`,
> `listingFailureRacingForcedDestroyIsNeverThrownAndDeliveredExactlyOnce`,
> `destroyRacingTheStartOfCloseGivesEachTargetOneTermAndNoneToTheHelper`,
> `failedTermOfTheDestroysFirstListingIsDeliveredOnceByTheCloseAndNeverThrown`,
> `listingFailureOfTheCloseThatForcedDestroyFollowsIsThrownByNeither`,
> `failedTermInDestroyOnMacIsThrownByThatDestroy`, `askingIsToldWhatTheTermWillReachBeforeTheLastPidIsRead`,
> `failedFollowUpIsListedAgainAtTheBackOffIntervalAndNotAtEveryPass`,
> `followUpFailureStaysWhenTheListingThatRetriesItHoldsNothingPastTheInit`,
> `closeAfterDestroyWhoseFollowUpHasEndedStillForcesWhatOutlivedTheTerm`, `roundFailureIsDeliveredOnceAndNotAgainByLaterClose`,
> `destroysListingFailureThatListingAfterTheCloseBeganClearedIsNotThrown`.
> `ProcFsViewTest`: `nowIsTheUptimeCountedInHundredthsOfSecond`,
> `startIsTheTwentySecondFieldCountedPastTheProcessNameWhateverItHolds`, `lastPidIsWhatTheKernelLastHandedOut`,
> `childrenAreReadFromTheInitsOwnTaskAndAnEmptyFileIsNoChild`, `unreadableUptimeStatOrLastPidReadsAsNothing`.
> `NamespaceInitTest`: `namespacePidsLineDecidesTheInitByItsInnermostLevel`, `processWhoseStatusCannotBeReadIsNoInit`.

> `SessionProcessStarterTest`: `everyStartRunsOnTheOneNamedDaemonThreadWhateverCallsIt`,
> `failureOfTheStartComesOutAsItselfAndTheThreadGoesOn`, `interruptedCallerIsRefusedAtOnceWhileTheStartRunsTheStartItThenMakesIsDestroyedAndTheCallerKeepsItsStatus`,
> `interruptingTheThreadItselfDoesNotEndIt`, `blockedStartIsRefusedAtTheBoundAndTheThreadDestroysWhatItThenStarted`,
> `startAbandonedWhileItRunsReportsItsEndOnlyOnceItReturns`, `startAbandonedBeforeItBeganReportsItsEndAtOnce`,
> `BwrapSandboxedProcessLauncherReleaseTest.sessionOfTheStartAbandonedAtItsBoundIsReleasedOnlyOnceThatStartHasEnded`,
> `laterStartBehindBlockedOneWaitsItsWholeBoundIsRefusedAndNeverRuns`,
> `laterStartWhoseBoundHasNotRunOutRunsOnceTheBlockedOneEnds`,
> `launchQueuedAfterTheBlockedStartsBoundRanOutIsRefusedAtItsOwnWhileTheThreadStaysBlocked`,
> `threadThatIsDeadIsRefusalNamingIt`,
> `threadThatDiesWhileTheCallerWaitsIsRefusalLongBeforeTheBound`, `theKernelHostStartsThroughTheDedicatedThread`,
> `statedNumbersAreWhatTheStarterRunsOn`.
> `BwrapSessionReleaseEnforcementTest.payloadLaunchedFromThreadThatEndsRunsToItsOwnExit`,
> `startBlockedInTheKernelIsRefusedAtItsBoundOneQueuedBehindItAtItsOwnAndLaterOneRuns`,
> `runsThePayloadAsAnOrdinaryProcessBesideTheNamespacesOwnInit`,
> `letsThePayloadsOwnTerminationHandlerRunToCompletion`,
> `boundsTheGraceGivenToPayloadsThatNeverActOnTheRequest`,
> `leavesNothingRunningInTheSessionNamespaceOnceThePayloadExits`

Egress is the namespace's and not the profile's: `--unshare-net` leaves only loopback, and the one
route out is a bridge to the host-side proxy over a bind-mounted Unix domain socket, see
[network-egress.md](network-egress.md). The blanket `network,` clause in the caller's profile grants
the payload's own sockets inside that namespace, which the payload's own listener in the
control-plane test needs.

> `answersEverySequentialControlPlaneRequestPastItsBridgedConnections`

## The namespace presents the caller's own spelling

bwrap puts a fresh tmpfs at `/` and creates the bootstrap paths, the sandbox root and each declared
mount on it, so inside, the kernel presents the caller's own spelling for each of them whatever the
host's view of that name is. That is why the sandbox root is bound from the name resolved once before
the launch onto the caller's spelling, and why resolving the root for the clauses would be wrong.

A bootstrap path that is a host symbolic link onto another bootstrap path is mirrored as a link rather
than bound, because binding it would give its target a second name inside the namespace, and one
object with two names is one the kernel can present under a name no clause carries.

> `keepsTheSandboxRootTheCallerNamed`,
> `bindsTheSandboxRootAtTheNameResolvedOnceAndKeepsTheCallersSpellingAsTheDestination`,
> `launchesWithTheSandboxRootTheCallerSpelledThroughLink`,
> `refusesTheDistributionFileUnderEveryNameItsBindsGiveIt`

## The trailing separator is the directory's own name

AppArmor names a directory by its path plus a trailing separator, and a pattern without one never
matches that name. `mkdir`, `rmdir`, `rename` and a listing are checked against that name and nothing
else, and `/workspace/**` does not cover it. So a deny over a directory needs the separator spelling
beside its own, and the rule vocabulary has no such convention, so the translator emits both, where
leaving it to each caller makes one missed site a silent hole. An ordinary allow carrying `READ` over
`/workspace/**` gets `allow /workspace/ r,` beside it, with the listing mode alone whatever the
allow carries, because `rw` at that name grants renaming the directory and changing its mode. A
`WRITE` grant over a tree above R renames R, on Linux as on macOS, unless a deny or exception below
R pins it. That a directory's `rename_src` needs `r` at `R/`, which the derived read supplies, is held by no
test. An exception gets no directory spelling, so it reaches the path it names and not that path's
listing.

AppArmor mediates the whole path rather than each component, so a deny over a directory's own name
takes nothing away from a file inside it.

> `denyNamingTheDirectoryAlsoRefusesCreatingIt`,
> `denyNamingTheDirectoryAlsoRefusesRenamingStagedContentOntoIt`,
> `allowNamingTheDirectoryGrantsListingItWithoutGrantingItsRelocation`,
> `exceptionNamingTheDeniedContainerItselfStillDoesNotListIt`,
> `exceptionInsideTheDeniedTreeStillDoesNotListOneDirectoryThere`,
> `denyOverEveryDirectoryNameLeavesTheFilesInsideThemReadable`,
> `appArmorListsTheRootOfEveryReadTreeWithTheListingModeAloneWhateverTheTreeCarries`, and in Lima
> `AppArmorTreeRootEnforcementTest`, whose rows are
> `everyShellAndToolListsTheRootOfItsReadTreeAsWhenTheRootItselfIsGranted`,
> `callerDenyOverTheRootOutranksItsListingWhicheverOrderTheRulesCameIn`,
> `readRootChangesNeitherModeNorNameOfTheRootWhichItsDirectoryWriteGrantDoes`,
> `wildcardContainerListsEachDirectoryItSpansAndNeverTheirParent`,
> `linkPlantedAtTheRootByWriteAboveItIsNotReadThrough`,
> `writeOverTheTreeAboveTheRootRenamesItUnlessSomeDenyBelowItPinsIt` and
> `treesOverTheBridgeAndTheSessionStoreListThemAndLeaveTheHostsBridgeAndStoreUnwrittenEvenWithWriteGranted`

## The bootstrap, and the region warden denies itself

The boundary this sandbox enforces is what a process can read and write, not which programs it may
invoke, so the distribution's tool and library trees are granted. They carry exec as well as read
because AppArmor checks an exec target's **resolved** path, and `/usr/bin/sleep` can resolve under
`/usr/lib`. The library trees carry `m` too, because the kernel's own image load of a mapped object
is checked. No grant carries a write letter. A grant is a tree and its letters, with the clause text
derived from both, because a stored clause text has to be parsed back to answer which tree it names,
and a wildcard in it parses into a tree that matches nothing while the clause still grants.

A bind sharing a name with a granted tree is refused in either direction. Under one, the bind takes
the grant. At or above one, the bind hands the grant every name inside it. Subtracting the letters
at the destination is not available, because a deny there would beat the caller's own allow. Both
spellings of the bind are compared.

`abstractions/base` grants `owner @{HOME}/.Private/** mrixwlk`, write, map and exec in a directory
the confined process can create. warden denies that region in its own clauses, spelled out rather
than with the abstraction's braces, because the privileged helper refuses a body carrying a brace.
A caller's `ALLOW` naming a path in the region is refused rather than emitted dead. An exception there
is refused exactly when it names `EXECUTE`, because it really does out-rank the deny and would run
whatever bytes end up at the name, which needs no `WRITE` of its own when another rule grants `WRITE`
over a second name of the same inode. A rule broad enough to cover the region without naming it,
such as a whole home directory, and one reaching it through a wildcard of its own that is not one of
warden's deny patterns, are not refused,
because no check here can show one glob subsumes another, see [limits.md](limits.md).

> `coversWithTheListEveryPathItsOwnBootstrapTextGrants`, `keepsTheWriteLetterOutOfEveryBootstrapGrant`,
> `refusesTheSandboxRootTheBootstrapWouldGrantOnItsOwn`,
> `refusesTheDeclaredMountResolvingUnderTheBootstrapGrants`,
> `refusesEveryLetterTheIncludedAbstractionWouldHaveGrantedUnderPrivate`,
> `readsThroughItsExceptionUnderPrivateAndNothingBesideIt`,
> `refusesTheAllowItsOwnBootstrapDenyWouldSubtractFrom`,
> `refusesTheExceptionInItsOwnDeniedRegionExactlyWhenItNamesExecute`,
> `carriesTheAllowBroadEnoughToCoverThatDenyWithoutNamingIt`

## warden's own control plane

The payload enters the caller's profile only at the per-session payload shell, so the bridge entrypoint
and its socats run under the two confinement profiles alone and a caller's deny over a path the plumbing
opens takes nothing from the launch. Inside the caller's profile, warden's own files each get a clause
of their own, and none is granted as a tree, because a tree clause would grant every name in the
directory and not only the files warden opens, leaving the read-only bind as the one thing in the way.
The payload shell is warden's loader, which puts the payload's environment back and execs the session's
dash copy, see [network-egress.md](network-egress.md). It sits where the transition lands, so a defect
in it runs with the payload's rights and not the plumbing's. It carries `mrix` for that transition, and
because the kernel checks the image load against this profile. The in-sandbox proxy socket carries `rw`,
which a connect from the payload needs. Why the other reserved clauses are still needed while the
plumbing runs outside this profile is shown by no test.

socat and sleep get no clause there. The installed ones are not in the caller's profile at all and
their read-only binds in the bridge directory run only under the plumbing's profiles, so a caller's
deny over `**/sleep` or over the installed socat launches and the payload stays under it, see
> `carriesTheCallerDenyOverThePlumbingToolsTheBridgeBindsInPlace`,
> `carriesTheCallerDenyOverTheInstalledSocatAndGrantsItNothing`,
> `plumbingRunsAndThePayloadStaysConfinedUnderDenyOnTheInstalledSocat`,
> `runsThePayloadUnderRuleListsThatUsedToBreakWardensOwnPlumbing`

A caller rule that out-ranks one of those clauses is refused by name rather than overridden, see
[decisions.md](decisions.md). A deny beats warden's clause by set subtraction and an exception beats
it from the other side, so both are asked, against literal paths and in every spelling the profile
carries a clause in. An ordinary `ALLOW` is not asked: AppArmor unions allows, so one over a reserved
path widens the profile, and what holds there is the mount plan binding those paths read-only.

> `transitionsOnThePayloadShellAloneIntoTheStackCarryingTheCallersProfile`,
> `bringsTheBridgeUpEvenWhenTheCallerDeniesWhatTheirOwnCommandNeeds`,
> `grantsThePayloadShellSoTheProfileItTransitionsIntoCanRunIt`,
> `theInSandboxBridgeCanReachTheProxySocketWardenBoundForIt`, which connects as the payload,
> `refusesTheCallerDenyWhoseLockNamesTheSocketWardenWrites`, and
> `refusesTheCallerExceptionOverWhatWardenNeedsBecauseItOutRanksWardensOwnClauses` for one
> exception over one reserved file. `callerAllowCoveringTheBridgePathCannotWriteWardensOwnMachinery`
> shows writes there refused under a broad allow, with no control showing the same write succeed
> elsewhere.

## An exception has to name something this launch binds

An exception out-ranks every deny, so one at a name no content of the caller's stands behind is not
a carve-out but a grant over whatever ends up there. The names nothing binds content over are every
name outside the sandbox root, the declared mounts and the bootstrap trees, plus the three the
namespace creates, `/proc`, `/dev` and `/tmp`, and any bootstrap path this host lacks. An exception
naming one of them is accepted without `EXECUTE` where the kernel fills the name, at
`/proc` and `/dev`, and where some `ALLOW` of the caller's names the path with `WRITE`, since their
own rule fills it then. Only an `ALLOW` counts, since counting exceptions would let one authorise
itself.
Every other such exception is refused. With `EXECUTE` it is refused outright, because the write that
places the bytes can come from an include of warden's own rather than from any rule of the caller's.

The `EXECUTE` line is enough only while no kind below `EXECUTE` emits `m` or `x`, and while an
exception can carry neither a wildcard nor a trailing separator, which is what stops one turning a
free name into a directory and reaching a bootstrap tree's own recursive grant through its children.

The refusal names the paths this launch does bind, except for a name the kernel fills, where there
is nothing of the caller's to name instead.

> `refusesTheExceptionNamingSomethingThisLaunchBindsNothingOver`,
> `refusesTheExceptionNamingSomethingTheNamespaceCreatesEmpty`,
> `carriesTheExceptionAtTheDeviceNodeTheKernelFills`,
> `carriesTheExceptionWhereTheCallersOwnRuleFillsTheName`,
> `refusesTheWriteCarryingExceptionThatWouldOnlyFillItsOwnName`,
> `keepsTheExecLettersOutOfEveryExceptionBelowExecute`,
> `keepsAnExceptionFromEmittingTheDirectorySpelling`

## Binds, and the names they have to be spelled with

A **declared mount** spelled other than as this machine resolves it is refused, and one that is
spelled so is bound with that one string as source and destination. The **sandbox root** carries no
such requirement, because every clause carries the caller's spelling of it, which is the name the
namespace presents. It is resolved once, before anything else in the launch, and a name that moved by
the time the bwrap arguments are built is refused. What moves after that is open, see
[limits.md](limits.md).

Neither a mount nor the root may shadow a path warden itself binds or its session store, which holds
every session's own binaries, bridge script and sockets. Both sides are compared in both spellings,
since the store itself can sit behind a link.

Every refusal in this section raises `SandboxRuleRejectedException`, the subclass of the
`SandboxEstablishmentException` that `launch` declares, so a caller catching the declared type misses
none of them.

> `refusesTheDeclaredMountSpelledThroughLink`, `refusesThePairThisMachineDisagreesWith`,
> `refusesTheSandboxRootSpelledThroughLinkOntoTheSessionStore`,
> `refusesTheSandboxRootAtEveryNameOneOfItsOwnReservedPathsResolvesTo`,
> `refusesTheSandboxRootThatWouldShadowItsOwnSetup`, `refusesTheDeclaredMountThatWouldShadowItsOwnSetup`

## The host tools

warden searches no `PATH` for a program it starts. The embedder names `sudo`, `bwrap`, `socat`, `sleep`
and the shell by absolute path in `LinuxHostTools`, and the policy helper stays the installed
`/usr/local/sbin/warden-apparmor-policy`, because the sudoers line names that path. A lookup on the
JVM's `PATH` started a file the payload had written whenever a directory it could write, or a relative
entry with the sandbox root as the JVM's directory, came early on that `PATH`. A path from the embedder
cannot be redirected that way, and nothing has a default.

Every launch checks every tool before anything starts: no session directory, no sudo and no copy before
the checks pass.

- Each directory on the way to the file, and the file, is owned by root with no group or world write.
  A POSIX ACL that grants write shows in the group bits through its mask, so it is refused too, which
  is held by no test. A
  root-owned directory with the sticky bit, such as `/tmp`, passes before an entry that root or the
  launching user owns, because only that owner, the directory's owner or root can rename the entry.
  As the last hop it is refused, and without the sticky bit it is refused anywhere.
- A symbolic link is checked by its owner and by its directory, not by its mode, which reads 777 for
  every link. A relative target resolves from the link's own directory, as the kernel does. The stock
  chains pass: `sudo` through `/etc/alternatives` to sudo-rs, rust-coreutils' `sleep`, `socat` to
  `socat1`, `/bin` to `usr/bin` and `/bin/sh` to dash.
- A directory on a FUSE, NFS, CIFS, SMB1, SMB2, 9p, Ceph, AFS, Coda, Lustre, GPFS, OrangeFS or BeeGFS
  file system is refused, naming its type, because such a file system reports whatever owner it likes
  and can serve other bytes than it reports. A tool given with its sha256 is taken on any file system,
  because what runs is the session's copy of the bytes warden hashed. The type is each hop's `statfs`
  magic, so fuse-overlayfs counts as FUSE, and so does virtiofs, which is held by no test. The JDK's
  `FileStore` looks the type up in `/etc/mtab`, which is `/proc/self/mounts`, and that open fails
  with `EINVAL` once the process's first thread has ended, so an embedder that ended it could not
  launch. macOS reads no file system type: every hop of a macOS tool must lie on the read-only
  volume mounted at `/`, so a hop on any other store, FUSE and network ones included, is refused by
  that rule.
- `bwrap`, `socat`, `sleep`, the shell and the helper's interpreter are ELF programs by their magic,
  because the JDK runs a file it cannot exec as a shell script. The helper is a `#!` script, and its
  interpreter and the directories of its fixed `PATH` get the same ownership rule, since they run as
  root. `sudo` is checked by its setuid root stat alone and
  its bytes are not read, because a sudo can be executable without being readable.
- `sudo` resolves to a file that is setuid root. warden starts it with `-n` and an empty environment,
  and after it reports a load warden reads each session profile's `name` and `mode` under
  `/sys/kernel/security/apparmor/policy/profiles`. All four must be listed in enforce mode after the
  load and none after an unload or a sweep. The list file `profiles` is not readable without privilege,
  the per-profile files are. An entry that vanishes between the listing and its read is skipped. It
  is another session's profile going away, or this session's own after its unload.
- warden refuses to launch as uid 0.

The JDK starts every process warden starts through its own `jspawnhelper` under `java.home`, on Linux
and on macOS. No check covers it, so a JDK in a tree a payload may write is not refused, which is held
by no test.

`bwrap`, `socat`, `sleep` and the shell may instead come from a tree the launching user owns, when the
embedder gives the file's sha256 with `LinuxHostToolsBuilder.copied`, no directory on the way has
group or world write, and no write grant of the request (the sandbox root, a read-write mount, or a
rule that allows `WRITE`) covers any directory on the way. warden then copies the bytes from one
opened descriptor into the session, hashing them as they are written, and refuses the launch when
their sha256 differs, so the hash is of the copy that runs and not of a second read. A sha256 given
for a tool in root's tree is checked the same way, by copying. A sha256 that no longer fits is a warning and not a value to
take over: the check sees the grants of this request alone, so a payload of an earlier session that could write there may
have written the file, and warden would run it outside the sandbox. The refusal is `HOST_TOOL_CHANGED`, says so and
does not print the sha256 it found. A file that is no program of the kind warden needs is `HOST_TOOL_CHANGED` too, because
the answer is the same, to install it again and not to repair it. A way that others can write is `HOST_TOOL_REFUSED`.
`sudo` and the helper come from root's tree only, because they run as root.

> `copyWithAnotherSha256IsToolThatChanged`, `programThatOthersCanWriteIsRefusedAndTheSameOneWithOtherContentChanged`

socat and sleep are bound read-only onto empty files warden creates in the bridge directory, and the
bridge script runs them there. The bridge directory is a mount point inside the namespace, so the
payload cannot rename a directory above them. A copied socat or sleep is written into the bridge
directory instead. What bites: a tool whose libraries resolve outside the bootstrap's trees fails
inside the namespace, and the libraries the dynamic loader finds through `ld.so.cache` are not
checked. On the supported floor every one of them lies in root's `/usr/lib/<triple>`, which is held by
no test.

The bridge starts its existing relay jobs in a short-lived subshell before the main shell execs
the payload. Those jobs are reparented to the PID namespace's init rather than becoming children
of the payload. A payload that waits for its children must not wait for the network listener.
The readiness checks and final direct exec stay in the main shell. Namespace cleanup remains
responsible for the relay jobs after the payload ends.

> `BwrapNetworkBridgeScriptTest#thePayloadDoesNotInheritTheBridgeListenerAsItsOwnChild`

The per-session bwrap and shell are copies at a path no other session shares, because the path is
the only thing scoping a profile to one session and a profile attaches by resolved exec path. The
program that starts bwrap is a file beside it and carries no profile, so the launcher cannot tell the
started process by its label until that program has become bwrap, and polls for it. A
setuid bwrap loses the setuid bit in the copy, which costs nothing on a kernel offering unprivileged
user namespaces, the only kind this works on. The copies and the bridge script get explicit modes,
because whoever may rewrite the script chooses what the payload's profile is entered to run.

The store's `tools/bwrap`, which the `warden-bwrap-<id>` attachment names, belongs to the launching user, and warden
leaves it in their reach. A profile-attached bwrap, the distribution's `bwrap` profile and `warden-bwrap-<id>` alike,
runs code that user hands it through `LD_PRELOAD` or `LD_AUDIT` with that profile's `userns` and `mount` allowances,
because attaching a profile to an exec from an unconfined task does not put it in secure mode. That user can therefore
already lift the user namespace restriction through `/usr/bin/bwrap`, and the per-session copy adds nothing beyond it. A
payload never reaches the store's `tools` directory, which no bind puts in its namespace. What it finds at the store's
path is what bwrap makes for the binds of its own target and payload shells: the store holds only its own entry, which
holds only `session` with those two files, so neither its own `tools` directory and gate nor another live session's
entry, `tools` directory and gate are there
(`toolsDirectoriesAndGatesOfItsOwnAndOfAnotherLiveSessionAreUnreachableFromaSandboxWhoseStoreHoldsOnlyItsOwnBinds`).
That every exec it makes goes through the stack is held by no test.

> `HostToolChecksTest`, `HostToolsTest`, `LaunchHostToolsTest`: the checks, the refusals and their
> order through a scripted file system and real files,
> `bothPlumbingExecutablesAreBoundReadOnlyIntoTheBridgeDirectoryAfterEveryMountOfTheCaller`,
> `namesSocatByAbsolutePathSoTheSandboxDoesNotResolveItFromPath`,
> `givesEverySessionFourNamesNoOtherSessionShares` for the profile names alone,
> `concurrentSessionsEachEnforceTheirOwnRulesAndNeitherSeesTheOthers`,
> `oneLauncherChecksTheToolsAgainAtItsNextLaunch`, `sudoTheUserCanRunButNotReadPassesOnItsSetuidRootStatAlone`,
> `shaGivenForToolInRootsTreeIsKeptSoTheCopyIsChecked`, `helperPathDirectoriesAreTheOnesTheInstalledHelperSetsAsItsPath`,
> `hopOnRemoteOrClusterFileSystemIsRefusedForToolTakenAsItIsAndTakenForToolCopiedBySha256`,
> `copyOfSourceThatGivesItsBytesOnceIsHashedOnTheBytesItWrote`,
> `entryThatVanishesBetweenTheListingAndItsReadIsSkippedAndTheSessionsOwnFourAreStillRequired`,
> `LoadedProfilesEnforcementTest` in Lima for two launchers of one JVM and the load and unload read against a list,
> `HostToolsEnforcementTest` in Lima for the planted `PATH`, the stock chains, a link into root's tree,
> a group write bit and a FUSE mount, `statfsReadsTheMagicOfProcAndSysfs`, and the embedder
> `first-thread-ends` row of `PayloadDeliveryEnforcementTest`.

## The pattern alphabet

A clause is one unquoted, comma-terminated line, so a path interpolated verbatim can end its own
clause: a space is read as the start of a mode, a line break ends the clause, and a bare backslash
still loads and lands the rule on another directory. Every byte outside letters, digits, `/`, `.`, `_`
and `-` is written as AppArmor's fixed-width octal escape, per byte of the UTF-8 encoding because a
path is a byte string to the kernel and the parser, and fixed-width so a following digit stays
unambiguous. Escaping everything instead would rename most paths, since AppArmor reads a backslash
before a letter as its own escape. A body carrying only these escapes holds no brace, which is the
invariant the privileged helper's bound rests on.

Every pattern is made absolute, because the grammar requires it. That collapses `**/x` and `/**/x`
into one clause, see [limits.md](limits.md).

> `escapesSpacesInsteadOfLettingThemEndTheClause`,
> `escapesBackslashesInsteadOfLettingAppArmorReadThemAsAnEscape`,
> `escapesEachByteOfNonAsciiCharactersSeparately`, `leavesPathsMadeOnlyOfInertBytesExactlyAsTheyWere`,
> `carriesTheBraceInThePathWithoutPuttingOneInTheBodyThePrivilegedHelperReads`,
> `enforcesRulesOverDirectoriesWhoseNamesNeedEscaping`

## The reason comment and signals

A rule's reason follows a comment marker, which is not inert: a line break would let what follows be
parsed as profile syntax, a brace would close the block the helper opened, and the parser honours an
`include` inside a comment. All three are refused.

An enforcing profile with no signal rule denies the signals a JavaScript runtime uses to suspend its
own threads, with a failure that names nothing actionable. The allowance is scoped to this profile's
own label, in the bare spelling and in the stacked one a real launch takes, which has to be the
component-sorted label the kernel renders with all four names. A label with one member more or fewer than
the rule names loses the payload its signals to its own children. The base abstraction names the grants
profile alone in its `ptrace`, `signal` and `unix` peers, and a payload's peers answer it as they did under a
label of three names: its own children take signals, a trace of one and a signal to the namespace's init are
refused. The signals a JavaScript runtime needs are in the unheld section.

> `rejectsReasonContainingLineBreak`, `permitsSignalsWithinThisProfileAndNoWider`,
> `rendersTheStackedLabelInTheOrderTheKernelSortsItInto`, `payloadEndsItsOwnChildByaSignal`,
> `childIsSignalledUnderThePairAndNotWhereTheRuleNamesTheGrantsProfileAlone`,
> `everyPeerAnswersaPayloadAsItDidWhenItsLabelHeldThreeNames`

## The session policy and its store

An interrupt of the launching thread before the byte refuses the launch with `SandboxLaunchInterruptedException`, whose
cause is the interruption, and keeps the thread's flag. The waits warden can leave cleanly end at it: the session
start's wait, which abandons that start as its bound does, and the capture's, which kills the init through its pidfd
and then waits for the outer within its bound, and the wait of up to 500 ms for the backend of an `EMBEDDED` terminal
whose root ended. The steps whose halfway stop would leave something behind finish first,
then the launch refuses and releases them: the sudo load, which is unloaded at once rather than left to a sweep, the
writes of the session's files and the proxy's start. An interrupt after the byte changes nothing. A
`Future.cancel(true)` that lands after the byte drops the process the launch returned, and
`CompletableFuture.cancel(true)` never interrupts its worker, so an embedder closes what a cancelled launch task
returned.

> `LinuxLaunchInterruptEnforcementTest`: `interruptWhileTheSessionsStartIsBlockedRefusesAtOnceKeepsTheFlagAndReleasesTheSessionOnceThatStartEnds`,
> `interruptWhileTheCaptureWaitsForAnInitRefusesAtOnceEndsTheOuterKeepsTheFlagAndLeavesNoSession`,
> `interruptWhileTheSudoLoadIsWaitedForLetsTheLoadEndThenRefusesUnloadsAtOnceAndKeepsTheFlag`, whose interrupt lands
> while `sudo` runs the load,
> `LaunchGateEnforcementTest`: `interruptedLaunchOfAnOuterThatNeverCarriesTheLabelIsRefusedAtOnceAsInterruptedEndsTheOuterAndKeepsTheFlag`,
> `PayloadDeliveryEnforcementTest`: `interruptAtAnyMomentAfterTheStartOfLaunchWithLargeEnvironmentRefusesOnlyAsInterruptedAndKeepsTheFlag`,
> `PrivilegedProcessesTest`: `loadCommandOnAnInterruptedThreadRunsToItsOwnEndAndKeepsTheStatusForTheLaunchToRefuse`,
> `SandboxProxyInterruptionTest`: `theProxySharedByLinuxAndMacOsFinishesAnInterruptedStartAndKeepsTheFlagForTheLaunchToRefuse`,
> `EmbeddedFastExitTest`: `interruptionWhileResolvingTheEndedBackendRefusesAsAnInterruptedLaunchAndKeepsTheFlag`

One session loads four profiles as a unit: a confinement profile attached to the session's own bwrap
copy, which lets an unprivileged bwrap build its namespaces, a capability-stripping profile stacked
with it, and the caller's two, which the payload shell transitions into. warden starts nothing unless
the kernel lists all four in enforce mode, and with the denies removed after that check no transition
into the payload shell runs. Removing them belongs to
the session directory
rather than to a handle from the load: a load that timed out, or whose JVM died, after the kernel took the policy leaves no
handle, and the profiles would outlive every session. So closing a session removes the policy its
own directory names, by name, whether or not the load reached the kernel, because the profile the
kernel holds outlives the file it was parsed from. A load whose outcome is
unknown, because it timed out, is not removed at once: the session is abandoned
with its lock released, and a later sweep reclaims it. Nothing is shared between
sessions, so nothing needs a lock across them, and nothing outside warden's own state directory is
written or reloaded.

Each session is a directory under one fixed store with a lock file and an owner record beside it, taken
before the directory exists. The directories are created owner-only, because they hold what the kernel is
about to run and the process's umask is not warden's to trust. A sweep reclaims every session whose lock and
owner are gone, because a profile whose session is gone would otherwise stay loaded until reboot with its attachment
path a grant to whoever recreates it. The sweep's owner is gone, so its close is what kills what is left.

The first open of a JVM sweeps on its own thread, because a consumer failing on that sweep has to reach the launch. So that
launch can pay for it: the worst cost is the sweep's bound of 5 s plus one session's scan and unload, the
scan bounded at 2 s and the unload by the default privileged command timeout of 3 min. A JVM that lives for days would otherwise never
sweep again, so an open at least 60 s after the last sweep ended starts one on a daemon thread, which no launch waits for.
Sessions this loader kept go last, so one that will not die cannot starve the rest. A kept session's report comes again
on each retry that reaches it, to the consumer of whichever open started that sweep.

The session ends when the pid-namespace init has ended, not when the outer bwrap has. With `--unshare-pid` the outer
bwrap exits as soon as the payload's top process exits, while the init and the rest of the namespace run on until the
init's parent-death kill is scheduled: after a natural exit, members can still run user code once the outer was reaped,
and an init kept off the CPU holds that window open longer, which no test holds. So the launch captures the init and
holds a pidfd of it, and `isAlive()`, `waitFor()` and `exitCode()` follow it as well as the outer. The init counts as
ended when a poll of the pidfd is readable, which the kernel gives once the init has ended, and an init ends only after
the rest of its namespace has. A poll that fails is no end, and the first one in a session goes to the diagnostics
consumer. The pidfd was chosen over the init's `/proc/<pid>/stat` and over a `ProcessHandle` because both need a free
descriptor at the moment they are asked: at the descriptor limit the stat cannot be opened and the JDK cannot take a
handle, so neither the end nor the kill could be told, while a pidfd taken at the launch is signalled and polled without
one. `ProcessHandle` also cannot tell a zombie that is not the JVM's child from a live process on JDK 25. When a JVM
first sets up its session ends, warden loads the classes listed in `LinuxSessionEnds.preload`. A class the JVM loads for
the first time must open its class file, which fails at the descriptor limit, and a session end that fails there could
leave the session's processes running and its policy loaded. So the paths a row runs open no class file at the limit.
The forced, close, killed-before-capture, exhausted-capture, exhausted-open, preload and unlabelled-end paths, and the
refusal of a launch whose sandbox ended before its init was captured (`endedRefusal`), are held at the limit, and the
privileged wait of an unload, ended and timed out, is held after the preload. No row holds any other path or branch,
such as a non-zero unload exit or an interrupted wait, nor the list entry of `PrivilegedOutcomeUnknownException`.
`CaptureRefused`, `CaptureWait`, `CaptureTiming` and `PollBackOff` are on the list and held by no row either, because
every capture loads them before any path can reach the descriptor limit. `SampledClock`, `ExitWait`, `ExitWaitOutcome`
and `InterruptRecord` are held by
`privilegedWaitOfTheUnloadLoadsNoWardenClassWhetherItEndsOrTimesOutOnceThePreloadRanAndTheLaunchUsedPrivilegedProcesses`,
because the unload's wait uses them.

> `SessionEndKernelEnforcementTest.everyPathAtTheDescriptorLimitLoadsNoClassOfItsClassPathOnceTheLimitIsReached` in
> Lima, `LinuxSessionEndsPreloadTest`.

The capture reads `/proc/<outer>/task/<outer>/children` and takes the child whose `NSpid` has more than one entry and
an innermost 1, refusing a zombie there at once. It opens a pidfd of it, then reads its stat, its `NSpid` and its
AppArmor label by number, and polls the pidfd once. It accepts only when the reads after the open still show a
namespace init with the start tick read before it, not a zombie, a clean poll, and the session's own label in
`(enforce)` mode. The clean poll is what makes those reads describe the pidfd's process, since a number is not reused
while its process lives. The label decides rather than the parent, because a payload that exits at once lets the outer
exit and be reaped before the reads, and then the init's parent is no longer the outer while it is still this
session's init. No read of the outer's own label decides anything, so an outer whose profile did not attach is refused
by its init's label at once rather than at the bound. A refused init is killed through the pidfd, a read after the
open that failed included, since a read that fails at the descriptor limit tells nothing about whether the init lives.
The exception is a clean poll that ties reads showing another process: a start tick other than the one captured,
whatever its label read, or a label that was read and is not this session's on a process that is not the outer's own
init by its `NSpid`, its tick and a parent equal to the outer. That process is not warden's to kill, so it is refused
without a kill. A refusal before the pidfd is open kills nothing through it. The launcher's forced destroy of the tree
it started ends the outer and its descendants while the outer lives, and an init an ended outer left behind is outside
that tree, so the session close's scan ends it. A read that fails while the outer still runs refuses and names the
error, rather than waiting out the capture's bound. A launch whose init cannot be captured within
`SandboxTimeouts.payloadStart` fails and leaves nothing, because a sandbox whose end cannot be told is not started.

The payload waits in its loader for one byte on descriptor 4, which the launcher writes as the last act of a launch,
after the started report. Descriptor 4 is the read end of a FIFO, `tools/gate` in the session's store entry beside
`start` and `bwrap`, which only its owner reads and writes (`gateIsaFifoBesideTheToolsThatOnlyItsOwnerReadsAndWrites`).
Before it starts the outer, the launcher makes it and opens a read-write end and a write end of it
(`launchOfCapturedLiveInitDropsTheLaunchersReaderOnceCapturedAndLetsItsGateGoAfterTheStartedReportWritingNothingToItsInput`,
`launchRefusedBeforeItsStartMakesNoGate`). Both ends are close-on-exec, which is held by no test: a child the JDK starts
closes every descriptor above 2 before its exec, so the flag matters only for a fork the JDK does not make. The start
program closes every descriptor above 2, seals the environment at descriptor 3, then opens the FIFO, named from its own
path as `bwrap` is, at descriptor 4 without blocking, makes it block, and becomes bwrap
(`outerGetsOnlyTheFixedEntriesAndTheFirstPwdAndHomeAndTheSealedEntriesOfEveryVariableInTheirOrder`). A writer of the
gate that reached the outer is closed before that open, so the loader still ends on a gate closed without the byte
(`writerOfTheGateLeakedIntoTheOuterIsClosedBeforeTheGateOpensSoTheLoaderEndsOnaGateClosedWithoutTheByte`). A gate
missing at the start ends the start program with 117, which the launch's refusal names
(`launchWhoseGateIsGoneBeforeTheStartIsRefusedNamingTheTrampolinesExitAndLeavesNothing`,
`missingGateStartsNothingAndSaysItsErrno`). bwrap passes descriptor 4 to its init and its command, and its outer and
init close their own once they forked, the bridge closes it for socat and sleep, and the loader closes it before its
final exec. So before the payload only the bridge and its forks hold it, neither bwrap's outer nor its init, and no
process of the session holds it once the payload runs
(`oneBridgeWithItsForksAloneHoldTheGateBeforeThePayloadNeitherBwrapsOuterNorItsInitNorSocatOrSleepAndNoProcessOnceItRuns`,
`everyPlumbingCommandRunsWithoutTheEnvironmentAndGateDescriptorsAndOnlyTheLoadersExecKeepsThemInEveryShape`,
`payloadHoldsNeitherTheGatesDescriptorNorTheEnvironmentsWhileItHoldsItsOwnStandardOnes`,
`finalShellHoldsNoDescriptorOfTheEnvironmentNorOfTheGate`). `SandboxedProcess` exposes no input stream, so the payload's
descriptor 0 is a pipe whose write end only warden's own `Process` holds, and warden writes nothing to it. Bytes written
to it before the byte release nothing and reach the payload once it runs
(`bytesWrittenToTheOutersInputBeforeItsGateReleaseNothingAndReachThePayloadOnceTheGateLetsItGo`,
`bytesOnTheInputLetNothingGoWhileTheGateIsOpen`,
`payloadReadsExactlyTheBytesWrittenToItsInputRightAfterTheLaunchReturned`). Once the capture returns, the launcher
closes its read-write end and removes the gate's path, so the gate has a name only from its making to the capture, while
the ends already open keep working (`gatesPathIsGoneOnceTheLaunchReturnedWhileItsPayloadRunsOnTheByte`,
`readerHoldingTheGateGetsTheOneByteAndThenItsEndAfterTheLaunchersReaderAndTheGatesPathAreGone`). Every refusal and
failure after the start closes both ends unwritten
(`launchOfCapturedLiveInitDropsTheLaunchersReaderOnceCapturedAndLetsItsGateGoAfterTheStartedReportWritingNothingToItsInput`,
`launchWhoseStartFailsClosesItsGateWithoutTheByte`,
`launchRefusedAtItsCaptureClosesItsGateWithoutTheByteAndWritesNothingToItsInput`,
`launchWhoseInitCannotBeCapturedClosesItsGateWithoutTheByteAndWritesNothingToItsInput`,
`launchWhoseStartedReportFailsClosesItsGateWithoutTheByteAndWritesNothingToItsInput`). Before the byte the launch waits
until the captured init's `/proc/<init>/wchan` reads exactly `do_wait` or `kernel_wait4` and the flags of its
`/proc/<init>/stat` lack PF_EXITING (0x4), both read in one poll, wchan first. bwrap's init arms its parent-death signal
after it forks bwrap's command process and before its first wait, so an init stopped between the two can outlive a
killed outer and one stopped in its wait does not (`InitParentDeathOrderEnforcementTest`). Through the launch, an init
stopped at the capture's first wchan read is never let go and runs no payload though its outer dies at the byte
(`initStoppedAtTheCapturesFirstWchanReadIsNeverLetGoAndRunsNoPayloadThoughItsOuterDiesAtTheByte`), and an init stopped
alone before it arms is refused for no progress
(`stopOfTheInitAloneWhileTheLauncherSamplesIsRefusedForNoProgressWithNoPayload`). The match is exact, because other wait
symbols, `do_wait_intr_irq` among them, show while the init still sets up. The flags are read because an init that is
ending waits for the rest of its namespace in `do_wait` too, outside any system call. A wchan of `0`, which an init
inside its wait also reads while it runs, a missing file or any other symbol keeps the launch waiting until a bound
refuses it. An outer that has ended, a wchan or stat read that fails other than by the file being gone, and a failed
poll each refuse at once and kill the init through its pidfd, because after any of them the launch can no longer follow
the init it saw, even where a later read would show it armed
(`initWhoseWchanReadFailsOnceAtTheDescriptorLimitBeforeItWaitsIsRefusedAtOnceAsNoLongerFollowable`). An interrupt of the
launching thread ends the capture's wait at its next poll: the init it found is killed through its pidfd, the 100 ms
wait for the outer that a refusal names still runs, and the flag is kept
(`captureOnAnInterruptedThreadIsRefusedAtItsFirstPauseBeforeAnyInitAppearsAndKeepsTheStatus`,
`captureWhoseTaskIsCancelledWhileTheInitHasNotArmedIsRefusedKillsTheInitThroughItsPidfdAndKeepsTheStatus`,
`interruptedWaitForAnInitThatHasNotWaitedIsRefusedAtOnceKilledThroughItsPidfdAndKeepsTheStatus`,
`interruptedWaitIsRefusedBeforeItsOuterEndsKilledThroughItsPidfdAndKeepsTheStatus`,
`interruptArrivingDuringaPauseIsRefusedAtThatPauseWaitsForTheOuterAndNamesItsExit`,
`interruptArrivingDuringaPassesReadsIsRefusedAtItsNextPauseWaitsForTheOuterAndNamesItsExit`,
`interruptedWaitParksNoLongerThanOnePauseBeforeItsRefusalAndKeepsTheStatus`). `/proc/<init>/syscall` is not read: the kernel
opens it in ptrace attach mode, so Yama's `ptrace_scope` 3 would refuse every launch. wchan and stat are read mode, and
no file the launch reads needs ptrace attach. The launch then reads the init's stat again and requires the outer as its
parent, the start tick it captured and no zombie, then polls the pidfd clean, which ties those reads to the pidfd's
process. Every failure on the way kills the init through its pidfd and refuses, saying warden let no payload go: an
outer or an init that ended, a parent other than the outer, a changed tick, a readable or failed poll, and either bound
passing, which names the bound and the last wchan and flags read. Both waits, for the init to appear and for it to arm,
share one back-off: a poll every 100 us for the first 20 ms of the capture, then the interval doubled at each poll up to
5 ms (`PollBackOffTest`,
`bothWaitsShareOneBackOffThatPausesOneHundredMicrosecondsWhileTheLaunchIsYoungThenDoublesToFiveMilliseconds`), so a long
mount setup costs the launching thread one poll per 5 ms instead of one per 100 us. A refusal adds that this launch
cannot tell when the sandbox ends only where a read needed to follow the init failed.

Two bounds end the wait. `SandboxTimeouts.payloadStart` bounds the wait for the init to appear, from the capture's start
right after bwrap starts, and then the time the init goes without its CPU time changing, fields 14 and 15 of the stat
each poll already reads. It defaults to 63 s and lies between 1 s and 600 s. A busy setup's CPU time changes well within
payloadStart, so 63 s refuses only a setup that makes no CPU progress for that long, and leaves a setup that waits on
I/O its time (`setupThatKeepsTheInitBusyPastSmallPayloadStartIsAcceptedWithItsPayload` holds a busy setup at a
payloadStart of 5 s). Progress is CPU time alone: a mount waiting on a hard NFS or CIFS server, or on a FUSE daemon that
answers just in time, wakes the init and moves its context switches and its wchan for ever while its CPU time stays
flat, so counting those would wait without end
(`initWhoseContextSwitchesRiseWhileItsCpuTimeStaysFlatIsRefusedAtPayloadStart`,
`wchanThatKeepsChangingWhileTheCpuTimeStaysFlatIsNoProgressAndIsRefusedAtPayloadStart`, and on a kernel
`setupWhoseInitWaitsOnFuseServerThatAnswersEveryTwentySecondsIsRefusedForNoProgressAtPayloadStart`). A stat that is
missing counts as no progress
(`initWhoseStatIsMissingWhileItsPidfdStaysCleanMakesNoProgressAndIsRefusedAtPayloadStart`). Both bounds and the wait for
the init count sampled time, not wall time: each poll adds the time since the last one, but at most a step of 250 ms or
an eighth of payloadStart, whichever is smaller
(`everyGapOfTwelveSecondsCountsAtMostTwoHundredFiftyMillisecondsWhereAnEighthOfPayloadStartIsMore`). A stop of the
launcher's job stops the init with it, because bwrap starts no session of its own, so the first poll after the continue
reads the init's CPU time unchanged. Counted in full, that gap would refuse the launch. Counted as one step, it loses no
launch to a job stopped for any length or to a starved launcher
(`stopOfTheLaunchersJobOnceTheCaptureSampledTheBusyInitForLongerThanPayloadStartIsAcceptedWithItsPayloadAfterTheContinue`,
`stopOfTheLaunchersJobOnceSampledForLongerThanPayloadStartAtItsFloorIsAcceptedWithItsPayload`,
`stopOfTheLaunchersJobOnceSampledIsAcceptedWithItsPayloadWhenTheLauncherContinuesBeforeTheRestOfItsJob`,
`flatGapOfTwelveSecondsInTheSamplingCountsOnlyItsStepSoTheInitIsCapturedOnceItWaitsAtPayloadStartOfOneSecond`,
`flatGapOfTwelveSecondsWhileNoInitHasAppearedCountsOnlyItsStepAgainstPayloadStartOfOneSecond`,
`setupCeilingCountsOnlySampledTimeSoGapOfTwelveSecondsCostsOneStepOfIt`). A TSTP, which a terminal's ^Z sends, stops the
launcher and not the init, which as a namespace init ignores it
(`tstpOfTheLaunchersJobOnceSampledLeavesTheInitSettingUpAndIsAcceptedWithItsPayload`). The cost is a late refusal: under
gaps longer than the step, a stalled setup is refused after payloadStart stretched by those gaps over the step
(`setupStalledOnFuseServerWhileTheLauncherIsStarvedIsRefusedAtPayloadStartStretchedByItsSamplingGapsWithNoPayload`,
`busySetupWhileTheLauncherIsStarvedIsAcceptedWithItsPayload`). A smaller step only stretches that further and never
loses a launch (`samplingGapsBelowTheStepCountInFullSoAnInitWithoutProgressIsRefusedAtPayloadStartOfOneSecond`), and a
larger one would let a single stop spend the whole of a short payloadStart, which the twelve-second gap at payloadStart
1 s above holds. An init stopped alone while the launcher keeps polling makes no progress and is refused
(`stopOfTheInitAloneWhileTheLauncherSamplesIsRefusedForNoProgressWithNoPayload`), because counting a stopped init as
held would let any process of the user hold a launch until the ceiling. `SandboxTimeouts.setupCeiling` bounds the whole
wait in the same sampled time from the capture's start, however busy the init is, because a busy setup can go on far
past any fixed figure (`setupThatKeepsTheInitBusyPastSmallSetupCeilingIsRefusedNamingTheCeiling`). That bwrap reads the
whole mount table for every bind, so that the setup grows with the host's mounts times the declared ones, is held by no
test. It defaults to 1554 s (`setupCeilingDefaultsToFifteenHundredFiftyFourSeconds`). It lies between payloadStart
and 24 h, and is refused below payloadStart. The cost of the CPU rule: a setup that works but waits on slow I/O,
burning under one tick of CPU in payloadStart, is refused at payloadStart, and the refusal names it. bwrap mounts every
declared path before it forks its command process, so `launch()` returns only after the whole mount setup. That is the
cost of letting only an armed init go. A short bound only refuses and a long one only waits, so no value of either
switches a protection off.

So a launch is decided at the byte. An end before it is refused, naming the outer's exit code once the outer has ended,
which a refusal at the byte, like every other refusal, waits up to 100 ms of sampled time for
(`launchWhoseOuterEndsWithinTheWaitAfterItsByteFailedIsRefusedNamingThatExit`,
`bwrapWhoseSetupFailsIsRefusedNamingItsExitOneWhileTheSameLaunchWithoutTheFailingBindRunsItsPayload`,
`outerKilledBeforeTheCaptureIsRefusedRunsNoPayloadAndLeavesNothing`). A stop of the JVM during the byte refusal's wait
counts at most one step, so the refusal still names the exit
(`byteRefusalWhoseExitWaitIsStoppedForTwelveSecondsCountsOneStepOfItAndStillNamesTheOutersExit`), and the 100 ms bound
itself is held by no test. A refusal that killed the init through its pidfd can name 137, the outer's exit after that
kill. An end between the final poll and the byte fails the write once no process of the sandbox holds the gate's read
end, since the launcher's own read-write end is closed by then, and the launch is refused with the init killed through
its pidfd
(`sandboxEndedAfterTheCaptureAndBeforeTheByteIsRefusedRunsNoPayloadAndLeavesNothingWhileTheSameLaunchUnendedRunsIt`,
`launchWhoseOuterHeldItsGateAndEndedBeforeTheByteIsRefusedNamingItsExitAndKillsItsInitThroughItsPidfdFirst`,
`byteAfterTheLastReaderEndedFailsWithEpipeOnceTheLaunchersReaderIsDroppedAndIsTakenWhileItIsHeld`). An end after it is
accepted with its exit code, and these ends can come after the byte with no payload run: bwrap's own setup of its
command process, exit 1, the network bridge's readiness, exit 1 after up to 10 s, the loader's refusals, 64, 70, 72 to
78 and 126, and a kill that lands after the byte and before the payload's first instruction, 137. The loader's 71, its
end on a gate closed with no byte, follows a refusal or a launcher that died before the byte, so no accepted launch
shows it. So an accepted exit 1 can be bwrap's or the bridge's as well as the payload's, and no test tells them apart. A
launch killed around the byte runs its payload only when it was let go
(`outerKilledWithinThreeMillisecondsOfItsStartRunsNoPayloadUnlessItsLaunchLetItGoAndLeavesNothing`).

An `EMBEDDED` launch takes the same gate. The embedder's `EmbeddedTerminalStarter` starts the same start program on its
own PTY, so descriptor 0 is that terminal and never carries the byte, and bytes typed on it before the release let
nothing go and reach the payload after it. The bridge runs the loader with `--terminal`, and once the byte came the
loader ignores SIGTTOU, makes its own process group, gives that group the terminal's foreground with `TIOCSPGRP` on
descriptor 0, puts TSTP, TTIN and TTOU back to their defaults and execs the shell as for `NONE`. So the payload leads a
group in the terminal's foreground, which Ctrl-Z stops and a resume continues, under any POSIX shell, and it gets the
three signals at their defaults even when the embedder started it with them ignored. The final shell runs with `-c`,
not interactive, so it reads no interactive startup file: not `ENV` under a POSIX shell, not `~/.bashrc` under bash.
bash still sources a `BASH_ENV` that the caller put into the payload's environment, as it does for `NONE`, inside the
sandbox. A failure of those steps ends the loader with 76, 77 or 78. Inside the pid namespace the outer's session and
group read as 0, so a shell's own job control cannot take the terminal there, which is why the loader does it.

A root that ended after the capture and before the byte is refused by name, "ended after warden captured its init and
before warden let the payload go", and no byte is written. A root that ended before its init could be read is the
capture's refusal. Neither lets a payload go.

> `LinuxEmbeddedGateEnforcementTest`: `bytesTypedOnTheTerminalBeforeTheReleaseLetNothingGoAndReachThePayloadAfterIt`,
> `payloadOnTheTerminalHoldsNeitherTheGatesDescriptorNorTheEnvironmentsWhileItHoldsItsOwnStandardOnes`,
> `payloadOnTheTerminalLeadsItsOwnGroupAndHoldsTheTerminalsForegroundUnderaPosixShell`,
> `payloadOnTheTerminalIsStoppedByControlZedAndGoesOnOnceResumedUnderaPosixShell`,
> `payloadOnTheTerminalIsStoppedByControlZedThoughItsAncestorIgnoredTheStopSignal`,
> `payloadOnTheTerminalGetsTheJobControlSignalsAtTheirDefaultsThoughItsAncestorIgnoredThem`,
> `payloadOnTheTerminalReadsNoInteractiveStartupFileUnderaPosixShell`,
> `payloadOnTheTerminalReadsNoInteractiveStartupFileButTheBashEnvItsCallerGaveUnderBash`,
> `embeddedLaunchWhoseRootEndedAfterItsInitWasCapturedIsRefusedNamingThatEndAndLetsNoPayloadGo`,
> `embeddedLaunchWhoseRootEndedBeforeItsInitWasCapturedIsRefusedAndLetsNoPayloadGo`,
> `PayloadLoaderBinaryTest`: `terminalRoleWhoseInputIsNoTerminalStartsNothingAndSaysTheForegroundWasRefused`,
> `terminalRoleWhoseSignalTheKernelRefusesToSetStartsNothingAndSaysSo`,
> `terminalRoleWhoseGroupTheKernelRefusesToMakeStartsNothingAndSaysSo`,
> `terminalRoleTouchesNoTerminalBeforeTheGatesByte`, `terminalRoleWithTheFinalShellGivenAsRelativePathStartsNothing`

`--die-with-parent` ends an `EMBEDDED` session when the thread that forked the outer command ends, and that fork is the
embedder's. `EmbeddedTerminalStarter` says what this asks of it: fork on the calling thread, which is warden's
session-start thread and lives as long as the JVM, or from a helper process that ends with the JVM. A helper that outlives
a JVM killed with `SIGKILL` keeps the session running, still confined, until the helper ends. warden does not hold this
for any embedder by itself: a watcher inside the sandbox would be a process the payload can signal, and one outside it
would have to stand in bwrap's place as the terminal's root and change the terminal's job control. Either way nothing
but the next sweep removes the session's directory and policy, and the row holds that the sweep leaves nothing of either
session (`LinuxEmbeddedJvmDeathEnforcementTest#embeddedSessionWhoseBackendEndsWithItsJvmEndsOnceThatJvmIsKilledWhileaBackendOutlivingItKeepsItRunningAndTheSweepReclaimsBoth`).

Once the byte is written, a killed outer ends the init by its parent-death signal, and a launcher killed right after the
byte leaves no process and a session the next sweep reclaims
(`launcherKilledRightAfterItLetThePayloadGoLeavesNoProcessAndItsSessionIsSwept`). Without `--die-with-parent` an outer
killed once the init waits leaves the init behind, which is how
`initLeftWithoutItsOuterOnceItWaitsIsRefusedAndEndedThroughItsPidfdWhileTheSameLaunchUnkilledRunsItsPayload` holds the
parent check, and how the descriptor-limit row builds an init that outlives its outer. A payload whose launcher died
before the byte never runs, which keeps it from running on after another JVM unloaded its policy. The byte is guarded
against the payload, not against host processes that hold the user's rights. Such a process can open the gate by its
path and write the byte before the init has armed, and the payload then runs without the launcher's checks, still inside
its profile and namespaces
(`outerThatCarriesTheLabelOnlyAfterFiftyMillisecondsAndEndedBeforeTheCaptureIsRefusedAndLeavesNothing` writes it so
before the capture). Opening the launcher's ends through `/proc/<jvm>/fd` does the same, which is held by no test. One
that holds a writer of the gate keeps a held start waiting until it lets go, and the payload of a launcher killed
meanwhile never runs
(`siblingHoldingTheGateOfKilledLaunchersHeldStartRunsNoPayloadAndItsSandboxEndsOnceTheSiblingLetsGo`). The payload
reaches neither the gate's path nor the store's tools directory, which no bind puts in its namespace
(`toolsDirectoriesAndGatesOfItsOwnAndOfAnotherLiveSessionAreUnreachableFromaSandboxWhoseStoreHoldsOnlyItsOwnBinds`,
`outerIsGivenTheSessionsToolsDirectoryOnlyAsItsProgramAndBindsNothingOfIt`). That it reaches none of the launcher's
descriptors, being in a pid namespace of its own, is held by no test.

`destroyForcibly()` shuts the TERM gate, kills the init through its pidfd, then the outer, and does not wait: blocking
it on the end would hold its caller for as long as a starved init keeps its own kill pending. The init's death ends
every process of its namespace. `close()` sends the same kill after its TERM round on every call and waits up to 2 s
for the pidfd to turn readable and the outer to end.

No payload starts before the launcher has captured the live init under this session's label in enforce mode while it
holds the session lock, because a payload that outlives the unload runs unconfined in effect, whatever its label
shows. That is a statement about payloads and about warden's own events. warden's own init and socat can be left
unconfined when the launcher dies while the sandbox starts, and a process of the same user can write to the session's
gate, so it holds against neither. A lock taken by the starting program would make it true of every
process, and is not taken. Removing all four profiles leaves its tasks reading `unconfined` or
`unconfined//&warden-unpriv-<id>`, and `warden-unpriv` grants every file, so the payload reads what its rules denied.
`rootRemovalUnderaLiveSessionLiftsItsDenies` holds this through a root `apparmor_parser -R`, which only a test does.
The helper's own `unload` removes nothing while a task of the session lives, whichever pid namespace asks.
It answers 75 when a step that can see one of its tasks decides (`unloadOfaLiveSessionAnswersCarryingAndItsDenyHolds`),
and 77 when no step can decide, as from another pid namespace without a unit
(`handUnloadFromaFreshPidNamespaceKeepsaLiveSessionWithAndWithoutaUnit`).
[linux-apparmor-policy.md](linux-apparmor-policy.md) names the steps. So only `BwrapSession.close` unloads, the sweep and a failed launch included. A failed or abandoned launch that
finds no carrier keeps the session while the process it started has not ended, because that process carries no label
until it is bwrap and could become it after the unload. When no pidfd of that process could be opened, warden reads it
through its `ProcessHandle`, which cannot tell an exited, unreaped process from a live one, so the kept line says that
the process could not be confirmed ended. `BwrapSession.close` first finds the session's processes
through `/proc`, kills the pid-namespace init first, and waits until no live task carries the id. The namespace is the
proof: with its init gone the kernel takes the rest, so a fork chain has nothing left to outrun, and no claim rests on
how fast a pass over `/proc` is. The label finds the init and checks the result.

What bites in that scan:

- A task in `Z` does not count, or a JVM that is pid 1 of a container and never reaps would hold every session. A live
  worker under a `Z` leader does count, so it reads `task/*`.
- The `ProcessHandle` comes before the label and the kill goes through it, because the handle checks the start time. In
  the other order a reused pid takes the kill. A pid with no handle is decided by its `/proc` entry: gone, or another
  label, or a zombie, is no member, and a live task carrying the session's label refuses the scan by its pid. A missing
  handle is what the JDK gives when it cannot read the pid's stat, under `EMFILE` for one, and that does not show the
  pid gone.
- Labels are read by their components, never by substring, so a longer name holding the id matches nothing.
- It backs off 1 to 10 ms between passes up to 2 s, and every pass kills what it found before it checks the bound, so
  a pass slower than the bound never ends in "the kill was refused" without a kill. A pass over every task, measured on a guest in a warm JVM, costs 1.3 ms
  at 128 processes, 1.9 ms at 229, 10.7 ms at 1129 and 43 ms at 5129. The first pass in a JVM measured 10 to 24 ms under 250
  processes and 68 to 161 ms at 5129, so the first close of a short-lived launcher pays that.
- It refuses by name and at once when `/proc/self` is not this JVM's pid or when `/proc` or any label cannot be read.
  A JVM in a new pid namespace that kept the old `/proc` would otherwise land its kills on other numbers.

A session that cannot be proved empty is kept: profile and directory stay and a report of its own says the profile stays
loaded and why. That alone does not fail a close: once the init and the outer have ended, a scan that could not read
`/proc` leaves the end confirmed, unless an earlier scan after that end had found carriers. A failed launch that captured
no init has only the scan, and carries `NO_INIT_CAPTURED_AND_SCAN_REFUSED` when it could not read. `reclaimed` is
reported only after a clean scan and a successful unload. An unload the helper answers with 75 or 77 keeps the session the same
way (`SessionKeptByTheHelperTest`). A kept session costs
46 KiB of kernel memory, 193 KiB with a list of 214 denies, and 0.1 us per exec. A launcher in an AppArmor profile of its own needs a `signal` send rule for the session's labels and
read on `/proc/*/attr/apparmor/current` and `/proc/*/task/*/attr/apparmor/current`. Without the send it takes the 2 s and
keeps every session it closes, and without the read it refuses at once and keeps every session it closes. warden gives such
a launcher no other way out, since the helper unloads and does not kill.

The record, the pid with the start time from `/proc/<pid>/stat`, exists because a POSIX lock does not survive
a process closing any descriptor on the file, and warden may be loaded twice in one JVM, so state in a static
cannot stand across loaders. A live owner is therefore never taken from, with its lock or without it, and a second
loader's attempt reads the record and never opens the file. The kernel's raw start ticks are used because
`ProcessHandle`'s start instant moves between JVMs with the boot time they read. Start unknown means alive. A record
that cannot be read is a failure and the session stays. The lock file goes only after the release, so a losing
sweep never reports a false `could not lock`.

> `BwrapSandboxedProcessVerdictTest`: `confirmedEndWithAnUnreadableScanReturnsWithTheKeptLine`,
> `carriersSeenAfterTheConfirmationThrowUntilAnEmptyScanAndAnUnreadableOneKeepsThrowing`,
> `laterCloseKillsTheInitAgainAndThrowsAgainUntilItHasEnded`,
> `laterCloseKillsTheOuterAgainAndThrowsAgainUntilItHasEnded`.
> `LaunchVerdictTest`, for the launch that captured no init.
> `loadsAndRemovesExactlyTheFourProfilesTheSessionIdNames`,
> `eachTransitionRunsNoInstructionOfThePayloadShellOnceTheDeniesAreRemoved`,
> `launchWhoseDeniesAreRemovedAfterTheLoadWasCheckedRunsNeitherThePayloadShellNorThePayload`,
> `loadWhoseDeniesOnlyComplainIsRefusedWhereTheSameLoadInEnforceModePasses`,
> `liveTaskUnderOneOfTheNamesAloneKeepsItLoadedAndItsEndLetsTheUnloadRemoveIt`,
> `removesTheSessionPolicyOnCloseEvenWhenNothingEverHeldTheHandleToIt`,
> `closesTheSessionWhosePolicyNeverReachedTheKernel`,
> `createsEverySessionDirectoryReachableByItsOwnerAlone`,
> `createsTheSessionLockReadableByItsOwnerAloneEvenWhereOneWasLeftBehind`,
> `reclaimsTheProfilesAndFilesOfTheSessionNoOneIsHoldingAnyMore`,
> `leavesTheSessionAnotherProcessIsStillHolding`,
> `SessionProcessesTest`: `namespaceInitDiesFirstThenTheRestUntilNoneIsLeft`,
> `pidOneOfTheHostNamespaceIsNoNamespaceInit`, `itWaitsUntilTheProcessIsGoneAndKillsAgainMeanwhile`,
> `zombieCarryingTheLabelDoesNotCountAndIsNotKilled`, `liveWorkerUnderZombieLeaderCounts`,
> `workerCarryingTheLabelUnderLeaderOfAnotherLabelCounts`, `anotherSessionsProcessIsLeftAlone`,
> `handleIsTakenBeforeTheLabelSoReusedPidIsNeverKilled`,
> `pidWithNoHandleWhoseTaskStillCarriesTheLabelKeepsTheSessionNamingIt`, `pidWithNoHandleWhoseEntryIsGoneIsGone`,
> `pidWithNoHandleWhoseTaskIsZombieOrAnotherSessionsIsNoMember`,
> `processThatWillNotDieEndsAtTheBoundNamingItAndThePassesBackOff`, `interruptedCallerStillGetsTheAnswerAndKeepsItsStatus`,
> `procWhoseSelfIsNotThisJvmRefusesByNameAtOnce`, `procThatDoesNotExistRefusesByName`,
> `procWithNoLabelsRefusesRatherThanReadingEveryProcessAsGone`, `labelThatCannotBeReadRefusesAtOnceWithoutTheStall`,
> `passSlowerThanTheBoundStillKillsBeforeItSaysTheKillWasRefused`, `processWhoseTaskListIsGoneIsGoneAndNotKilled`,
> `passesBackOffFromTheShortestPauseAndNeverPastTheLongest`, `statedNumbersAreWhatTheScanRunsOn`, `labelIsReadByItsComponentsNeverByItsSubstrings`.
> `BwrapSessionReleaseEnforcementTest`: `failedLaunchLeavesNoLiveTaskCarryingTheSession`,
> `destroyForciblyThenCloseLeavesNoLiveTaskCarryingTheSession`, `payloadOfAnAbandonedSessionDiesToTheSweepBeforeItsProfileGoes`,
> `secondClassLoadersSweepThenAnotherJvmsLeaveTheLiveSessionRunning`,
> `liveWorkerUnderZombieLeaderCountsUntilTheCloseEndsIt`,
> `scanInPidNamespaceKeepingTheOldProcRefusesByNameWithoutTheStall`, `closeInJvmThatIsPidOneUnloadsPastTheInitItNeverReaps`,
> `waitForAfterTheForcedCallReportsTheEndOnlyOnceTheStarvedInitHasEnded`,
> `waitForAfterTheNaturalExitReportsTheEndOnlyOnceNoPayloadProcessRuns`,
> `forcedCallStraightAfterTheLaunchLeavesNoTaskOfTheSessionOnceWaitForReportsTheEnd`,
> `rootRemovalUnderaLiveSessionLiftsItsDenies`.
> `FastExitKernelEnforcementTest`: `sandboxThatEndsFastIsAcceptedWithItsExitCodeAndLeavesNothing`,
> `outerKilledBeforeTheCaptureIsRefusedRunsNoPayloadAndLeavesNothing`,
> `outerKilledWithinThreeMillisecondsOfItsStartRunsNoPayloadUnlessItsLaunchLetItGoAndLeavesNothing`,
> `launchWithNoReadableLabelIsRefusedWithoutWaitingForOneAndLeavesNothing`, `freshJvmLaunchesThreeHundredInstantExitsUnderLoadWithNoRefusal`.
> `LaunchGateEnforcementTest`: `launcherKilledWhileItsStartIsHeldRunsNoPayloadThroughTheUnloadOfItsPolicy`,
> `siblingHoldingTheGateOfKilledLaunchersHeldStartRunsNoPayloadAndItsSandboxEndsOnceTheSiblingLetsGo`,
> `outerThatCarriesTheLabelOnlyAfterFiftyMillisecondsAndEndedBeforeTheCaptureIsRefusedAndLeavesNothing`,
> `failedLaunchWhoseHeldOuterWasNotKilledAtTheDescriptorLimitKeepsItsSessionAndItsProfiles`.
> `SessionEndKernelEnforcementTest`: `forcedDestroyAloneAtTheDescriptorLimitEndsTheSessionThroughItsPidfd`,
> `closeAloneAtTheDescriptorLimitReturnsWithinTheGracefulWaitAndLeavesNothing`,
> `closeAloneWithOneFreeDescriptorListsNothingAndReturnsWithinTheGracefulWaitAndOneSecondAndLeavesNothing`.
> `ReleaseAfterArmedInitEnforcementTest`, `InitParentDeathOrderEnforcementTest`: the wait for the armed init and the parent
> check through the real launch path.
> `SandboxTimeoutsTest`: the payload start bound's default and range.
> `NamespaceInitCaptureTest`, `PidfdStateTest`, `BwrapSandboxedProcessPidfdTest`,
> `BwrapSandboxedProcessSessionEndTest`: the capture and its refusals and kills, the pidfd's gate and its reports, and
> what each call reports.
> `BwrapSandboxedProcessLauncherReleaseTest`: `failedLaunchKillsItsProcessThenScansThenUnloads`,
> `failedLaunchWhoseSessionCannotBeProvedEmptyKeepsProfileAndDirectoryAndSaysSo`,
> `failedLaunchWhoseScanIsEmptyWhileItsOuterHasNotEndedKeepsTheSessionForLaterOpen`,
> `abandonedStartWhoseDestroyWasRefusedKeepsTheSessionForLaterOpen`,
> `launchOfCapturedLiveInitDropsTheLaunchersReaderOnceCapturedAndLetsItsGateGoAfterTheStartedReportWritingNothingToItsInput`.
> `BwrapSessionStoreReleaseTest`: `sweepReportsReclaimedOnlyAfterCleanScanAndUnloadAndOtherwiseThatTheSessionIsKept`,
> `closeWhoseScanThrowsKeepsTheSessionReleasesTheLockAndNeverUnloads`, `closeReportsTheKeptSessionToItsDiagnosticsAndReleasesTheLock`.
> `BwrapSessionStoreReleaseTest`: `sweepPastItsBoundSaysWhatItLeftAndKeptSessionIsTriedAgainLast`,
> `sessionKeptOnceIsReclaimedByTheSweepThatFindsItEmptyAndLeavesTheKeptSet`,
> `entryWhoseDirectoryIsGoneByTheLockIsNeitherReleasedNorReportedAndLeavesNoLock`.
> `BwrapSessionSweepsTest`: `firstOpenSweepsOnItsOwnThreadAndAnOpenInsideTheIntervalDoesNot`,
> `openAfterTheIntervalSweepsAgainOffTheLaunchPathAndReportReachesItsConsumer`, `intervalRunsFromTheEndOfTheLastSweep`,
> `consumerFailingOnTheFirstSweepReachesTheOpenerAndTheIntervalStillHolds`,
> `failureOfRetryGoesToItsThreadsHandlerAndTheNextRetryRuns`, `statedNumbersAreWhatTheSweepRunsOn`.
> `BwrapSessionLockTest`: `secondClassLoadersAttemptLeavesTheOwnersLockHeld`,
> `secondClassLoadersAttemptWaitsOnTheMonitorEveryLoaderShares`,
> `liveOwnerIsNeverTakenEvenWithItsPosixLockLost`, `attemptOverlappingAnOwnerWhoseRecordWentLeavesTheOwnersLockHeld`,
> `ownerRecordOfExitedProcessIsTakenOver`, `ownerRecordOfLiveProcessIsNeverTakenOverWhenNoStartCouldBeRead`,
> `ownerRecordIsReadAgainstTheProcessStartTimeAndState`, `unreadableOwnerRecordIsFailureThatLeavesTheSessionAlone`,
> `lockFileIsStillThereWhenTheLockIsReleased`, `closingLeavesNeitherLockNorOwnerFileWhetherTheDirectoryStaysOrNot`,
> `BwrapSessionSweepRaceTest.twoJvmsSweepingTheSameSessionsReclaimEachOnceReportNoFalseFailureAndLeaveNothing`,
> `firstSessionOfFreshJvmReclaimsTheSessionAnEarlierLaunchAbandoned`.
> `OsSandboxedProcessLauncherLinuxEnforcementTest`: `launchLoadsItsPolicyUnderTheRequestsPrivilegedCommandTimeout`

## What is checked before any session can launch

If the install step has not run or has been undone, every launch fails closed with a `SandboxHostNotReadyException` naming
what is missing. A missing sudo grant shows only when a load fails, with exit 1, which a failing parser can answer too. So
after a load that ended with 1 warden runs the helper once more with a session id it refuses, and names the grant only when
sudo's own refusal comes back within 3 s. Any other answer keeps the failure of the load. A read that failed for another
cause than a missing file or a missing permission, a JVM without a free descriptor for one, says nothing about the host and
stays a plain `SandboxEstablishmentException`.
The session store has to exist, be writable, be spelled exactly as the kernel resolves it, and be
reachable by its owner alone. The spelling test is canonical equality, because the per-session
confinement profile attaches to a path under it, and a link or a dot segment anywhere along it
attaches the profile to a name nothing is exec'd under, so the payload never runs under it. Ownership
is compared as uids, never names. The helper and its parse directory have to be root-owned and
writable by nobody else, and the helper has to declare a contract this release generates policy for.

> `refusesEverySpellingTheKernelDoesNotNameTheseFilesBy`,
> `refusesToLaunchWhereAnyoneButTheOwnerCanReachTheSessionDirectory`,
> `readsTheProcessOwnUidRatherThanOnePropertyAnyCallerCanSet`,
> `refusesTheRootOwnedHelperAnyoneElseCanWrite`,
> `refusesTheHelperDeclaringSomeOtherContractThanThisRelease`,
> `reportsEveryPrerequisiteInTurnSoTheGateCannotBeUnwired`, `sessionStoreOfAnotherUserIsInstalledForThatUser`,
> `SudoGrantTest`, `HostNotReadyEnforcementTest`, `readThatFailedForPassingCauseStaysPlainAndDeniedOneIsRefusedTool`

## Native access, checked at construction

warden ends a session through a pidfd of its init, which takes `pidfd_open`, `pidfd_send_signal`,
`poll` and `close` through the Foreign Function API. So `OsSandboxedProcessLauncher` checks native
access when it is built on Linux, before anything is linked, and refuses without it, naming the flag.
The check comes first because in the JDK's default mode the first restricted call grants access after
a warning, and a check made after it would pass a JVM that was never given the flag. Then it opens a
pidfd of its own JVM, signals it with 0, polls it once without waiting and closes it, checking each
result, so a kernel or a confinement that refuses one of those calls refuses the construction rather
than a session's end. A refusal for good, such as `ENOSYS`, is kept for the class loader, and one at
the descriptor or memory limit is tried again at the next construction.

`--illegal-native-access=allow` without the flag is refused too. The JDK keeps that mode where an
unnamed module cannot read it, and the only way to learn it from outside is a restricted call, which
in the default mode prints the JDK's warning and grants native access to every unnamed module of the
host JVM. warden does not change the host JVM's state to find out.

> `jvmWithoutNativeAccessIsRefusedNamingTheFlagAndAllowBeforeAnythingIsLinked`,
> `warmUpOpensSignalsPollsAndClosesItsOwnPidfdInThatOrder`,
> `warmUpThatFailsAtTheDescriptorLimitIsTriedAgainAtTheNextConstruction`,
> `warmUpThatTheKernelRefusesForGoodRefusesEveryLaterConstructionWithoutTryingAgain`

## Claims with no test behind them

Each is in the code and nothing fails when it stops being true.

- **Every wording of sudo's refusal that warden knows but the floor's own for a user without any grant.** `SudoGrantTest`
  holds that warden reads them, not that a sudo writes them. A wording warden does not know keeps the failure of the load.
- **A TLS client finds the trust store.** `ruleSetWithoutAnyExceptionKeepsItsStoredTextOnBothPlatforms`
  holds the include of `abstractions/ssl_certs` as profile text and not what it opens. Without the
  trust store the individual certificates are reachable through a granted tree while the
  concatenated bundle a TLS client opens is not, and the failure names nothing actionable. A test
  would complete a TLS handshake inside the sandbox.
- **What the two included abstractions grant.** They are the distribution's, and reads they grant
  over system configuration are readable with no rule naming them. A machine that extends the
  abstraction's home-directory list grows a private region warden's own denies do not cover.
- **A reason carrying a brace or the token `include` is refused.** A test would hand the generator
  one of each and assert the refusal.
- **`apparmor_parser` rejects an exec-qualified letter in a deny rule**, which is why a deny emits a
  bare `x`. The emission is asserted and loads. A test would hand the helper a body carrying the
  qualified spelling and assert the parse fails.
- **A timed-out load's profiles stay loaded until a sweep.** A load timed out by the request's own
  limit is driven, its session kept and reclaimed by the sweep, but whether the helper reached the
  kernel after the timeout is its own timing, so no test sees the profiles loaded in between.
- **The signals a runtime needs.** Held as profile text and for a shell that ends its own child. A test
  would run a JavaScript runtime under the profile.
- **The modes of the per-session copies and the bridge script, and the setuid bit dropped from the
  bwrap copy.** A test would stat each after a launch.
- **The lock file's creation attribute.** It keeps a lock this call creates from ever existing at the
  umask's mode, and no in-process test can observe that instant. Only the final mode is held.
- **Two sessions with one id inside one JVM.** An in-process set answers the second with nothing,
  where `FileChannel.tryLock` alone would throw `OverlappingFileLockException` for a lock this JVM
  already holds. A test would open the same id twice in one JVM and assert the second gets nothing.
- **The refusals of writes and unlinks in warden's own session tree have no control.**
  `callerAllowCoveringTheBridgePathCannotWriteWardensOwnMachinery` and
  `nothingInWardensOwnSessionTreeCanBeUnlinkedOrReplacedFromInside` never show the same operation
  succeeding elsewhere under the same profile. The latter's link leg cannot fail at all, because
  `ln -s` without `-f` fails on the existing name whenever the `rm` before it was refused, so the
  test holds the unlinks and not the replacement. Neither do the listing refusals
  `exceptionNamingTheDeniedContainerItselfStillDoesNotListIt` and
  `exceptionInsideTheDeniedTreeStillDoesNotListOneDirectoryThere`. A test would add each operation on
  a granted sibling.

Linux close records and clears the interrupt while releasing resources, attempts process stop,
control-plane relay stop, proxy stop and session release, then restores the flag. Session release
attempts AppArmor unload, removes the directory only after successful unload, and always releases
the lock. A failed unload keeps the directory for the sweep. The first failure is reported and later
failures are suppressed onto it.

> `BwrapCloseInterruptionTest#theUnloadRefusalKeepsTheSessionReleasesItsLockAndRestoresInterruption`,
> `LinuxCloseReleaseEnforcementTest#anInterruptedCloseRemovesTheSessionItsProfilesAndItsLock`
