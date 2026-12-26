# macOS session ownership and recovery

The launcher keeps the proxy and native ownership observer in the original JVM. The existing
Perl monitor still handles terminal state, process groups and normal exit reporting. There is
no additional production executable or JNI dependency. macOS launches require JDK native access
for warden-core. On the classpath use `--enable-native-access=ALL-UNNAMED`. A missing capability
refuses before payload exec. Unsupported inspection, identity or signalling calls fail closed.

This implementation uses private macOS `libproc` and `libsandbox` interfaces. The measured
platform is macOS 26.6.2 (25G83), arm64, uid 501 in Tart, with an ordinary unsandboxed observer
and no added entitlements. These measurements do not establish a public ABI guarantee for
other macOS releases. The enclosing JVM must be outside Seatbelt and must have native access.

The uid read, the ownership observer and the proxy's wildcard holds each check that warden-core has
native access before they link anything. The uid read comes first, when the launch verifies the
sessions parent P (`warden-sessions` in the user's temporary directory). In the JDK's default mode
the first restricted call of a module without the flag prints a warning and grants that module
native access, so a check made after it would pass and the launch would go on to run the payload.
Checked first, the launch refuses before the sweep, before its own session directory D and before
the proxy, and prints no warning. P itself may be left, empty. The same refusal holds under
`--illegal-native-access=allow` without the flag.

> `MacOsSessionOwnershipEnforcementTest#missingNativeAccessRefusesBeforePayloadExecAndReleasesTheSession`,
> `LauncherSessionDirectoryTest#theSessionDirectoryRefusesWithoutNativeAccessBeforeItsFirstRestrictedCall`

## Membership

Every launch creates 64 private marker files inside D. The launcher independently samples a
random permission bit for each random filename. The final profile appends the corresponding
literal `file-read-data` allow/deny and denies writes to every marker. Bits are encoded as native
sandbox-check results: zero means allow, one means deny. The names do not determine the bits.

Before the exec gate opens, the monitor reports the actual payload root PID. The JVM records
its kernel unique ID, UID, PID and boot-session UUID, forces the ownership record to disk, and
acknowledges enrollment. Only that acknowledgement releases the root to exec sandbox-exec and
the requested application. This preserves fast-exit roots and permits recovery of an enrolled
root even before Seatbelt was applied. A pending record without a root cannot have released
untrusted exec.

A candidate must have the recorded UID and boot session. The exactly enrolled root is recognized
by its recorded PID and kernel unique ID. Any other candidate must have a unique ID strictly
greater than the root's, be sandboxed, and match all 64 permissions. Queries stop at the first
mismatch. The kernel unique ID survives exec. The audit-token version does not, so inspection
uses the latest version of the same unique ID rather than mistaking exec for process reuse.
PID reuse, an inconclusive query or disappearance during inspection cannot authorize a kill.

For an unrelated policy fixed independently of the sampled bits, accidental agreement on all
64 permissions has probability `2^-64` per comparison. This bound holds even when the policy
depends on filenames. It assumes independent random bits, not merely random names. Repeated
independent comparisons accumulate risk. It is a probabilistic membership predicate. The scope
is the launcher's effective UID. A malicious unsandboxed process of that UID can read private session data
and already has permission to signal that user's processes. This mechanism does not establish
an isolation boundary against that actor. A payload cannot discard its inherited Seatbelt profile.

The earlier fixed allow/deny pair is rejected. Its unrelated name-dependent policy produced a
real false positive. See [the historical measurement](measurements/macos-process-ownership-measurements.md).
The birth filter and independently sampled 64-bit signature replace that predicate.

> `MacOsSessionMembershipTest#olderProcessesAreRejectedBeforeAnySandboxQuery`,
> `MacOsSessionMembershipTest#newerProcessesRequireAllSixtyFourBits`,
> `MacOsSessionMembershipTest#execKeepsTheKernelProcessAndUsesItsLatestSignalEpoch`,
> `MacOsSessionOwnershipEnforcementTest#oneHundredImmediatelyExitingRootsAreEnrolledBeforeExec`

## Termination and recovery

Native cleanup enumerates the processes whose effective UID is the launcher's and sends one signal,
KILL, to each member it finds. Just before the KILL it reads the member again in full: the same
effective UID, the same unique ID and all 64 bits. The KILL goes to the audit token of that read,
which carries the latest pid version, so the kernel refuses it with `ESRCH` if the process exec'd or
ended after the read. A refused token leaves the member to the next scan. Cleanup ends only when a
scan finds no member apart from the sighted ones described below and none it could not decide.
A scan that has found nobody lists again and looks at the processes that are new, until a listing shows none. A member can
fork and end after it stood on the listing and before its look. Its child was born before it ended, so the child stands on
the next listing. At the deadline with new processes left the end is unconfirmed.
The owner remembers each verified member by pid and unique ID for as long as that owner lives.
A sweep of an abandoned session that gives up drops its owner and this memory. The next sweep
starts without it. Each scan also reads remembered pids that the listing omitted. A live remembered member whose
signature does not match in the first or the second look is undecided and receives no signal. Cleanup scans again
until a full match authorizes a KILL with that look's token, the member is gone or a zombie, or its
pid has another unique ID. An undecided member at the deadline makes the end unconfirmed and is
named by pid. Other members receive their KILL in the same scan. A scan that signalled nobody and
found no stale token pauses for up to 2 ms before scanning again, within the remaining deadline,
and preserves the thread's interrupt. After a signal or a stale token the next scan starts at once.
The completed cleanup's diagnostics line counts signature recoveries. Each counts an undecided
signature that later matches in full, regardless of how many negative looks preceded that match.
There is no numeric-PID fallback, and cleanup never sends STOP or CONT.

> `MacOsSessionCleanupEnforcementTest#killToaTokenReadBeforeAnExecIsRefusedWithEsrchWhileTheTokenReadAfterItEndsTheProcess`

Cleanup sends no STOP because a stop cannot hold a member that another member continues. Members
share one profile, and that profile lets them signal each other, which job control and an agent's
handling of its own children need. A stop needs a stable stopped read before its KILL, so two
`setsid` members that send each other CONT in a loop keep it from ever being acknowledged. A KILL
cannot be caught or undone by CONT, and the kernel delivers it to a stopped process too. A member
stopped from inside the payload ends the same way, and a member that execs itself in a loop does too.
While a process goes away after its KILL, or execs, the kernel can answer that it is not of the
session. A remembered member then stays undecided, even if the next scan's first look also says
no. A process that has never matched in full still counts as a stranger on its first negative
look.

> `MacOsSessionCleanupEnforcementTest#setsidMembersThatContinueEachOtherInaLoopAreGoneOnceCloseReturns`,
> `MacOsSessionCleanupEnforcementTest#setsidMemberStoppedFromInsideThePayloadIsGoneOnceCloseReturns`,
> `MacOsSessionCleanupEnforcementTest#setsidMemberThatExecsItselfInaLoopIsGoneOnceCloseReturns`,
> `MacOsSessionCleanupEnforcementTest#setsidChainWhoseLinksForkAndEndIsNotRunningOnceCloseReturnsAndIsNamedUnconfirmedOtherwise`,
> `MacOsSessionReaperTest#memberThatForksAndEndsBetweenItsListingAndItsLookIsFoundThroughItsChild`,
> `MacOsSessionReaperTest#linkThatReadsAsaLivingStrangerWhileItGoesAwayStillLeadsToItsChild`,
> `MacOsSessionReaperTest#chainThatHopsAfterEveryListingUntilTheDeadlineIsNeverReportedAsEnded`,
> `MacOsSessionReaperTest#strangerThatStartsDuringTheScanIsLookedAtOnceAndDoesNotKeepTheCleanupGoing`,
> `MacOsSessionReaperTest#memberIsReadAgainInFullBeforeItsKillWhichGoesToItsLatestPidVersion`,
> `MacOsSessionReaperTest#staleTokenAtTheKillLeavesTheMemberToTheNextScanWhichKillsItsLatestPidVersion`

> `MacOsSessionReaperTest#signatureMissingInTheSecondLookAndBackInTheNextScanEndsWithOneKill`,
> `MacOsSessionReaperTest#signatureMissingInTheSecondLookAndTheNextFirstLookDoesNotEndTheSessionBeforeItReturns`,
> `MacOsSessionReaperTest#signatureThatNeverReturnsIsUndecidedAtTheDeadlineWithItsAnswerAndBothPidVersions`,
> `MacOsSessionReaperTest#signatureMismatchNamesThePidVersionsOfBothLooks`,
> `MacOsSessionReaperTest#undecidedMemberThatIsGoneOrZombieOrReplacedEndsWithoutaSignal`,
> `MacOsSessionOwnerReapTest#signatureMissingInTheNextReapIsStillRememberedAfterAnInspectionFailure`

A process can change its credentials between the listing and the identity read. A `ps`, `top` or
`sudo` the user starts while a session closes is the ordinary case: the process of the user execs a
setuid program, and the kernel then refuses the full identity read with `EPERM`, because that read
requires the caller's effective UID. Cleanup then reads the same pid through the calls the kernel
answers without that check, the short BSD info for the effective UID and state, then the unique
identifier info for the unique ID and pid version. The two calls share no key, so the pair binds the
effective UID to one process only where an earlier read of the same pid exists. That is the read of
a verified member just before its KILL: its original read was a full one, and a unique ID equal to
the original's, read after the effective UID, means the original held the pid across both calls. The
code reads in that order, and no row holds it. The first read of a candidate has no earlier read, so
its effective UID and unique ID may come from two processes that held the pid one after the other.
- A process never verified whose first read is under another effective UID is not a member. The listing
  selects by effective UID, and while the launcher does not run as root a member cannot change its own, because
  a sandboxed process cannot exec a setuid program. A root process under a Seatbelt profile can call
  `setuid(2)` itself, so this premise does not hold for a payload of a root launcher, and no row covers
  that case. Refusing here would fail a close whenever the user happens to run `ps`.
- A process whose first read was taken without the same-user check but reports the launcher's
  effective UID, such as a setuid program that dropped its privilege between the calls, is scanned
  again. So is a candidate whose second read in
  the same observation was taken without the same-user check, or reports another effective UID. The
  cleanup deadline bounds this. The deadline error names by pid every member the last scan signalled
  and every member whose token it found stale, then every process it could not decide with what was
  read, then every sighting.
- Cleanup records a sighting, and sends no further signal from that scan, for a verified member whose
  read shows another effective UID with the same unique ID, and for a member whose KILL the kernel
  refuses with an errno other than `ESRCH`. The scan goes on, so the members listed after it still get
  their KILL, and the scans after it still
  find and kill children forked after the first listing. A sighted member does not keep cleanup
  scanning. Once a scan finds only sighted members, or at the deadline, cleanup refuses once and names
  every sighting by pid and unique ID, separated by commas. While the launcher does not run as root a
  member cannot reach another effective UID, so this refuses rather than counting a silent mismatch.
  The same pid under another effective UID with another unique ID is a process that reused the pid,
  and it ends as a silent mismatch.
- The refusals read as follows. At the deadline "macOS session cleanup did not reach an empty session before its deadline",
  then "signalled [pid=N]" for the members its last scan signalled, "found a stale token for [pid=N]", the processes it
  could not decide, and "had no time to look at [pid=N]" for processes that were new at the deadline and may be strangers,
  so the outcome's pids leave them out. With sightings alone, or after them, "macOS verified session process " and each one by pid and unique ID
  as "changed its effective uid from A to B" or "refused its KILL with errno=N". An undecided signature
  reads "changed its signature under a verified process identity", followed by "not sandboxed" or
  "first wrong bit=N" with a zero-based bit index. It names the version of the last look
  that matched in full as "verified pidVersion" and that of the negative look as "pidVersion". The negative
  look can be the second look before a KILL or the first look of a later scan.
- Any other failure of either read refuses, as does an `EPERM` for the enrolled root at launch,
  where the root has not been released to exec. A refusal during cleanup carries every sighting
  recorded before it.

> `MacOsSessionMembershipTest#secondReadTakenWithoutTheSameUserCheckLeavesTheProcessUndecided`,
> `MacOsSessionReaperTest#listedProcessNowRunningUnderAnotherEffectiveUidIsSkippedAndTheMemberListedAfterItIsStillKilled`,
> `MacOsSessionReaperTest#processReadWithoutTheSameUserCheckUnderTheLaunchersEffectiveUidIsScannedAgain`,
> `MacOsSessionReaperTest#processThatKeepsAnsweringOnlyWithoutTheSameUserCheckIsNamedByTheDeadline`,
> `MacOsSessionReaperTest#deadlineNamesOnlyTheProcessesItsLastScanCouldNotDecide`,
> `MacOsSessionReaperTest#memberSeenUnderAnotherEffectiveUidByItsPreKillReadGetsNoSignalAndRefusesOnceTheScanEnds`,
> `MacOsSessionReaperTest#memberListedAfterOneSeenUnderAnotherEffectiveUidStillGetsItsKillBeforeTheRefusal`,
> `MacOsSessionReaperTest#memberWhosePidComesBackUnderAnotherEffectiveUidWithAnotherUniqueIdIsaSilentMismatch`,
> `MacOsSessionReaperTest#sightingsOfDifferentKindsInOneScanAreAllNamedSeparatedByCommas`,
> `MacOsSessionReaperTest#memberListedAfterAnUndecidedMemberGetsItsKillInTheSameScan`,
> `MacOsSessionReaperTest#scanAfteraSightingStillFindsAndKillsaChildForkedAfterTheFirstListing`,
> `MacOsSessionReaperTest#inspectionFailureAfteraSightingCarriesTheSightingInItsMessage`,
> `MacOsSessionReaperTest#deadlineNamesEveryMemberWhoseTokenItsLastScanFoundStale`,
> `MacOsSessionReaperTest#deadlineNamesaMemberItsLastScanKilledWhileItIsStillListed`,
> `MacOsSessionCredentialChangeEnforcementTest#launchdIsReadWithoutTheSameUserCheckUnderItsOwnEffectiveUidWhileAnOwnChildIsReadInFull`,
> `MacOsSessionCredentialChangeEnforcementTest#heldSetuidProgramIsReadWithoutTheSameUserCheckUnderItsOwnEffectiveUidAndIsNoMember`,
> `MacOsSessionCredentialChangeEnforcementTest#payloadUnderTheSessionProfileIsRefusedTheExecOfaSetuidProgramWhileItsCopyWithoutTheBitRuns`,
> `MacOsSessionCredentialChangeEnforcementTest#cleanupScanThatListsLaunchdAheadOfTheSessionStillKillsTheSessionRoot`

`destroyForcibly()` attempts this scan after the existing group and retained-handle steps. Close
finishes the monitor, releases the proxy, then performs native cleanup before removing D. A
refused launch follows the same cleanup route. Native cleanup has a budget of at least three
seconds, or the configured graceful shutdown interval when longer. Failure preserves the record
and markers, releases the ownership lock, and reports the error. It does not claim unlimited
cleanup against sustained process creation.

> `MacOsSessionReaperTest#processThatTookTheMembersPidBeforeThePreKillReadGetsNoSignalAndCountsAsaMismatch`,
> `MacOsSessionReaperTest#memberWhoseEveryTokenIsStaleEndsAtTheDeadlineAndKeepsAnInterruptThatArrived`,
> `MacOsSessionReaperTest#killRefusalIsReportedAfterTheOnlySignalSent`

A failed EMBEDDED start reports a process monitor that its cleanup did not end. The start's failure carries a suppressed
`SandboxEstablishmentException`, "macOS process monitor pid=P uniqueId=U did not end after the failed start's stop". Where
warden could not read the monitor from the kernel it falls back to a `ProcessHandle`, which reads an exited, unreaped process
as alive, and says "could not confirm that macOS process monitor pid=P ended after the failed start's stop". A signal to that
monitor that macOS refuses with an errno other than `ESRCH` adds "macOS refused signal N to pid=P uniqueId=U with errno=E",
once for each signal and errno. When the read of the monitor is refused, warden signals the version its last answered read saw
and reports any errno of that signal, `ESRCH` included. A change of the monitor's effective uid, by a set-uid image for
example, does not count as its end.

> `ProcInfoBackendExitTest.failedMonitorStartWhoseMonitorOutlivesItsStopReportsThatMonitor`,
> `MacOsEmbeddedFailedStartEnforcementTest.sandboxedPayloadThatExecsSetUidImageEndsByItsCloseOrTheCloseReportsIt`

Each session has one owner-only, single-link record `D/m-owner-v1`, held through one locked channel.
A second same-JVM open is rejected before opening the inode: closing any other descriptor to
that inode could release POSIX locks. The record contains the boot identity, enrolled root,
64 names and bits, and a profile basename field that a current launch leaves empty. It never selects an arbitrary outside path.
The launcher reserves `m-owner-v1`, `m-control/` and its random `m-<32 hex>` marker names inside D.
The payload cannot read the bytes of the record or of the monitor's FIFOs, nor modify, link or
clone them, even through a broad caller filesystem grant. It sees their names and metadata, in its
own session and in another, so a walk of the temporary directory with `find` or `du` exits 0.
Other session directory and ancestor guards remain.

> `SeatbeltProfileFileEnforcementTest#payloadWalksAndCleansItsTemporaryDirectoryWhileProfileLiesBesideIt`,
> `SeatbeltProfileFileEnforcementTest#payloadGrantedItsTemporaryDirectorySeesAnotherSessionsOwnershipNamesAndReadsNoneOfTheirBytes`,
> `MacOsSessionOwnershipEnforcementTest`

A new launch sweeps abandoned records in its verified P before creating its own D. Busy locks
are skipped, including another JVM's active session. For an abandoned session it validates the
private directory, record and markers, terminates matching processes, persists a retired state, and
removes resources. A retired record permits a later filesystem-only retry after partial removal.
It does not require already deleted markers. A different boot authorizes filesystem reclamation
but no signals to the old numeric identifiers. Invalid metadata or unavailable inspection is
reported diagnostically and retained. Sessions predating this record format are not adopted.

> `MacOsSessionStoreTest#theSecondOpenInTheSameJvmCannotReleaseTheActiveSessionsPosixLock`,
> `MacOsSessionStoreTest#cleanupFailurePreservesTheSignatureAndReleasesTheLeaseForTheNextSweep`,
> `MacOsSessionStoreTest#thePartiallyRemovedRetiredSessionNeedsNoNativeBackendOrMissingMarkers`,
> `MacOsSessionStoreTest#thePreviousBootNeverSendsSignalsToReusedProcessIdentities`

The sweep runs before the new session's proxy binds its loopback port. A survivor of an abandoned
session keeps a profile that lets it connect to its old proxy port, and the proxy asks no secret,
so a new proxy that got the same port before the sweep would serve that survivor under the new
session's network rules. A sweep that cannot confirm a session ended reports it on the diagnostics
line and does not refuse the launch, so such a survivor can still reach a later proxy that is given
its old port.

> `OsSandboxedProcessLauncherWiringTest#launchReclaimsAnAbandonedSessionBeforeItsProxyBindsItsPort`,
> `MacOsSessionOwnershipEnforcementTest` (the sweep cases, through `MacOsSessionSweepMain`)

The monitor's FIFOs now live under the protected `D/m-control/`, so their paths are swept with
the session. Startup before OPEN is bounded by the request's monitor/profile-check timeout,
including a monitor blocked waiting for the launcher to open its FIFOs. Loss of the launcher
before root enrollment never releases the exec gate.

> `MacOsMonitorProtocolTest#theLauncherLostBeforeOpeningItsFifosCannotLeaveAnUnboundedMonitorOrExecuteThePayload`

SIGKILL of the JVM still prevents Java code from running. The monitor handles its original group.
Full detached-process recovery occurs on a subsequent launch using the same verified P. This is
not immediate cleanup by a dead JVM. The owning embedder must retain access to that P for recovery.

## Evidence and cost

The authorized probe measured 512 fork/exec cycles: unique IDs increased in creation order and
survived exec in every cycle. It then ran 250 independently sampled signatures against each of
seven unrelated policy families: last character, first character, length, allow-default, deny-D,
deny-parent, and a name-derived hash regex. All 1,750 unrelated processes were born after their
corresponding roots. None matched. The 2,000 controlled roots and unrelated processes had strictly
increasing creation IDs. Observed average queries per unrelated policy ranged from 1.908 to 2.152.
Finite prefix measurements support the experiment. The probability bound follows from independent
sampling, not from proving all 64 conditional probabilities empirically.

With 350/1,000 total processes of the UID, the measured unrelated-policy scans took 2.60/9.59 ms
with early exit and 28.15/281.28 ms querying every bit. That particular first bit rejected every
unrelated candidate, so these timings do not measure the two-query mean. In separate member
cohorts the totals contained 39/689 matching members and 311 older processes. Full membership
inspection took approximately 19.75/335.91 ms. The latter is 689 members within 1,000 UID processes,
not 1,000 members. Prototype profiles occupied 27,925–28,361 bytes. The integrated public-launch
rows record their own generated profile sizes.

`MacOsSessionOwnershipEnforcementTest` exercises all terminal modes through close and recovery
from a separately terminated JVM, with ordinary and repeatedly execing detached leaves. The
observer JVM is actually stopped while the complete intermediate generation is created and reaped.
Before native cleanup scans, a test delegate verifies that the original root and intermediate are
fully reaped using an identity query that includes zombies. NONE and INHERIT intentionally retain
the exited root as a group-identity zombie until monitor cleanup. EMBEDDED's backend reaps its root.
The earlier prototype's identity query omitted zombies and did not prove that earlier distinction.
The integration checks 64 denied marker writes, four metadata/control access refusals, preservation
of an active session in another JVM, an unrelated outside process surviving cleanup, public PID and
stdio attachment, increasing kernel identities, complete removal of D/profile, and EMBEDDED termios
restoration. One hundred immediately exiting roots also pass public launch enrollment.

`MacOsSessionForeignPolicyEnforcementTest` covers the historical unrelated regex before and after
root birth, allow-default and deny-D through the integrated launcher. Unit tests exercise boot
changes, exec epochs, stale tokens, replacement identities, query and KILL failures, lock ownership,
malformed metadata, filesystem-only retry, hard links and symlinks.

> `MacOsSessionOwnershipEnforcementTest#publicCleanupReapsTheRootBeforeFindingTheDetachedLeafWhoseIntermediateGenerationWasMissed`,
> `MacOsSessionForeignPolicyEnforcementTest#unrelatedPoliciesAreExcludedBeforeQueriesOrByTheSignatureAndSurvivePublicClose`

An unsandboxed process of the same UID can relocate D and invalidate its marker paths. Close
then reports the missing signature instead of silently treating the session as verified. The
ownership lease is still released. Such interference remains outside the payload boundary.

> `SessionSocketIsolationEnforcementTest#anotherSandboxedSessionCannotRepointThisSessionsDirectoryAtAnOutsideSocket`,
> `SessionSocketOtherLauncherEnforcementTest#theSessionOfAnotherLauncherCannotRepointThisSessionsDirectoryAtAnOutsideSocket`

Initial graceful termination waits for an in-flight descendant validation for at most the
smaller of 100 ms and the configured grace interval. It then captures the validated handles
before signalling the root. Ordinary snapshots remain nonblocking and already validated children
stay visible during a later blocked candidate. This bounded wait avoids treating a busy initial
scan as an empty tree and skipping children's TERM handlers.

> `MacOsPayloadDescendantsTest#terminationWaitsForTheInFlightValidationBeforeTakingItsInitialGraceSnapshot`,
> `MacOsPayloadDescendantsTest#validatedChildrenArePublishedBeforeTheRemainingScanFinishes`,
> `SessionSocketProcessTeardownEnforcementTest#everyCapturedDescendantGetsTheGracePeriodToFinishItsSigtermHandler`

## Claims with no test behind them

- **Cleanup cohort timings.** A separate integrated probe on macOS 26.6.2 (25G83), Temurin 25.0.5,
  created exactly 350 or 1,000 live detached members while the observer JVM was stopped. Their root
  exited before the observer resumed, so retained-handle sampling could not supply those
  descendants. One membership pass confirmed every member against all 64 bits before cleanup. An
  unrelated sandbox created after the root was rejected at its first differing bit and survived both
  cleanup paths. The close and sweep columns are separate cohorts, with profile sizes
  29,060–29,225 bytes. The membership pass precedes each cleanup, so these are not cold-start latency
  measurements. Every cohort was fully reaped, including zombies. These are single measurements taken
  before cleanup became KILL-only, not a latency guarantee.

  | Live matching descendants | One membership pass | Public close | Abandoned-session sweep |
  | --- | --- | --- | --- |
  | 350 | 177–188 ms | 377 ms | 385 ms |
  | 1,000 | 489–533 ms | 1,062 ms | 1,062 ms |
- **The measurement that dropped the stop.** macOS 26.6.2 in Tart with warden's profile shape, 5
  runs per row. Against two `setsid` members that send each other CONT in a loop, a stop-then-kill
  cleanup retried STOP about 500 times, threw at its 3 s deadline and left both members alive in 5 of
  5 runs. A KILL by verified token ended both in 5 of 5, within 1 to 10 ms. On an idle member and on
  one that execs in a loop both algorithms ended every member in 5 of 5. Against a fork bomb at the
  uid's process limit, KILL ended it in 4 of 5 and reached its deadline in the fifth, and the stop
  ended it in 3 of 5 and threw in one. In a separate measurement with an allow-default profile, a
  STOP from outside the sandbox held 200 of 200 times without a CONT loop and 0 of 200 against a CONT
  loop in the payload's own sandbox.
- **Timing, idle members and fork bombs under the KILL-only cleanup.** The three
  `MacOsSessionCleanupEnforcementTest` member rows hold only that the pair, the stopped member and the exec-loop member are gone 500 ms after `close()` returns,
  and that the cleanup line counts at least one KILL per member. The pair row also holds that the
  profile lets members continue each other. The exec-loop row does not hold that an exec landed
  between a listing and its KILL, since in the measured runs the first KILL ended the member before
  the next listing. That path is held by `killToaTokenReadBeforeAnExecIsRefusedWithEsrchWhileTheTokenReadAfterItEndsTheProcess`
  and the `MacOsSessionReaperTest` stale-token row. No row holds a timing, an idle member or a fork
  bomb.
