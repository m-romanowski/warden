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

> `MacOsSessionOwnershipEnforcementTest#missingNativeAccessRefusesBeforePayloadExecAndReleasesTheSession`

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
real false positive. See [the historical measurement](macos-process-ownership-measurements.md).
The birth filter and independently sampled 64-bit signature replace that predicate.

> `MacOsSessionMembershipTest#olderProcessesAreRejectedBeforeAnySandboxQuery`,
> `MacOsSessionMembershipTest#newerProcessesRequireAllSixtyFourBits`,
> `MacOsSessionMembershipTest#execKeepsTheKernelProcessAndUsesItsLatestSignalEpoch`,
> `MacOsSessionOwnershipEnforcementTest#oneHundredImmediatelyExitingRootsAreEnrolledBeforeExec`

## Termination and recovery

Native cleanup enumerates the processes whose effective UID is the launcher's. It sends STOP using the verified audit token,
waits for a stopped state under the same unique ID, and rechecks membership and the token epoch.
A successful STOP return alone is insufficient: an exec/CONT race can leave the process running.
The implementation retries with a newly inspected epoch of the same kernel process until the
bounded deadline. It then sends KILL using the acknowledged STOP token. A mismatch or later
failure sends CONT using that same token. There is no numeric-PID fallback.

A process can change its credentials between the listing and the identity read. A `ps`, `top` or
`sudo` the user starts while a session closes is the ordinary case: the process of the user execs a
setuid program, and the kernel then refuses the full identity read with `EPERM`, because that read
requires the caller's effective UID. Cleanup then reads the same pid through the calls the kernel
answers without that check, the short BSD info for the effective UID and state, then the unique
identifier info for the unique ID and pid version. The unique ID is read last, so a unique ID equal
to an earlier read shows that the effective UID belongs to that same process and not to one that
reused the pid.
- A process now under another effective UID is not a member. The listing selects by effective
  UID, and a member cannot change its own, because a setuid program does not run under the
  session profile. Refusing here would fail a close whenever the user happens to run `ps`.
- A process whose second read reports the launcher's effective UID, such as a setuid program that
  dropped its privilege between the reads, is scanned again. The cleanup deadline bounds this, and
  the deadline error names the last process it could not decide and what was read.
- A verified member that its stop sees under another effective UID with its unique ID refuses the
  cleanup after CONT to its original token. A member cannot reach another effective UID, so this
  refuses rather than counting a silent mismatch.
- Any other failure of either read refuses, as does an `EPERM` for the enrolled root at launch,
  where the root has not been released to exec.

> `MacOsSessionReaperTest#listedProcessNowRunningUnderAnotherEffectiveUidIsSkippedAndTheMemberListedAfterItIsStillKilled`,
> `MacOsSessionReaperTest#processReadWithoutTheSameUserCheckUnderTheLaunchersEffectiveUidIsScannedAgain`,
> `MacOsSessionReaperTest#processThatKeepsAnsweringOnlyWithoutTheSameUserCheckIsNamedByTheDeadline`,
> `MacOsSessionReaperTest#stoppedMemberSeenUnderAnotherEffectiveUidRefusesAndGetsItsOriginalTokenContinued`,
> `MacOsSessionCredentialChangeEnforcementTest#launchdIsReadWithoutTheSameUserCheckUnderItsOwnEffectiveUidWhileAnOwnChildIsReadInFull`,
> `MacOsSessionCredentialChangeEnforcementTest#cleanupScanThatListsLaunchdAheadOfTheSessionStillKillsTheSessionRoot`

`destroyForcibly()` attempts this scan after the existing group and retained-handle steps. Close
finishes the monitor, releases the proxy, then performs native cleanup before removing D. A
refused launch follows the same cleanup route. Native cleanup has a budget of at least three
seconds, or the configured graceful shutdown interval when longer. Failure preserves the record
and markers, releases the ownership lock, and reports the error. It does not claim unlimited
cleanup against sustained process creation.

> `MacOsSessionReaperTest#anUnacknowledgedStopIsRetriedBeforeKill`,
> `MacOsSessionReaperTest#theReplacementGetsNeitherKillNorTheOriginalContinuation`,
> `MacOsSessionReaperTest#killRefusalStillAttemptsContinuationAndRetainsBothErrors`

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

A separate integrated probe on macOS 26.6.2 (25G83), Temurin 25.0.5, created exactly 350 or
1,000 live detached members while the observer JVM was stopped. Their root exited before the
observer resumed, so retained-handle sampling could not supply those descendants. One membership
pass confirmed every member against all 64 bits before cleanup. An unrelated sandbox created
after the root was rejected at its first differing bit and survived both cleanup paths.

| Live matching descendants | One membership pass | Public close | Abandoned-session sweep |
| --- | --- | --- | --- |
| 350 | 177–188 ms | 377 ms | 385 ms |
| 1,000 | 489–533 ms | 1,062 ms | 1,062 ms |

The close and sweep columns are separate cohorts, with profile sizes 29,060–29,225 bytes.
The membership pass precedes each cleanup, so these are not cold-start latency measurements.
Every cohort was fully reaped, including zombies, with no rescue signals. These are single
measurements rather than a latency guarantee or a repository benchmark regression.

The STOP primitive passed 500 exec/resume cycles with 60 acknowledged-STOP retries, no identity
mismatches, no continuation rescues, and no numeric-PID fallback. The initial one-shot attempt
failed to observe STOP. Its return code was not accepted as proof that a process had stopped.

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
changes, exec epochs, STOP retry, replacement identities, query/KILL/CONT failures, lock ownership,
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
