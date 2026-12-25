# The Linux policy helper

`scripts/install-apparmor-policy.sh` is a root-owned install step, run by an account that can sudo
once per machine and again whenever the library is upgraded, before any warden-based session can
launch on Linux. It creates the state
directories a session needs, installs the one command the user the library runs as may run as root,
and grants passwordless sudo for exactly that command. A running session writes nothing under
`/etc/apparmor.d` and reloads no profile the distribution ships. warden runs it through the `sudo`
the embedder names in `LinuxHostTools`, with `-n` and an empty environment, and does not take the
helper's word for a load: it reads each session profile's `name` and `mode` from the kernel after
every load, unload and sweep.

The helper's actions are `load`, `unload`, `unload-initial`, which a transient unit runs for an
`unload` (below), and `dump`, which prints the policy it would load and loads nothing, so a test can
read the clauses the helper writes. `load` and `unload` take an optional deadline in milliseconds after
the session id. Loading and removing a profile is the whole
of what warden needs privilege for: it needs `CAP_MAC_ADMIN`, while running **under** a loaded
profile needs none.

## Why a helper exists at all, and why it accepts no path

The grant cannot be narrowed in sudoers itself. sudo-rs rejects a wildcard in a command argument, so
`apparmor_parser -r <directory>/*` is not a rule that loads, and naming the bare command would permit
any arguments.

A path argument bounds nothing when the grantee owns the directory it names, because the grantee can
plant a symlink in it and the parser follows one. So content is what gets bounded. The helper takes an
action and a 32-hex session id and writes every profile header itself: names, flags and the bwrap
attachment. The library supplies only the rule bodies of `warden-sandbox-<id>` and
`warden-denies-<id>`, over standard input
rather than as a file, since a file the library's user can write is one it can swap for a link between
a check and the open. That profile has no attachment, so it attaches to no executable on the machine.

> `loadsAndRemovesExactlyTheFourProfilesTheSessionIdNames`, which holds that the four are loaded
> and removed and not that nothing else is, `refusesEveryArgumentThatIsNotShapedLikeItsOwnSessionId`,
> `refusesToDumpThePolicyForAnythingButOneSessionId`

## What bounds the body

A body containing no brace cannot close the block the helper opened, so every profile declaration in
the file handed to the parser is one the helper wrote. An include is textual, so the include allowlist
names the exact abstractions warden emits rather than a pattern over a directory the helper does not
own, which could bring in a brace without writing one. A body over 1 MiB is refused, which bounds how many rules a launch can
have, see [limits.md](limits.md#too-many-rules). `apparmor_parser -N` over the assembled file is
a backstop that has to name exactly the four expected profiles. It is not the boundary, because it
reports a profile's name and not its attachment.

The body carries both profiles in one input, the denies first, parted by the line `# warden-policy-grants`.
The helper refuses a body that does not hold that line exactly once, one that grants no path behind it, and a
line of the denies half that is not one whole deny or exception over one path. warden's own denies stand
among the grants, before the first clause that grants a path. So a body cut at any line before that clause is
refused, one cut before the comma or inside the comment of a line is refused too, and one cut behind a whole
grant loads with every deny and fewer grants.

The denies half is empty for a caller whose rules cause neither a deny nor an exception, and the helper loads
that. It cannot tell whether every deny of the caller arrived.

The helper writes "allow everything" into the denies profile itself, from the allowances its two confinement
profiles already have. Both transitions into the payload shell take the four names from one variable.

One parser call loads the four. A stop in between can leave any of them loaded, with no task that carries
them. The next unload of the id removes what the kernel lists of the four and nothing else, and a load that
finds one of them loaded is refused. No row covers a helper that dies while its parser goes on.

> `refusesTheBodyThatWouldDeclareItsOwnProfile`, `refusesTheBodyThatWouldSpliceInItsOwnFile`,
> `refusesTheBodyWithoutExactlyOneHalfOfGrantsAndOneOfDenies`, `loadsTheBodyWhoseDeniesHalfIsEmpty`,
> `bodyCutAtAnyLineBeforeItsFirstPathGrantIsRefused`, `bodyCutBeforeTheCommaOrInsideTheCommentOfLineIsRefused`,
> `bodyCutBehindItsFirstPathGrantKeepsEveryDeny`, `noPathIsGrantedBeforeTheLastOfWardensOwnDenies`,
> `loadThatFindsOneOfItsNamesLoadedIsRefusedAndTheUnloadLeavesNone`,
> `loadWhoseParserIsKilledFailsAndTheUnloadLeavesNoneOfItsNames`,
> `refusesAnAbstractionOtherThanTheOnesWardenEmits`,
> `loadsTheBodyWhoseRulePathsMerelyContainTheWordInclude`,
> `namesTheProfileAnIncludedFileDeclaresAndNotOnlyTheOneWrittenAroundIt`

## The contract line

The installed helper carries `# warden-policy-helper-contract: <n>`, and the library checks it before
it launches anything, because the helper on disk is a copy taken at install time and nothing else
about it says which release wrote it. Bump it whenever a change makes an older helper refuse a body
this release emits, or load one differently, and set the accepted numbers in `AppArmorSessionPolicy`.
The helper's own comments record what each past contract changed, because the file is the artifact
whose bytes a machine is pinned to.

> `acceptsTheInstalledHelperThisReleaseGeneratesPolicyFor`,
> `refusesTheHelperAnOlderReleaseInstalled`,
> `rejectsTheContractThatStackedTheCallersProfileOverWardensOwnPlumbing`,
> `rejectsTheContractThatUnloadedWithoutAskingWhetherTheSessionStillRuns`,
> `acceptsTheHelperTheInstallScriptOfThisReleaseWrites`

## When an unload removes a session's profiles

Removing a session's profiles under a live payload lifts its denies for the rest of its life
(`rootRemovalUnderaLiveSessionLiftsItsDenies`). So `unload` removes them only when no task carrying one
of the session's labels is alive, not counting a task in state `Z` or `X`, whichever pid namespace asks,
and `load` never replaces a loaded name.

| exit | meaning |
|------|---------|
| 0    | `unload`: the four profiles are gone, removed by this call or already absent. `load`: loaded and its origin published |
| 75   | `unload`: a live task carries the session's label, or the session's lock is held by a process that is not an ancestor of the helper |
| 77   | `unload`: this caller cannot tell. `load` or `unload`: the per-session lock stayed taken until the deadline |
| 73   | `load` refused, with one stderr line `warden-load-refused: <reason>` (below) |
| 64   | invalid input (`refusesEveryArgumentThatIsNotShapedLikeItsOwnSessionId`) |
| other | `load`: the parser's own exit when it fails for any reason but a loaded name. Held by no test |
| 129, 130, 141, 143 | the helper ended on `HUP`, `INT`, `PIPE` or `TERM`. Once its phase's handlers are in place, its work directory is removed, which the work-directory row below holds for `HUP`, `PIPE` and `TERM` in both phases and no test holds for `INT`. A signal after `mktemp` and before the shell's traps, or after the shell hands over to perl and before perl installs its handlers, ends the helper by the signal and leaves the directory, and the caller sees the same 128 plus the signal, which is held by no test. The helper itself stops where it was, but a parser it started (`-a` or `-R`) and a `systemd-run` unit it handed an unload to keep running after it exits, so they can still load or remove profiles, and the unit decides with its own scan. A load can therefore leave its profiles loaded without an origin, and an unload leaves them as its last finished step or that parser or unit left them. Held by no test |

The reasons of a 73 are:

- `/proc` does not belong to the pid namespace of the caller (`loadFromaPidNamespaceThatKeptTheHostsProcIsRefusedNamingWhy`)
- the pid namespace of the caller cannot be read, held by no test
- a profile of this session is already loaded, which `apparmor_parser -a` answers with 239
  (`loadOveraLiveSessionRacingAnUnloadInItsNamespaceIsRefusedAndTheUnloadKeeps`)
- the origin could not be published, and what this load loaded is removed
  (`loadOveraDanglingOriginLinkIsRefusedLeavingNothingLoadedAndTheLinkUnchanged`)

warden keeps the session on 75 and 77, on its close, its sweep, a failed launch and its end verdict
alike: the profiles stay loaded, the directory stays, and the report says it was kept, never reclaimed
(`SessionKeptByTheHelperTest`). A live session answers 75 when a step that can see one of its tasks
decides, and its deny holds:

- D1 in the initial pid namespace (`unloadOfaLiveSessionAnswersCarryingAndItsDenyHolds`,
  `handUnloadFromTheHostOfaLiveSessionAnswersCarryingFromTheInitialNamespace`)
- a unit, from any other pid namespace (`handUnloadFromaFreshPidNamespaceKeepsaLiveSessionWithAndWithoutaUnit`)
- D3 in the pid namespace that loaded the session, which is held by no row
- step 1 while the session's launcher holds its lock
  (`unloadWhileaSeparateLauncherHoldsTheSessionLockBetweenItsLoadAndItsStartAnswersFromStepOne`)

It answers 77 when no step can decide, for example from another pid namespace without a unit
(`handUnloadFromaFreshPidNamespaceKeepsaLiveSessionWithAndWithoutaUnit`) or where its canary is hidden
(`canaryHiddenByHidepidKeepsaLiveSessionInsteadOfAnsweringFromaScanThatSeesTooLittle`).

Every answer of `unload` ends with a stderr line `warden-unload-decider: <step>`, naming the step that
decided. The steps run in this order, and a step that cannot decide hands the question to the next:

- **step0.** The kernel's profile list is readable and lists none of the four names: 0, and an origin
  left behind is removed (`unloadOfAnOriginWhoseProfilesAreGoneAnswersFromStepZeroAndRemovesTheOriginAndTheLock`).
  An unreadable list counts as loaded. No row holds the unreadable list.
- **step1.** The session's `<id>.lock` in the store is held by a process that is not an ancestor of the
  helper: 75 (`unloadWhileaSeparateLauncherHoldsTheSessionLockBetweenItsLoadAndItsStartAnswersFromStepOne`).
  It is opened without following a link and without blocking
  (`stepOneOveraFifoaSymlinkaDirectoryOraRootFileReturnsAtOnceAsNoLock`). Only a regular file the
  daemon user owns counts, which is held by no test: no row holds a lock on a file of another type or
  owner.
- **D1.** In the initial pid namespace the helper decides itself, by a scan of every task's label
  (`handUnloadFromTheHostOfaLiveSessionAnswersCarryingFromTheInitialNamespace`,
  `forkChainPayloadAnswersCarryingToEveryHandUnloadAndStaysDenied`). It needs its own label to read
  `unconfined` (`confinedCallerHandsTheDecisionToTheUnitForaDeadSessionAndaLiveOne`), `/proc` to be its
  own, which is held by no test, and a canary to be visible: a child it forks, closes its lock in, drops
  to the daemon user and makes non-dumpable, which the scan must list with a readable label
  (`canaryHiddenByHidepidKeepsaLiveSessionInsteadOfAnsweringFromaScanThatSeesTooLittle`). `hidepid`
  hides a task by its owner's uid, the mount's `gid=` and the reader's capabilities, and the canary has
  the payload's uid and is not dumpable, so a `hidepid` that hides the payload from the helper hides the
  canary too. That holds for `hidepid` alone. A `/proc` whose visibility a security module decides is
  covered by no test.
- **D2.** Anywhere else it asks a transient unit, `systemd-run --wait --pipe`, to run `unload-initial`,
  which is D1 alone in the host's initial pid namespace
  (`sweepFromaFreshPidNamespaceKeepsaLiveSessionWhoseLockWasAbandoned`,
  `sessionOfaKilledJvmInAnEndedNamespaceIsReclaimedFromaFreshNamespaceFromTheHostAndFromTheHostWithoutaUnit`).
  Only the exact last stdout line `warden-unload-verdict: <code>`, read before the caller's own kill at
  the deadline less 500 ms, counts (`verdictTheUnitPrintsAfterTheCallersKillIsNeverTaken`,
  `everyNonAnswerFromTheUnitReachesTheOriginAndaVerdictThatIsNotLastIsNotTaken`,
  `unitThatIgnoresTermIsKilledBeforeTheDeadlineAndTheCallGoesOnToTheOrigin`). A unit's 0 counts only once
  the caller's own list shows the names gone (`unitAnsweringZeroWhileaNameIsStillListedFallsThroughAndNeverAnswersZero`).
  The unit is bounded with `RuntimeMaxSec` and stopped with `SIGKILL`, because a helper that traps `TERM`
  would otherwise decide past its bound (`unitWhoseHelperTrapsTermEndsAtItsBoundBySigkillAndFreesTheLock`).
  With less than 3 s left no unit starts (`callWithLessThanTheMinimumBudgetLeftStartsNoUnit`).
- **D3.** The caller's pid namespace is the one `load` recorded in `<id>.origin`, by the namespace id
  where both have one, else by the inode: the helper then sees every task of the session, which live at
  or below that namespace (`secondJvmInTheSameNamespaceWithoutaUnitReclaimsTheSessionTheFirstAbandoned`,
  `launchAndCloseInsideaFreshNamespaceUnloadWithAndWithoutaUnit`).
- **last.** 77 (`handUnloadFromaFreshPidNamespaceKeepsaLiveSessionWithAndWithoutaUnit`,
  `twoMoreSweepsFromaFreshPidNamespaceWithoutaUnitKeepTheLiveSession`).

The initial namespace is the one whose `NS_GET_ID` is 4. A kernel without that ioctl answers `ENOTTY`, and
the helper then compares the namespace's inode with 4026531836 instead
(`kernelWithoutTheNamespaceIdIoctlIsReadByTheInodeAndDecidesInTheInitialNamespace`).

**The per-session lock.** Every `load`, `unload` and `unload-initial` of one id takes
`<policy>/locks/<id>`, a root-only file, and `dump` takes none. So no `unload` sees a `load` half done (`unloadDuringaPendingLoadWaitsForItAndDecidesInTheInitialNamespace`,
`unloadWhileaLoadHoldsTheLockTimesOutAtItsDeadlineAndaLongerOneDecidesAfterTheLoad`). `load` takes it
after reading the body, loads with `apparmor_parser -a`, which refuses a loaded name, and publishes
the origin only after that succeeds (`originIsAbsentWhileTheParserLoadsAndPresentOnceTheLoadSucceeded`,
`loadOveraLiveSessionRacingAnUnloadInItsNamespaceIsRefusedAndTheUnloadKeeps`). An origin it cannot
publish makes it remove what it loaded (`loadOveraDanglingOriginLinkIsRefusedLeavingNothingLoadedAndTheLinkUnchanged`).
An `unload` releases the lock around its unit, which takes the same lock. A helper killed while its
canary lives frees the lock at once (`helperKilledDuringItsScanFreesTheLockAtOnceWhileItsCanaryLives`).

**The deadline.** warden passes the privileged command timeout less 2 s, and the sweep its remaining
bound, each clamped to 1000 to 600000 ms
(`helperDeadlineIsThePrivilegedCommandLessTwoSecondsClampedAndTheSweepsIsItsRemainingBoundClamped`).
The helper reads a value outside that range as its nearer end, and refuses only one that is not a whole
number (`deadlineAboveTheRangeIsReadAsItsMaximumAndOneBelowAsItsMinimum`).

**The work directory.** The helper removes its `session.*` directory on its end and on `HUP`, `INT`,
`PIPE` and `TERM`, in its shell phase and in its perl phase, and then exits with 128 plus the signal
(`workDirectoryIsRemovedOnaNormalEndAndOnTermHupAndPipeInEitherPhaseAndLeftBySigkill`, which sends all
but `INT`). A signal after `mktemp` and before the shell's traps, or after the hand-over to perl and
before perl's handlers, ends the helper by the signal and leaves the directory, held by no test. A `HUP`
its caller ignored stays ignored, and the helper finishes its action
(`helperWhoseParentIgnoresHupFinishesItsActionWhenaHupArrives`, which sets the ignore after `sudo`).
sudo-rs 0.2.13 passes that ignore on to the helper and resets a `PIPE` its caller ignored, which no
test holds, so the helper handles `PIPE` either way. `SIGKILL` leaves the
directory, and so does every other signal whose default action ends a process and that neither phase
handles, for example `QUIT`, `ALRM`, `USR1` and `USR2`. No row sends any of them but `SIGKILL`.
`run-gates.sh` counts what is left.

What will bite you:

- **The helper must run in its caller's pid namespace.** A `LinuxHostTools.sudo` wrapper that runs it
  elsewhere makes every recorded origin name the wrong namespace, and D3 can then answer 0 while the
  session lives. No row holds this.
- **The helper must descend from the JVM that holds the session's lock.** Step 1 takes a held lock for
  the caller's only when its holder is an ancestor of the helper, so a `LinuxHostTools.sudo` wrapper
  that starts the helper elsewhere makes every close of warden's own answer 75 and keep. No row holds
  this. It fails toward a kept session, never a removal.
- **The caller must be unconfined.** A launcher whose `sudo` inherits its AppArmor profile fails D1's
  label check and decides only through a unit
  (`confinedCallerHandsTheDecisionToTheUnitForaDeadSessionAndaLiveOne`). Without a unit every unload
  keeps, which no row holds.
- **Every holder of a warden helper grant on the host is trusted like the daemon uid.** An unload by
  such a holder whose scan completes before the outer bwrap's exec removes the profiles of a session
  that then runs unconfined for its whole life. The payload cannot do this: sudo refuses inside its user
  namespace, and the store is not bound into the sandbox. No row holds the window, and a root holder per
  session would close it.
- **Without the host's systemd a session is kept, never released.** That covers containers that cannot
  reach the host's systemd and hosts without `/usr/bin/systemd-run`, where the install step still
  installs the helper and D2 is never tried. A session such a caller did not launch in its own
  namespace stays loaded until an unload from the host reclaims it, and a container's private store is
  listed by no host sweep at all. No row holds the container case.
- **Every unload scans every task.** No row bounds the cost.
- **A distribution reload of AppArmor.** On Ubuntu 26.04 a `systemctl reload` and a `systemctl restart`
  of `apparmor.service` keep a profile loaded the way the helper loads a session's, outside
  `/etc/apparmor.d`, and its read denied. No row holds this.
- **Upgrading.** Once the install step of a contract 7 release has run, an older warden release refuses
  to launch, and a contract 7 release refuses until that install step has run (`rejectsTheContractThatTookTheGrantsBeforeTheDenies`,
  `acceptsTheHelperTheInstallScriptOfThisReleaseWrites`). A session still live from a release before
  contract 5 has no origin, so only an unload from the host's initial pid namespace reclaims it. Upgrade
  with no live session.

## The privileged call's output and timeout

The helper's output is collected on a thread of its own. Reading it to the end on the calling thread
blocks until the helper exits, which puts the read ahead of the only timeout there is and leaves that
timeout unreachable for exactly the hang it exists to bound. Both the call and the output drain have
their own caller-settable bound in `SandboxTimeouts`, and [decisions.md](decisions.md) says why the
first is one fixed default.

The call's timeout counts the time the launcher spends waiting on it, not wall time: each wait adds
the time since the last, but at most a step of 250 ms or an eighth of the timeout, whichever is
smaller. A stop of the launcher's job while the parser runs would otherwise time the call out once
the job continues, and the launch would fail with its policy's outcome unknown
(`stopOfTheLaunchersJobDuringItsPolicyLoadForLongerThanPrivilegedCommandIsAcceptedWithItsPayloadAfterTheContinue`,
`releaseCommandWhoseWaitIsStoppedForTwelveSecondsCountsOnlyOneStepOfTheGapAndEndsWithinPrivilegedCommand`).
A helper still running once the counted time reaches the timeout is timed out as before
(`commandStillRunningOnceItsCountedWaitReachesPrivilegedCommandIsTimedOutAfterOneStepOfTheGap`).

The input is written on a thread of its own, so a helper that never reads it is timed out too
(`commandThatNeitherReadsNorEndsIsTimedOutWithItsInputUnwritten`), also where the kill does not free the input
(`commandWhoseChildHoldsTheInputIsTimedOutWithoutWaitingForTheChild`). A helper or sudo that ends before it read the
whole input is answered with its exit and its words (`commandThatEndsBeforeItReadItsInputIsAnsweredWithItsExitAndItsWords`).
An exit of 0 without the whole input fails the launch, which unloads what the helper may have loaded
(`exitOfZeroBeforeTheWholeInputWasTakenIsNoSuccess`).

## Claims with no test behind them

- **What the helper's own reasons rest on**: that the parser follows a symbolic link in a path it is
  handed, that a load needs `CAP_MAC_ADMIN`, that a session writes nothing under `/etc/apparmor.d`,
  and that a profile with no attachment confines no executable. The tests above hold the helper's
  refusals and the profile names it loads, not these.
- **sudo-rs refuses a wildcard in a command argument.** That is the reason the helper exists. A test
  would install a sudoers line with one on a machine running sudo-rs and assert `visudo` rejects it.
- **The output drain keeps a helper that answers early from deadlocking against a full pipe.** A test
  would need a body larger than a pipe buffer.
