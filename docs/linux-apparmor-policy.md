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

The helper's actions are `load`, `unload` and `dump`, which prints the policy it would load and loads
nothing, so a test can read the clauses the helper writes. Loading and removing a profile is the whole
of what warden needs privilege for: it needs `CAP_MAC_ADMIN`, while running **under** a loaded
profile needs none.

## Why a helper exists at all, and why it accepts no path

The grant cannot be narrowed in sudoers itself. sudo-rs rejects a wildcard in a command argument, so
`apparmor_parser -r <directory>/*` is not a rule that loads, and naming the bare command would permit
any arguments.

A path argument bounds nothing when the grantee owns the directory it names, because the grantee can
plant a symlink in it and the parser follows one. So content is what gets bounded. The helper takes an
action and a 32-hex session id and writes every profile header itself: names, flags and the bwrap
attachment. The library supplies only the rule body of `warden-sandbox-<id>`, over standard input
rather than as a file, since a file the library's user can write is one it can swap for a link between
a check and the open. That profile has no attachment, so it attaches to no executable on the machine.

> `loadsAndRemovesExactlyTheThreeProfilesTheSessionIdNames`, which holds that the three are loaded
> and removed and not that nothing else is, `refusesEveryArgumentThatIsNotShapedLikeItsOwnSessionId`,
> `refusesToDumpThePolicyForAnythingButOneSessionId`

## What bounds the body

A body containing no brace cannot close the block the helper opened, so every profile declaration in
the file handed to the parser is one the helper wrote. An include is textual, so the include allowlist
names the exact abstractions warden emits rather than a pattern over a directory the helper does not
own, which could bring in a brace without writing one. `apparmor_parser -N` over the assembled file is
a backstop that has to name exactly the three expected profiles. It is not the boundary, because it
reports a profile's name and not its attachment.

> `refusesTheBodyThatWouldDeclareItsOwnProfile`, `refusesTheBodyThatWouldSpliceInItsOwnFile`,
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
> `rejectsTheContractThatStackedTheCallersProfileOverWardensOwnPlumbing`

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
`commandWhoseWaitIsStoppedForTwelveSecondsCountsOnlyOneStepOfTheGapAndEndsWithinPrivilegedCommand`,
`releaseCommandWhoseWaitIsStoppedForTwelveSecondsCountsOnlyOneStepOfTheGapAndEndsWithinPrivilegedCommand`).
A helper still running once the counted time reaches the timeout is timed out as before
(`commandStillRunningOnceItsCountedWaitReachesPrivilegedCommandIsTimedOutAfterOneStepOfTheGap`).

## Claims with no test behind them

- **What the helper's own reasons rest on**: that the parser follows a symbolic link in a path it is
  handed, that a load needs `CAP_MAC_ADMIN`, that a session writes nothing under `/etc/apparmor.d`,
  and that a profile with no attachment confines no executable. The tests above hold the helper's
  refusals and the profile names it loads, not these.
- **sudo-rs refuses a wildcard in a command argument.** That is the reason the helper exists. A test
  would install a sudoers line with one on a machine running sudo-rs and assert `visudo` rejects it.
- **The command timeout bounds a helper that hangs.** A test would need a privileged command that
  hangs on demand.
- **The output drain keeps a helper that answers early from deadlocking against a full pipe.** A test
  would need a body larger than a pipe buffer.
- **The body is written before the timeout starts.** A helper that never reads its input leaves that
  write blocked once the pipe is full, with no bound of its own.
