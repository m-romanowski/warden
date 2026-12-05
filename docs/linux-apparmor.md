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
with `priority=1`, one level above the default, and is the only clause in a generated profile that
carries a priority, so nothing of warden's own can out-rank a caller's deny.

> `denyStillWinsRegardlessOfEmissionOrder`, `ordinaryAllowWrittenBeforeDenyStillLosesToIt`,
> `onlyTheDeclaredExceptionCarriesQualifierAnywhereInTheProfile`,
> `declaredExceptionInsideDenyGlobActuallyAllowsTheRead`

## What bwrap owns, and what the profile owns

bwrap owns what AppArmor cannot express: the network and pid namespaces, and making a path reachable
at all. The profile owns access. One broad bind of the sandbox root is deliberate, because the
carve-outs inside it are the profile's job rather than the mount plan's.

The payload runs as pid 2 under bwrap's own init, not with `--as-pid-1`. A namespace's init ignores
every signal it installs no handler for, so a payload made pid 1 would be beyond the reach of a
graceful termination request. Whatever the bridge entrypoint backgrounds outlives its exec, and the
kernel reaps it with the namespace.

A graceful request goes to the descendants of the handle a launch returns and not to that process,
which is bwrap: it installs no handler, and `--die-with-parent` takes the namespace's init down with
it, so signalling it would kill the payload part way through its own handler. The forceful pass
signals bwrap too. Descendants are listed again on each pass, because a busy or hostile shell can
fork up to the moment it is killed.

> `runsThePayloadAsAnOrdinaryProcessBesideTheNamespacesOwnInit`,
> `letsThePayloadsOwnTerminationHandlerRunToCompletion`,
> `boundsTheGraceGivenToPayloadsThatNeverActOnTheRequest`,
> `leavesNothingRunningInTheSessionNamespaceOnceThePayloadExits`

Egress is the namespace's and not the profile's: `--unshare-net` leaves only loopback, and the one
route out is a bridge to the host-side proxy over a bind-mounted Unix domain socket, see
[network-egress.md](network-egress.md). The blanket `network,` clause in the caller's profile grants
the payload's own sockets inside that namespace, which the payload's own listener in the
control-plane test needs.

> `answersAsManyControlPlaneRequestsAsItHasBridgedConnectionsAndThenStops`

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
leaving it to each caller makes one missed site a silent hole. An exception gets no directory
spelling, so it reaches the path it names and not that path's listing.

AppArmor mediates the whole path rather than each component, so a deny over a directory's own name
takes nothing away from a file inside it.

> `denyNamingTheDirectoryAlsoRefusesCreatingIt`,
> `denyNamingTheDirectoryAlsoRefusesRenamingStagedContentOntoIt`,
> `allowNamingTheDirectoryGrantsListingItWithoutGrantingItsRelocation`,
> `exceptionNamingTheDeniedContainerItselfStillDoesNotListIt`,
> `exceptionInsideTheDeniedTreeStillDoesNotListOneDirectoryThere`,
> `denyOverEveryDirectoryNameLeavesTheFilesInsideThemReadable`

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
> `refusesTheAllowItsOwnBootstrapDenyWouldSubtractFrom`,
> `refusesTheExceptionInItsOwnDeniedRegionExactlyWhenItNamesExecute`,
> `carriesTheAllowBroadEnoughToCoverThatDenyWithoutNamingIt`

## warden's own control plane

The payload enters the caller's profile only at the per-session payload shell, so the bridge
entrypoint and its socats run under the two confinement profiles alone and a caller's deny over a
path the plumbing opens takes nothing from the launch. Inside the caller's profile, warden's own
files each get a clause of their own, and none is granted as a tree, because a tree clause would
grant every name in the directory and not only the files warden opens, leaving the read-only bind as
the one thing in the way. The payload shell carries `mrix`, because the transition lands there and
the kernel checks the image load against this profile. The in-sandbox proxy socket carries `rw`,
which a connect from the payload needs. Why the other reserved clauses are still needed while the
plumbing runs outside this profile is shown by no test.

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

The refusals in this section come as two exception types, and a caller catching only one misses the
other. A mount spelled through a link, a mount or root that resolves to nothing, and a bind sharing a
name with a bootstrap tree raise `SandboxRuleRejectedException`. A root that moved since it was
resolved and a mount or root shadowing warden's own setup or its session store raise
`IllegalArgumentException`.

> `refusesTheDeclaredMountSpelledThroughLink`, `refusesThePairThisMachineDisagreesWith`,
> `refusesTheSandboxRootSpelledThroughLinkOntoTheSessionStore`,
> `refusesTheSandboxRootAtEveryNameOneOfItsOwnReservedPathsResolvesTo`,
> `refusesTheSandboxRootThatWouldShadowItsOwnSetup`, `refusesTheDeclaredMountThatWouldShadowItsOwnSetup`

## The helper executables

AppArmor checks an exec against the resolved path, so a clause naming a symbolic link matches
nothing, and a helper spelled as a link is refused rather than resolved in the generator. The
launcher resolves socat, the one tool the profile carries a clause for, before handing it over, and
the bridge names socat by absolute path so the sandbox does not search for it. Resolution is an
injected function, the seam for an embedder that trusts only its own vendored binaries, and it fails
closed naming the tool when nothing matches.

The per-session bwrap and shell are copies at a path no other session shares, because the path is
the only thing scoping a profile to one session and a profile attaches by resolved exec path. A
setuid bwrap loses the setuid bit in the copy, which costs nothing on a kernel offering unprivileged
user namespaces, the only kind this works on. The copies and the bridge script get explicit modes,
because whoever may rewrite the script chooses what the payload's profile is entered to run.

> `refusesTheHelperExecutableSpelledThroughLink`,
> `namesSocatByAbsolutePathSoTheSandboxDoesNotResolveItFromPath`,
> `failsClosedRatherThanReturningNullWhenNothingOnPathMatches`,
> `usesTheInjectedLinuxToolResolverInsteadOfThePathDefault`,
> `givesEverySessionThreeNamesNoOtherSessionShares` for the profile names alone,
> `concurrentSessionsEachEnforceTheirOwnRulesAndNeitherSeesTheOthers`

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
component-sorted label the kernel renders. Both tests below read profile text, so the signals a
runtime needs and the label the kernel renders are in the unheld section.

> `rejectsReasonContainingLineBreak`, `permitsSignalsWithinThisProfileAndNoWider`,
> `rendersTheStackedLabelInTheOrderTheKernelSortsItInto`

## The session policy and its store

One session loads three profiles as a unit: a confinement profile attached to the session's own bwrap
copy, which lets an unprivileged bwrap build its namespaces, a capability-stripping profile stacked
with it, and the caller's profile, which the payload shell transitions into. Removing them belongs to
the session directory
rather than to a handle from the load: a load interrupted after the kernel took the policy leaves no
handle, and the profiles would outlive every session. So closing a session removes the policy its
own directory names, by name, whether or not the load reached the kernel, because the profile the
kernel holds outlives the file it was parsed from. A load whose outcome is
unknown, because it timed out or was interrupted, is not removed at once: the session is abandoned
with its lock released, and the next JVM's sweep reclaims it. Nothing is shared between
sessions, so nothing needs a lock across them, and nothing outside warden's own state directory is
written or reloaded.

Each session is a directory under one fixed store with a lock file beside it, taken before the
directory exists. The directories are created owner-only, because they hold what the kernel is about
to run and the process's umask is not warden's to trust. A sweep once
per JVM reclaims every session whose lock nobody holds, because a profile whose session is gone would
otherwise stay loaded until reboot with its attachment path a grant to whoever recreates it.

> `loadsAndRemovesExactlyTheThreeProfilesTheSessionIdNames`,
> `removesTheSessionPolicyOnCloseEvenWhenNothingEverHeldTheHandleToIt`,
> `closesTheSessionWhosePolicyNeverReachedTheKernel`,
> `createsEverySessionDirectoryReachableByItsOwnerAlone`,
> `createsTheSessionLockReadableByItsOwnerAloneEvenWhereOneWasLeftBehind`,
> `reclaimsTheProfilesAndFilesOfTheSessionNoOneIsHoldingAnyMore`,
> `leavesTheSessionAnotherProcessIsStillHolding`

## What is checked before any session can launch

If the install step has not run or has been undone, every launch fails closed naming what is missing.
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
> `reportsEveryPrerequisiteInTurnSoTheGateCannotBeUnwired`

## Claims with no test behind them

Each is in the code and nothing fails when it stops being true.

- **The profile includes `abstractions/ssl_certs`.** Only `abstractions/base` is asserted. Without
  the trust store the individual certificates are reachable through a granted tree while the
  concatenated bundle a TLS client opens is not, and the failure names nothing actionable. A test
  would assert the include and complete a TLS handshake inside the sandbox.
- **What the two included abstractions grant.** They are the distribution's, and reads they grant
  over system configuration are readable with no rule naming them. A machine that extends the
  abstraction's home-directory list grows a private region warden's own denies do not cover.
- **A reason carrying a brace or the token `include` is refused.** A test would hand the generator
  one of each and assert the refusal.
- **`apparmor_parser` rejects an exec-qualified letter in a deny rule**, which is why a deny emits a
  bare `x`. The emission is asserted and loads. A test would hand the helper a body carrying the
  qualified spelling and assert the parse fails.
- **A load whose outcome is unknown.** Its profiles stay loaded until another JVM's sweep, and no
  test drives a load that times out.
- **The signals a runtime needs, and the label the kernel renders.** Both are held as profile text.
  A test would run a JavaScript runtime under the profile, and read the stacked label from
  `/proc/self/attr/current` inside a launch.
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
