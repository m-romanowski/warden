# Deny spellings

Both kernels match the one name they resolve a path to. A deny covers an object exactly when that
name is in the clause set, so a rule written in any other spelling of the same object mediates
nothing. `ResolvedDenySpellings` expands each deny into every spelling the kernel may present for it.
This page says why the expansion has the shape it has, and what it leaves open.

## Spellings are added, never taken away

A rule the caller wrote stays in the profile exactly as written, whatever is derived beside it, and
an ordinary allow is never rewritten at all. Replacing the caller's spelling would require the
derivation to be right about every name the kernel may present, and keeping it costs one clause.

The raw Seatbelt deny matrix explicitly grants both the linked workspace spelling and its resolved
directory, plus metadata access to the fixture's link entries. Without those, its positive control
can fail before any deny is tested. This is a fixture grant, restricted to the fixture's own tree;
production still leaves ordinary allows alone.
The same grants apply to the positive control and denied run, and every original deny is retained.

A leaf symbolic link keeps its own name as well as what it points at, because the link entry is what
`lstat`, `readlink` and `unlink` act on while the bytes live at the target.

> `leavesEveryOrdinaryAllowExactlyAsItWasSpelled`,
> `keepsTheDenyWhenAnOrdinaryAllowAlreadyNamesTheCanonicalPath`,
> `carriesBothSpellingsOfOneDenyWhicheverTheCallerWrote`,
> `keepsTheLeafsOwnNameAndAddsWhatItPointsAt`, `addsNoNameWhenThePathCarriesNoLink`

## What is resolved, and what is refused instead

An exact path is resolved through every component, interior links and the target's own included. A
pattern has only its literal directory prefix resolved: what a wildcard names is decided when the
access happens, so a link sitting below the first wildcard is not followed, and a deny whose
wildcard part spans one does not reach what is behind it. That is why a credential blacklist is
anchored on the filename.

An `ALLOW_EXCEPTION` is refused rather than resolved. A deny may be widened safely, an exception may
not: resolving one would hand the confined process access at a name the caller never wrote, through
a link whose target the confined process may be able to choose. The further names of an accepted
exception, those of a sandbox root spelled through a link, lock the directories above it and grant
nothing.

> `linuxLocksEveryPresentedExceptionSpellingWithoutDerivingGrant`

A target resolving to the filesystem root, a chain this machine will not follow to the end, a
symbolic link loop and a component this machine cannot read are refused at launch rather than
carried as nothing. A component inside the sandbox root is the confined process's own to write, so
the refusals for the root and for an unreadable component ask the caller to check the workspace
before changing the rule.

> `addsTheCanonicalNameOfAnInteriorLink`, `resolvesTheTargetsOwnComponentsAndNotJustItsName`,
> `resolvesTheLiteralDirectoryPrefixOfPattern`, `refusesTheExceptionSpelledThroughLink`,
> `carriesTheExceptionSpelledAsThisMachineNamesIt`,
> `refusesTheRuleWhoseTargetResolvesToTheFilesystemRoot`,
> `refusesTheChainThisMachineWillNotFollowToTheEnd`, `refusesTheSymbolicLinkLoop`,
> `refusesTheLaunchWhenPathComponentWillNotResolve`

## Another case or Unicode form of the name

On a macOS volume that keeps case without telling it apart, `locked` and `LOCKED` are one directory, and so
are the composed and the decomposed form of an accented name. Seatbelt folds both before it matches, so warden
derives no spelling for them. On macOS 26.6.2 a `WRITE` deny holds an existing file written or moved through
another spelling, and a free name made in another spelling, for a pattern and for an exact path. A resolver can
therefore disagree with the caller about a spelling that does enforce, which is the second reason the expansion
adds rather than replaces. On Linux another case is another name.

> `coveredFileIsHeldUnderEverySpellingOfItsName` and
> `freeNameTakesNoContentOfThePayloadInAnotherSpelling` of `SeatbeltFoldedSpellingEnforcementTest`. For warden's
> own profile name `profileReachedThroughEverySpellingTheVolumeFoldsToIsRefusedWhereTheSiblingRuns` and
> `payloadCreatesNoEntryOfTheProfileOrProbePrefixInAnySpellingWhereTheNearMissIsCreatedAndTheNextOverBudgetLaunchSweepsAndStarts`

## The reverse direction: what the namespace presents

This is the direction a caller does not expect, and on Linux a rule missing it is carried and
mediates nothing. A caller who writes the **resolved** name of an object gets only that name, and
inside the namespace it may not exist: a component above the sandbox root is a plain directory bwrap
made while binding the root, so the host's link there says nothing about what the kernel presents. So
the expansion asks, of every name it already denotes and not only the written one, what the namespace
presents for it.

A linked ancestor inside something the namespace mounts over is followed, because a link there is
the host's own. A member the namespace creates empty is skipped, because nothing the host resolves
it to stands behind that name inside.

> `carriesTheDenyWhicheverSpellingOfTheObjectTheCallerWrote`,
> `presentsAnAncestorUnderThePathsTheNamespaceCreatesEmpty`,
> `carriesEveryDenotedNameAndNotOnlyTheWrittenOne`,
> `followsTheLinkedAncestorSittingInsideSomethingTheNamespaceMountsOver`,
> `derivesNoSpellingFromTheMemberTheNamespaceCreatesEmpty`

## A region that contains a kept member

A subtree deny can contain a member the namespace keeps, such as the sandbox root, rather than sit
under it. Inside the namespace the part of the region that exists is the member itself, under its own
name, so the deny is carried there with the pattern's tail applied at the depth the pattern has
already spent reaching the member. Appending the whole tail instead puts every clause that many
components too deep, which covers neither what the caller named nor anything else their pattern
reaches, and covers a file they had granted. A segment that cannot name the component it is aligned
with carries no clause rather than a widened one.

A segment holding `**` can be at more than one depth when it reaches the member, and every `**` in it
is asked, because the last is not always the one that straddles: `w**b**` over a slack of `ws` is
named by its first. The widest straddle is the only one carried, because its clause contains every
narrower one.

> `carriesTheNameOfEveryKeptMemberTheRegionContains`,
> `carriesTheRegionDenyAtTheDepthThePatternAlreadySpent`,
> `spendsEveryComponentOfTheSlackTheRegionLeaves`,
> `carriesTheRegionDenyFromWhicheverRecursiveSegmentStraddlesTheMember`,
> `carriesTheWidestStraddleWhenMoreThanOneRecursiveSegmentNamesTheSlack`,
> `carriesTheSubtreeDenyOverTheRegionThatContainsTheRoot`

## Asking whether a clause names a path is the engine's question

The straddle, and whether a caller's own `ALLOW` fills the name an exception asks for, both need one
answer: does the clause the Linux kernel will carry match this path. It is answered over the clause
as AppArmor reads it rather than under `java.nio.file` semantics, in two respects:

- **rooted as the clause is rooted.** `**/*.log` reaches the kernel as `/**/*.log`, and AppArmor's
  `**` does not match the empty string between two separators. Read the other way, an exception at
  `/app.log` would be accepted on the strength of a pattern whose loaded clause refuses the write
- **over bytes.** A `?` takes one byte, so a two-byte character costs two of them

> `answersWhetherThePatternNamesThePath`, `readsBothSpellingsOfTheLeadingPathWildcardAsOneClause`,
> `countsOneByteForEachSingleCharacterWildcard`, `refusesToLetOneLeadingWildcardStandForEveryPath`,
> `answersThePatternOfNothingButPathWildcards`, and against a real kernel
> `agreesWithTheKernelAboutWhatTheClauseMatches`. Of its three refused rows only `/tmp/a?c, /tmp/aąc`
> has a control beside it, the accepted `/tmp/a??c, /tmp/aąc`. `/tmp/*, /tmp/nested/deeper` writes
> under a directory that does not exist, and `**/*.log, /app.log` writes at the namespace root while
> the control writes in the workspace, so neither can tell the clause from another refusal

## What the derivation does not read

Whether a file, a directory or nothing sits at a name changes no clause. The payload owns the file
type at any name it can write, so a derivation that branched on the host's answer would be deciding
from a value the confined process can change after the decision. A prefix that is a regular file
at launch still gets its resolved spelling.

> `carriesTheResolvedSpellingWhateverTheHostHoldsAtThePrefix`,
> `derivesTheSameClausesWhateverTheHostHoldsAtTheName`,
> `carriesThePresentedSpellingWhereTheDeniedPrefixLeadsNowhere`,
> `refusesTheDeniedRegionWhateverTheHostHeldAtItsPrefix`

## Every spelling is pinned, the derived ones included

The pinned-ancestor pass and the per-target clauses take every spelling. The one exception is the
basename freeze on macOS, which takes only the names the caller wrote, because it reaches every file
of that name on the machine and a derived basename is a name the caller never chose.

> `locksTheDerivedNameInBothForms` as Linux profile text, `freezesTheBasenameTheCallerWroteAndNoOther`
> as macOS profile text. At the kernel on both platforms:
> `linkToTheRegularFileAtLaunchKeepsTheDirectoryTheHostMakesOfThatFileDenied` and
> `missingAncestorSharedByDerivedAndWrittenRulesStaysMissingInEveryRuleOrder` for a derived ancestor.

## Determinism

The kept set arrives as a `Set.copyOf`, whose iteration order is salted per JVM run. The decision is
the same in any order, since a deny set is a union, but a profile that is not the same text twice
cannot be diffed or held by a digest, so members are taken in sorted order.

> `derivesTheSameTextWhicheverOrderTheMembersArriveIn`

## macOS: the data volume

The data volume's firmlink prefix is stripped from a deny. A firmlink is not a symbolic link, so
nothing on such a path resolves, while the kernel presents the stripped name.

> `refusesTheFileWhenTheDenyNamesItThroughTheDataVolumePrefix`

## A refusal prescribes a spelling only where it means the same inside

Where an exception is refused for being spelled through a link, the message gives the resolved name
as a fact and asks the reader to look from outside the sandbox where the link leads and who made it,
and to write that name only where it is the one meant. A reader who acted on the log alone would
otherwise open, for an exception, whatever file a payload of an earlier session had pointed the link
at. It advises that name only where it means the same thing inside the sandbox. Through a mount the
kernel fills it does not: `/proc/self` resolves to the launching JVM's pid on this machine, while
inside the confined process is pid 2, so that message prescribes nothing and asks for the pid meant.
Where the resolved name is one the launch binds nothing over, the message says so and names what the
launch does bind. The declared-mount refusal carries the same look-first wording before it advises
the resolved mount point.

> `prescribesTheResolvedNameOnlyWhereThisLaunchBindsIt`,
> `prescribesTheResolvedNameWhereTheLaunchHasNoNamespace`,
> `refusesTheProcSelfExceptionWithoutPrescribingThisMachinesPid`,
> `noRefusalOverResolvedOrUnresolvableNamePrescribesTheResolvedPathWithoutTheLookFirst`

## What a rule list pays for this

Each is a cost an existing rule list carries without asking for it.

| | shape | witness |
| --- | --- | --- |
| the derived lock's cost | a subtree deny over a link to a regular file derives a pattern under that file's own name, so the file becomes a pinned ancestor. On Linux its lock carries `w` at the file's name, which reads as refusing writing, renaming and deleting the file, operations the caller granted and their own pattern reaches nothing under. An `ALLOW_EXCEPTION` over the file is emitted with `priority=1` and out-ranks that `w`, so it is the caller's way to take them back, unless the file is also above another exception. On macOS the ancestor lock's unlink and clone carry a directory filter, so only creation at that name is refused | `locksTheDerivedNameInBothForms` as Linux profile text, no kernel test for the refused write. For the exception, at the kernel on both platforms, `writeExceptionOverTheFileBehindDeniedLinkWorksAgainInTheSessionAfterItsRemoval` |
| a region containing the root | a deny spelled in the resolved form of a region that contains the sandbox root leaves the whole workspace unreadable | `AppArmorDenyEnforcementMatrixTest`, row `linked root, region above the root` |
| the lock ignores access kinds | a deny naming only `EXECUTE` or only `LOCK` still refuses renaming the directories it pins. This is decided, because both ways of narrowing it were unsound, see [decisions.md](decisions.md) | `executeDenyHoldsWhereTheWriteGrantNamesDirectoriesOnly` for `EXECUTE`, nothing for `LOCK` |

## Claims with no test behind them

- **Directory-ness does not travel from an exact path.** A deny written as one exact path ending in a
  separator has its derived spellings computed as paths, which drop the separator, so they name
  whatever sits at the resolved name, a file included, where the caller's spelling names only the
  directory. A pattern's derived spellings keep the tail as written, separator included, which
  `carriesTheDirectoryNameTheTrailingSeparatorSpells` holds. A test would deny `<link>/` through a
  linked directory and assert which names the derived clauses cover.
- **A `READ` deny in another case or Unicode form at the bytes of a file.** The rows for the fold deny
  `WRITE`, and for `READ` only the metadata of a directory denied in another case is held
  (`callerDenyOverAnAncestorOutranksItsAddressWhicheverOrderTheRulesCameIn`). Both kinds are carried by
  the same form of clause. A test would deny `READ` over `locked/key` and read `LOCKED/key`.
