# The rule model

The one document a caller has to read. Nothing here is true of a single kernel only, except where it
says so. What each shape costs on each platform, row by row, is in [limits.md](limits.md).

## A glob or one exact path, and why the question is asked at the API

`RulePath.glob` and `RulePath.literal` are separate because only the caller knows which they meant,
and there is no spelling that is safe to guess at. `/home/me/My*Project/**` is a rule over four
hundred sibling directories if the `*` is a wildcard and a rule over one directory if it is part of
that directory's real name. A translator handed the bare string picks one and says nothing.
`RulePath.tree` is everything under one exact directory. An ordinary allow carrying `READ` over a
pattern ending in `/**` that names a directory's contents, a tree among them and `/**` itself not,
also reads that directory, on both platforms, because a listing names only children the pattern
already covers. Without it an agent cannot list the top of its own workspace. On macOS every ordinary
allow over a tree but a `LOCK`-only one also gives that directory's metadata, see
[macos-seatbelt.md](macos-seatbelt.md). On Linux a tree's directory inside the sandbox root can be
entered and stat'ed under a `WRITE`-only tree, with no rule of its own, and is not listed. Writing,
running or locking it stays a rule of its own written with `literal`. `literal` and `tree` quote for
the caller, and `quote` is public for a caller composing a pattern out of its own fragments and
wildcards.

> `AppArmorTreeRootEnforcementTest.writeOnlyTreeRootIsAddressedWithoutRuleOfItsOwnButNotListed` in
> Lima

> `TreeRootReadTest`, whose rows are
> `seatbeltReadsTheRootOfEveryReadTreeAsDirectoryAloneAfterTheOrdinaryAllowsAndBeforeTheFirstDeny`,
> `appArmorListsTheRootOfEveryReadTreeWithTheListingModeAloneWhateverTheTreeCarries`,
> `readsNoRootOfTreesThatCarryNoRead`, `readsNoRootFromDeniesAsksOrExceptions` and
> `readsNoRootForTheTreeOverTheFileSystemRootOrPatternsWithoutContainer`, and in tart
> `SeatbeltWorkingDirectoryEnforcementTest.shellEntersAndNamesItsGrantedRootWhetherOrNotTheCallerAddressesTheAncestorsOrGrantsTheRootItself`

> `literalAndGlobDisagreeAboutTheWildcardAndAboutNothingElse`,
> `readsTheEscapedWildcardAsTheCharacterItNames`,
> `quotesTheCallersOwnSpellingBackSoRefusalsNameSomethingSearchable`

## What is refused rather than translated

`**` spans separators, `*` one segment, `?` one character, which AppArmor reads as one byte, and `\`
escapes what follows. A pattern is parsed once, where the caller wrote it, and both translators and
every rule-shape check read those tokens, so one rule list cannot mean two policies and a shape
neither platform can carry fails at the call that built it rather than at launch.

| refused | why |
| --- | --- |
| a `[...]` class or a `{a,b}` alternation | neither translator carries one, AppArmor spells alternation with braces, which the privileged helper refuses in a body, and carried as text either matches a filename spelled that way and nothing else |
| a double quote, escaped or not | SBPL's `#"..."` literal has no escape for its own terminator, so `\"` ends it and the rest of the clause is read as profile syntax. AppArmor could carry one, and it is refused there too so one rule list stays one policy |
| a NUL byte, or a trailing backslash escaping nothing | no path can hold the first, and the second names no path |
| `.` or `..` as a whole segment | both kernels canonicalise before matching, so the clause matches nothing while the file reads out at the path the caller denied. Normalising works only for a literal, since `*/../x` leaves the parent unknown |
| a target starting with neither `/` nor `**` | AppArmor prepends the separator while SBPL reads the pattern as written, so the two name different paths, and a target with no wildcard names none on macOS |

Two spellings are normalised instead, because a rule decided by how many characters a caller typed is
one nobody can review: a run of separators is one separator, and a run of stars inside one segment is
one `**`. `/**/**/x` is not collapsed, since it needs the depth it names.

> `refusesTheConstructNeitherPolicyLanguageHas`,
> `refusesThePatternWhereTheCallerWroteItRatherThanAtLaunch`,
> `rejectsDoubleQuoteRatherThanClosingTheSbplStringLiteralEarly`,
> `refusesThePatternEndingInAnEscapeWithNothingToEscape`, `refusesTheSegmentNoFilenameCanBe`,
> `refusesTheRuleWhoseTargetDoesNotStartAtTheRoot`,
> `acceptsTheRuleWhoseTargetStartsAtTheRootOrSpansEveryDepth`,
> `readsRepeatedSeparatorsAsTheOneSeparatorTheyName`,
> `readsAnyRunOfStarsAsTheOneRecursiveGlobTheLanguageSaysItIs`,
> `keepsTwoRecursiveGlobsApartWhenOneSeparatorSitsBetweenThem`

## Precedence, and the bounds on an exception

A `DENY` beats every `ALLOW` it overlaps, wherever either sits in the list. `ASK` folds to `DENY`,
because filesystem access is mediated in-kernel and there is no synchronous channel to ask an
operator mid-syscall.

`ALLOW_EXCEPTION` is the one decision that out-ranks a deny, so its shape is bounded: one exact path,
no wildcard, no trailing separator. A glob's breadth does not follow from its shape, since `**/*a*`
names one literal character and hands back every credential file whose name holds an `a`. An
exception naming `EXTERNAL_DIRECTORY` without `READ` is refused too, because neither platform can
carry addressability alone on an exception: Linux folds the kind into the letter that reads bytes,
and on macOS an exception gets every read leaf, data included.

> `denyStillWinsRegardlessOfEmissionOrder`,
> `ordinaryAllowLosesToTheDenyItOverlapsWhicheverOrderTheTwoAreListedIn`,
> `asksFoldToDenyBecauseThereIsNoSynchronousApprovalChannelAtTheSyscallBoundary`,
> `refusesTheAskRuleTheSameWayAsTheDenyBecauseBothPlatformsCarryItAsOne`,
> `refusesAnExceptionCarryingAnyWildcard`, `refusesAnExceptionNamingTheDirectoryRatherThanOneFileInIt`,
> `refusesTheTreeFactoryAsAnExceptionBecauseThatIsWhatItBuilds`,
> `refusesTheExceptionThatOnlyAddressesThePathBecauseThatMeansTwoThings`,
> `acceptsTheExceptionThatAddressesThePathBesideTheReadBothPlatformsGrant`

Every exception also locks the directories above its path, and no other rule gives that back. What it
costs is in [limits.md](limits.md#the-directories-above-an-exception).

## What a deny or exception costs above its target

A pattern matches names, and a name stops naming the same bytes once something moves them. So every
deny or exception, whatever kinds it names, `EXECUTE` and `LOCK` included, also locks the directories
its pattern pins against being renamed or removed, and against being created at that name, on Linux for every
pinned directory and on macOS where it is one exact path. Why the lock does not look at the deny's
kinds is in [decisions.md](decisions.md).

A pattern over a directory's contents never covers the directory itself, on either platform, beyond
the read and, on macOS, the metadata an ordinary allow derives for it above. So a deny over
`<dir>/**` also carries a clause over `<dir>`, with the deny's own kinds: a write deny refuses
creating or renaming onto it, and a read deny refuses listing it, the derived read included.

What a deny naming `READ` or `EXTERNAL_DIRECTORY` adds on top, refusing deletion and creation at the
names it covers, depends on whether it names one exact path and differs by platform. That table is in
[limits.md](limits.md). An `EXECUTE`-only or `LOCK`-only deny adds neither.

> `locksEveryDirectoryWhoseRenameWouldCarryTheDeniedPathOutOfEveryClauseEmitted`, which models a
> `READ` or `WRITE` deny, `executeDenyHoldsWhereTheWriteGrantNamesDirectoriesOnly` for `EXECUTE`,
> and for `LOCK` nothing, see [limits.md](limits.md). The matrix rows `execute denied alone` and
> `lock denied alone` of `AppArmorDenyEnforcementMatrixTest` hold that neither adds a deletion or
> creation refusal. `namesTheDirectoryWhoseContentsTheSubtreePatternCovers`,
> `writeDenyOverSubtreeAlsoRefusesCreatingTheContainerItself`,
> `readDenyOverSubtreeAlsoRefusesListingTheContainerThatNamesItsFiles`

Which directories are pinned is derived from the pattern, for the written pattern and for each
shallower reading of a leading `**`. A literal segment is pinned because renaming it carries the path
out, `?` because a rename to another length escapes it, and `*` because a move to another depth does.
A segment that can name any directory pins nothing where every segment before it is a `**`, which
absorbs the move. `*?` names what `*` names, since a segment is never empty, so it pins nothing there
either, and `?*` the same, which the rename search holds though no `RulePathTest` row does, while
`??*` demands two characters, names some directories and not others, and is pinned. So the broader
the literal prefix, the more the deny freezes: `/w/sub/secret` pins `/w` and `/w/sub`, and `**/.env`
pins nothing.

> `pinsEverySegmentTheRenameCouldCarryThePathOutOf`,
> `pinsTheSegmentSpelledWithTheSingleCharacterWildcard`,
> `pinsTheSingleSegmentWildcardBecauseItStaysInOneSegment`,
> `pinsNoDirectoryForThePatternAnchoredOnTheNameAlone`,
> `keepsPinningBelowTheSegmentThePatternLeavesWildcard`,
> `namesEveryShallowerReadingTheRecursiveGlobItselfMisses`,
> `locksNoDirectoryWhoseRenameCarriesTheDeniedPathNowhere`

## Why a lock that reaches everywhere is refused rather than carried

Every lock is a write refusal on a directory name. A lock whose last segment carries `**` would
refuse renaming and creating every directory below it, and a lock with no literal segment every
directory there is: `<ws>/**/secret.txt` needs `<ws>/**`, a lock over the whole granted workspace.
So a deny is refused where the caller writes it when a lock it needs, or its subtree container, ends
in a segment carrying `**` or names no literal segment at all. A lock that stops one level inside a
literal, such as the `/w/*` that `/w/*/secret.txt` needs, is carried.

A deny whose last segment holds a `**` with a name after it, behind a segment that pins a position,
such as `<ws>/**.pem`, is refused for the same reason: it reaches every directory below `<ws>` while
covering none of them, so one `mv` of such a directory carries the key out.

> `refusesTheDenyEnforceableOnlyByFreezingEveryDirectoryBelowItsPrefix`,
> `refusesTheDenyEnforceableOnlyByFreezingEveryDirectoryWhateverKindItNames`,
> `refusesTheDenyMadeOnlyOfWildcardsBecauseOneRenameCarriesThePathPastIt`,
> `refusesTheDenyWhoseLastSegmentAbsorbsDirectoriesItDoesNotCover`,
> `acceptsTheDenyWhoseLocksEachNameTheDirectoriesTheyRefuse`

## Writing a credential blacklist

Anchor it on the filename and nothing above it. `quote(root) + "/**/.env"` is refused as a `DENY`:
it does not cover `<root>/.env`, because a `**` behind a literal does not match the empty name, and
holding it would mean locking every directory below `<root>`. `**/.env` reaches every depth including
the root level and pins nothing.

A deny naming a **directory** segment is matched against that directory's canonical name, and only
an exact path or a pattern's literal prefix is resolved for the caller. So `**/.ssh/id_rsa` does not
reach the key when `.ssh` is a link into a dotfiles checkout, while `**/id_rsa*` does, because
whatever name the kernel presents still ends that way. See [deny-spellings.md](deny-spellings.md).

> `coversEveryDepthForTheLeafAnchoredDenyTheCredentialBlacklistIsWrittenWith`,
> `refusesTheDenyEnforceableOnlyByFreezingEveryDirectoryBelowItsPrefix`,
> `resolvesTheLiteralDirectoryPrefixOfPattern`

## The access kinds

**`EXTERNAL_DIRECTORY`** over one exact path is addressable, not listable, and `READ` beside it
gives a listing. The directories a confined process walks through on the way to an allowed path need
no grant of it on macOS, where the profile addresses each directory above an ordinary allow itself,
see [macos-seatbelt.md](macos-seatbelt.md). On an allow it hands out a file's bytes on Linux and its
metadata alone on macOS.

> `addressesEveryDirectoryFromTheTreeGrantUpToTheFileSystemRootAsDirectoryAlone`, and
> `SeatbeltAncestorMetadataEnforcementTest.everyShellEntersAndListsItsGrantedRootWithNoAncestorTheCallerWrote`
> in tart

**`EXECUTE`** is distinct from `READ`: a readable path without it does not run. On a `DENY` it
refuses running the path where it sits and leaves reading, copying and moving the file alone, so
where the rule list lets the payload write elsewhere the program is copied and run from the new
name. Name `READ` beside it for a program that must not run at all, which only the Linux test can
fail to hold.

**`LOCK`** is Linux only. There a writable path without it cannot be locked, so grant it for the
trees a process keeps lock-taking state in. A deny naming only `LOCK` is defeated
by renaming the file to a name where write and lock are granted. A deny naming `WRITE` without `LOCK`
still refuses the exclusive lock and leaves the shared one, because the kernel asks for write on an
exclusive lock. On macOS locking goes through the descriptor: a deny naming only `LOCK` is refused,
one naming it beside another kind enforces that kind alone, and an allow naming it grants nothing.

> `externalDirectoryPermitsTraversalWhileRefusingTheListing`,
> `externalDirectoryAloneGrantsFileContentsBecauseAppArmorHasNoMetadataOnlyRead`,
> `externalDirectoryAloneGrantsFileMetadataAndNotItsContents`,
> `executeRunsTheBinaryTheBootstrapLocationsDoNotCover`,
> `denyingExecuteAloneLeavesThePayloadRunnableUnderEveryOtherNameTheProcessMayWrite`,
> `denyingReadBesideExecuteRefusesEveryNameThePayloadCouldRunUnder` on Linux,
> `lockTakesTheFileLockThatWriteAccessAloneRefuses`,
> `lockDenyAloneLeavesTheFileLockableUnderEveryOtherNameTheProcessMayWrite`,
> `lockDenyBesideWriteRefusesTheRenameThatDefeatsItAndStillReads`,
> `refusesTheDenyThisPlatformWouldCarryAsNothing`,
> `carriesTheReadHalfOfTheDenyAndDropsTheLockHalfItCannotExpress`,
> `leavesTheAllowThatNamesOnlyLockAloneAndEmitsNothingForIt`, and the row `write denied alone` of
> `AppArmorDenyEnforcementMatrixTest`, whose Linux outcomes carry the shared lock and not the
> exclusive one

## Mounts

On Linux the sandbox starts from a fresh root holding only warden's bootstrap trees, `/proc`, `/dev`
and `/tmp`, so any other directory outside the sandbox root does not exist inside it until a
`PathMount` names it, and a rule covering it has nothing to govern. A mount makes a path addressable
and the rule list still decides access. It is mounted at the
same absolute path, because rules are written as host paths and a remapped mount would leave the mount
plan and the profile describing different paths. A destination under or above a tree warden's own
bootstrap grants is refused, because that grant would cover the mount with no rule naming it.

> `pathOutsideTheSandboxRootIsAbsentWhenNoMountDeclaresIt`,
> `declaredReadWriteMountMakesAnOutsidePathReachable`,
> `declaredReadOnlyMountRefusesWritesEvenWhenTheRulesAllowThem`,
> `refusesTheDeclaredMountTheBootstrapWouldGrantOnItsOwn`,
> `refusesTheSandboxRootTheBootstrapWouldGrantOnItsOwn`

## Claims with no test behind them

- **`EXECUTE` alone runs a native binary, and a script needs `READ` beside it.** Neither kernel
  mediates its own image load as a file read, while an interpreter opens a script like any file.
  Only the profile text is held. A test would grant `EXECUTE` alone over a compiled binary and over a
  script, and assert the first runs and the second does not, on both kernels.
- **An unpaired surrogate in a pattern is not refused where the rule is built.** The parser refuses a
  double quote and a NUL and nothing else of the kind. On a `DENY`, an `ASK` or an `ALLOW_EXCEPTION`
  the spelling expansion turns an exact path, or a pattern's literal directory prefix up to the last
  separator before its first wildcard, into a `Path`, and the launch fails with an
  `InvalidPathException` because the JDK cannot encode it. On an `ALLOW`, and anywhere from the
  segment holding the first wildcard on, it reaches the translators: AppArmor's escaper encodes it
  as UTF-8, which replaces it with `?`, so the clause names a path holding a literal `?`, and on
  macOS the profile cannot be written and the launch fails. A test
  would build a rule over a pattern holding one and assert a refusal at the API.
- **The cost side of these shapes at the kernel.** That `**/.ssh/id_rsa` misses a linked `.ssh`
  while `**/id_rsa*` reaches it, that the `/w/*` lock refuses `mkdir`, `rmdir` and `rename` of every
  directory directly under `/w` on Linux, that a `<ws>/**` lock would leave the workspace unable to
  create a directory, that an `EXTERNAL_DIRECTORY` allow over a tree lists every directory below it
  on Linux, since its `r` covers their directory names, and that a missing `LOCK` fails with `EPERM`,
  which SQLite and other embedded stores report as a corrupt or busy database. These are held by
  profile text, acceptance or a bare exit code alone. A test would run each against a loaded
  profile.
- **The container refusals and `denyStillWinsRegardlessOfEmissionOrder` have no live control.** Each
  asserts that an operation fails and none shows the same operation succeeding beside it under the
  same profile, so a profile refusing everything passes them.
- **`READ` beside `EXECUTE` on macOS refuses every name the program could run under.** The macOS
  copy of `denyingReadBesideExecuteRefusesEveryNameThePayloadCouldRunUnder` grants `EXECUTE` nowhere,
  and the bootstrap runs nothing outside `/bin` and `/usr/bin`, so it cannot fail. Neither platform's
  test tries `ln`, and macOS lets a payload make hard links. A test would grant `EXECUTE` over the
  tree, deny `READ` and `EXECUTE` on the program, and try `mv`, `cp` and `ln`.
- **On macOS a `PathMount` does nothing,** the bootstrap refusal included, because every host path
  is already reachable and the profile alone decides access. A test would declare a mount under
  `/usr/lib` on macOS and assert the launch proceeds.
