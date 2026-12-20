# Limits

What a path-based policy cannot do, what the two platforms do differently, and which of warden's own
claims nothing holds. A limit is here because a caller who does not know it would believe a rule
enforces something it does not. Each platform page carries the limits that belong to one kernel only.

## A path blacklist cannot follow an inode

**A second hard link to a denied file reads it out, on both platforms.** The deny covers a name, and
the bytes come back through the other one. Why this is accepted rather
than closed is in [decisions.md](decisions.md).

> `AppArmorDenyEnforcementMatrixTest` and `SeatbeltDenyEnforcementMatrixTest`, row
> `a second hard link beside the region`

On Linux no allow warden emits carries AppArmor's link letter, for any access kinds a caller can
name. On macOS the payload **can** make a hard link, and what is held is only that it cannot link
onto a name a deny covers.

> `grantsNoLinkPermissionForAnyAccessKindsTheCallerCanName` as profile text,
> `refusesHardLinkingOntoTheNameItDenies`

## Files the launching JVM writes about itself

The list of variables a payload inherits bounds what it is started with. A core file, a heap dump, a
flight recording, an `hs_err` file or the hsperfdata file the JVM leaves in a directory the rules
grant hands the same values to the next payload, see
[network-egress.md](network-egress.md#what-a-payloads-environment-holds). No test holds it.

## What the host runs later

**A grant over what the host runs later hands the payload the host.** A `WRITE` grant, a read-write
mount or a writable sandbox root over a path that a process outside the sandbox later loads or runs
gives the payload that process, as the user and with no sandbox. warden's own code is no exception. A
payload that can write a jar, a class directory or a resource directory on the consumer's class path,
the JDK under `java.home`, a build tool's home or cache such as `~/.gradle` or `~/.m2`, the consumer's
build output or sources, or the user's shell files chooses what the consumer's next JVM and the user's
next shell run. warden adds no deny for these paths and refuses no grant over them, because it cannot
list what the host runs. Give the payload a session-private cache, for example its own
`GRADLE_USER_HOME` and `maven.repo.local`, and keep the consumer's class path, `java.home` and the
user's shell files out of every write grant. No test holds it, because nothing is enforced.

## A second path to one directory

A bind mount gives one directory two paths that each resolve to themselves, with `st_nlink` at 1. A
caller who declares a `PathMount` over the second name hands the payload a route to denied bytes, for
reads and for writes. This is open, see [decisions.md](decisions.md), and no test holds it.

## A read deny written as a pattern leaves its names fillable

What a deny naming `READ` or `EXTERNAL_DIRECTORY` costs at the names it covers depends on whether it
names one exact path:

| | Linux | macOS |
| --- | --- | --- |
| deleting a covered file | exact path: refused, by the `w` it adds at that name (profile text only). Pattern: allowed | refused, by the unlink deny every read deny adds (profile text only, except for a symbolic link entry) |
| creating a file at a free covered name | exact path: refused for a regular file and a symbolic link, a FIFO unheld, and the same `w` refuses writing and appending there too (writing and appending unheld). Pattern: allowed | exact path: refused for every type but a directory, and appending to an existing file is left alone. Pattern: creating a symbolic link at the name is refused, while one inside a directory renamed into a denied tree arrives with it. A hard link onto a covered name is unheld |
| `mkdir` at a covered name | allowed. At a tree deny's own directory refused by its lock, which follows from the code and no test drives | allowed. At a tree deny's own directory refused by its lock, which follows from the code and no test drives |

So under a pattern deny the payload can put a file it holds open at a free covered name, and whatever
the trusted side later writes there reaches it. On Linux it can delete a covered file first, so every
covered name is fillable. On macOS a covered file that exists cannot be replaced. Naming `WRITE`
beside `READ` closes both the free name and the renamed-in link on macOS, at the cost of the payload's
own writes at those names. On Linux the same remedy is unheld.

At an exact name `mkdir` stays allowed, on Linux because the `w` at the plain name does not mediate
it, and on macOS so that one rule list means the same thing. The payload can therefore squat the name
with a directory, and the trusted side's later write to the path fails.

> Linux, exact path: `refusesPlantingLinkAtTheExactNameDenied` for a symbolic link,
> `permitsCreatingTheDirectoryAtTheReadDeniedNameWhileStillRefusingTheFile` for a regular file and a
> directory, and as profile text
> `refusesUnlinkingTheDeniedObjectAtTheResolvedName`. Linux, pattern: the rows of
> `AppArmorDenyEnforcementMatrixTest` whose `READ` deny covers the decoy and whose Linux outcomes
> carry `REFILL_SEEN`, `direct root, tree deny` and `filename anchored, no literal prefix` among
> them. Which step printed the marker is not asserted. By elimination it is the `symlink` step,
> which deletes the denied file and plants a link at its name, since the `hardlink` and `rebuild`
> steps read back at the denied name. macOS, exact path:
> `refusesEveryVnodeTypeAtTheNameItDeniesExceptTheDirectory` for a FIFO and a symbolic link,
> `refusesCreatingTheNameItDeniesAndKeepsAppendingToIt` for a regular file, no test for a socket or
> a device node,
> `leavesMakingTheDirectoryAtTheNameItDeniesAlone`. macOS, pattern:
> `theFilenameAnchoredDenyRefusesTheInstallOnlyWhenItNamesWrite`,
> `theFilenameAnchoredDenyStillHoldsForEveryCoveredFileThatExists`,
> `refusesPlantingLinkDirectlyUnderTheTreeItDenies`, `carriesTheLinkSmuggledInByRenamingItsDirectory`
> for the link that arrives, `refusesTheSmuggledLinkWhereTheTreeDenyNamesWriteAsWell` for the remedy.
> `mkdir` at a pinned directory: `refusesCreatingThePinnedDirectoryBecauseWriteCannotBeSplitFromRename`
> and `refusesCreatingThePinnedDirectoryBecauseTheWholeTreeArrivesWithIt`, both at the ancestor of an
> exact-path deny. A tree deny's own directory is a pinned ancestor by
> `pinsTheDirectoryWhoseContentsTheSubtreePatternCovers`, and both generators lock an exact pinned
> ancestor against creation, so the tree cell follows from those two. macOS deletion:
> `addsTheUnlinkDenyForEveryShapeOfReadDeny` as profile text over a literal, a glob and a tree, and
> `keepsRefusingTheLinkEntryItselfWhileAlsoCoveringItsTarget` at the kernel for a symbolic link
> entry. No kernel test deletes a read-denied regular file on macOS, or under an exact-path deny on
> Linux, and none makes a directory at a name a pattern deny covers.

## An `ALLOW` is not resolved, so one written through a link is dead on macOS

warden derives the spellings a kernel may present for a **deny**, never for an allow. On macOS an
allow written through a symbolic link therefore grants nothing, because the kernel matches the
resolved name and the allow names the link's. Resolving through a link also costs metadata on the
link entry at its own name, which the bootstrap grants for `/var`, `/tmp` and `/etc` alone. So write
an allow at the resolved name, `/private/var/folders/...` rather than `/var/folders/...`.

**`toRealPath()` does not fix every shape of this.** `/System/Volumes/Data/Users/<name>` and
`/Users/<name>` are the same directory and neither is a symbolic link, so `realpath` returns each as
itself while the kernel presents the stripped name. warden strips that prefix for a deny and nothing
strips it for an allow.

> The six `linked root` rows of `SeatbeltDenyEnforcementMatrixTest`, one witness six times over: each
> states the grants a resolved allow would give, so each fails on macOS while this stands, and the
> macOS matrix cannot be green until it is resolved.
> `refusesTheFileWhenTheDenyNamesItThroughTheDataVolumePrefix` holds the deny half of the data volume.
> Nothing holds the allow half.

## A JVM on its default dual stack has no network on macOS

On macOS the profile refuses a default JVM's connect to the proxy's port, so a JVM payload reaches no
host unless it prefers IPv4, for example with `JAVA_TOOL_OPTIONS=-Djava.net.preferIPv4Stack=true` in the
environment the caller passes. On Linux the same payload reaches the proxy, which answers it by the
rules: with no rule naming its target the tunnel is refused with 403.

> `DefaultStackJvmProxyRouteTest`: `defaultStackJvmIsRefusedItsConnectToWardensProxyOnMacOs` and
> `jvmPreferringIpv4ThroughJavaToolOptionsReachesWardensProxyOnMacOs` in tart,
> `defaultStackJvmReachesWardensProxyOnLinux` in Lima.

## How the proxy finds this machine's own addresses

On Linux the interface list and the kernel's route lookup decide, so an AnyIP route and a policy
rule are seen. On macOS the interface list and the source the kernel picks for a UDP connect decide,
and a local route that neither names is not seen. See "Resolve once, validate, then connect" in
[network-egress.md](network-egress.md) for what each refuses and what neither sees.

> `OwnAddressRefusalEnforcementTest` in Lima, `OwnAddressRealSourcesTest` on both.

## Forced differences between the platforms

| | Linux | macOS |
| --- | --- | --- |
| metadata of a read-denied path | readable, the kernel's file mask has no `getattr` | refused to `stat`, but a listing of a granted directory that holds it prints its size, mode and mtime |
| `EXTERNAL_DIRECTORY` on an allow | hands out file contents, the narrowest read letter reads bytes | grants metadata alone |
| `LOCK` | mediated at a path | mediated through the descriptor, so a `DENY` naming only it is refused |
| a `WRITE` deny and the exclusive lock | refused, the shared lock is left | not assertable, see below |
| a subtree deny over a link to a regular file | the derived lock carries `w` at that file's name | only creation at that name is refused |

> Metadata: `readDenyStillLeavesTheMetadataOfOneKnownFilenameReadable`, and the matrix rows whose
> `READ` deny covers the decoy, `direct root, tree deny` among them, whose Linux outcomes carry
> `META_SEEN` and whose macOS outcomes do not. The macOS listing:
> `SeatbeltTreeRootEnforcementTest.listingOfGrantedDirectoryPrintsTheMetadataOfReadDeniedFileThatStatIsRefused`
> in tart.
> `EXTERNAL_DIRECTORY`: `externalDirectoryAloneGrantsFileContentsBecauseAppArmorHasNoMetadataOnlyRead`,
> `externalDirectoryAloneGrantsFileMetadataAndNotItsContents`. `LOCK`:
> `lockTakesTheFileLockThatWriteAccessAloneRefuses`, `refusesTheDenyThisPlatformWouldCarryAsNothing`.
> The exclusive lock: the row `write denied alone` of `AppArmorDenyEnforcementMatrixTest`. The last
> row: `locksTheDerivedNameInBothForms` holds the Linux clauses as profile text, and no kernel test
> holds either cell.

A deny ending in a separator is not a difference: on both platforms it refuses listing that one
directory and leaves everything inside it alone.

> The row `trailing separator` of both matrices

A `READ` allow over a literal ending in a separator, `literal(D + "/")`, is a difference. On Linux
it lists D and reads no file in it, because `D/` is the directory's own name to AppArmor. On macOS
it lets D be stat'ed and entered and refuses its listing.

> Linux: `readOverLiteralSpelledWithTrailingSeparatorListsTheDirectoryAndReadsNoFileInIt` in Lima. macOS:
> `SeatbeltAncestorMetadataEnforcementTest.literalReadGrantSpelledWithTrailingSeparatorStillAddressesItsDirectory`
> in tart.

## What the profile grants with no rule naming it

- **The distribution's own tools run without a rule.** Linux grants read and exec over `/bin` and
  `/usr/bin` and read, exec and map over the library trees, macOS read over its tool and library trees
  and exec over `/bin` and `/usr/bin`. An interpreter among them runs any script it can read, which
  only macOS holds.
- **On Linux, a caller's `ALLOW` reaching the encrypted-home private region through a wildcard is
  accepted and mediates nothing there**, because warden's own deny over that region beats it. An
  allow naming the region outright is refused instead.

> The live control of every matrix row, which runs `cat`, `mv` and `ln` with no rule naming them,
> `runsTheScriptItCanReadThroughTheShellWithNoRuleGrantingExecute`,
> `carriesTheAllowThatReachesThatRegionOnlyThroughItsOwnWildcard`,
> `refusesEveryLetterTheIncludedAbstractionWouldHaveGrantedUnderPrivate`,
> `refusesTheAllowItsOwnBootstrapDenyWouldSubtractFrom`

## A leading `**` on an allow means two things

`**/x` and `/**/x` reach AppArmor as one clause that misses `/x`. On macOS `**/x` becomes a regex
that covers `/x` and `/**/x` one that does not. A deny is bounded because its shallower readings are
emitted as clauses of their own. An allow is not, because getting the root-level reading wrong on an
allow hands out access at the filesystem root. So `allow **/.env.example` grants `/.env.example` on
macOS and not on Linux.

> `allowGlobMatchingAnywhereIsLeftWithoutTheRootLevelGrantTheDenyWouldGet` and
> `denyGlobMatchingAnywhereAlsoNamesTheRootLevelFormItsRecursiveGlobMisses` hold the Linux profile
> text. The macOS half is held at the regex alone, by the row `'**/.env',/.env` of
> `translatesGlobPatternsToRegexMatchingThePathTheyCover`, and for `/**/x` by the row `/a/**/b,/a/b`
> of `translatesGlobPatternsToRegexMissingThePathTheyDoNotCover`, which is the same construction one
> literal segment deeper. No kernel test holds either half.

## A bridged control plane answers a bounded number of requests

On Linux a session's control plane reaches the host over a fixed number of bridged connections, and
the session stops answering after exactly that many requests. A caller who treats the control plane
as a long-lived channel will find it silent part way through a session. The cause is open, see
[network-egress.md](network-egress.md).

> `answersAsManyControlPlaneRequestsAsItHasBridgedConnectionsAndThenStops`

## The list of primitives is not closed

A path-based policy cannot follow an inode, so the set of primitives a deny has to lock is discovered
rather than enumerated: more than one syscall acts on the container of a denied path rather than on
the path itself. The search builds every pattern one deny can carry from eleven segment shapes and six
leaves, up to three segments deep, and checks the locks against a model of rename alone, so a
primitive nobody has found passes it, and so does a shape outside that alphabet or depth.

> `locksEveryDirectoryWhoseRenameWouldCarryTheDeniedPathOutOfEveryClauseEmitted`

## Claims with no test behind them

Each one is a behaviour a reader could reasonably assume is held. None is.

- **That the payload cannot make a hard link on Linux.** Only the profile text is held, and the
  included abstractions are not read by that test. A test would `ln` a granted file to a granted
  name and assert the refusal, with a copy as the control.
- **A link planted after the launch by a process outside the sandbox.** Nothing closes it, and no
  test shows it.
- **Any lock behaviour on macOS.** `flock(1)` does not ship there, so the lock probe has no live
  positive control and its silence would prove nothing. Both lock outcomes are declared unprobeable
  for the Seatbelt half of the matrix.
- **That a deny naming only `LOCK` refuses renaming the parent of its target.** The `EXECUTE` half is
  held on Linux by `executeDenyHoldsWhereTheWriteGrantNamesDirectoriesOnly`, with one deny and a live
  control. `executeDenyHoldsWhenTheDirectoryAboveItIsRenamedBecauseItsLockRefusesThat`, on both
  platforms, carries a second deny beside it and does not check the rename itself.
- **The window between warden's bind checks and bwrap's own bind.** Where the caller granted write on
  the parent, the confined process can make a checked path a symbolic link afterwards, and bwrap
  resolves the bind destination. Pinning the bind source does not close it, a directory descriptor
  handed to the child would. A test would race a link into place between the two and assert the bind
  is refused.
- **What the derived lock costs at the kernel.** The `w` it carries at the file's name reads as
  refusing writing, renaming and deleting the file. A test would deny a subtree through a link to a
  regular file and assert, on both kernels, which of the three the payload is refused.
- **On macOS, that a read deny on a file refuses making a hard link from it.** Every link step of the
  matrix plants onto a denied name, never from one. A test would `ln` a read-denied file to a granted
  name and read it there.
