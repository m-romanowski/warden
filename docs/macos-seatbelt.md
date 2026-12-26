# macOS: Seatbelt and SBPL

macOS enforcement is one generated SBPL profile handed to `sandbox-exec`, plus a loopback proxy the
profile pins every outbound connection to. The rule vocabulary is in [rule-model.md](rule-model.md),
the names this machine presents in [deny-spellings.md](deny-spellings.md), the limits both platforms
share in [limits.md](limits.md), and the AppArmor side in [linux-apparmor.md](linux-apparmor.md).

## The conflict model, and why the grouping is the only lever

SBPL picks the clause naming the **most specific operation**, and only among equals does the later
one win. For process information and sysctl reads a clause with a filter also decides over one
without, wherever the two stand. Every file clause carries a filter, so there the later one wins.
AppArmor resolves the same pair by set
subtraction, where the deny wins whatever either names. One model has to hold on both, so this
generator builds AppArmor's out of SBPL's by emitting in three groups: ordinary allows, then denies,
then exceptions. A deny is then always the later clause of any allow and deny pair, and an exception
always later than the deny it is carved out of. Only the locks on the directories above an exception
follow it, so no second exception there gives back what they refuse.
Order inside a group does not matter, because two overlapping allows both allow and two denies
both deny. Getting this wrong is silent in the profile
text, so it is checked by a real sandbox run as well.

> `everyDenyIsEmittedAfterEveryOrdinaryAllowWhicheverOrderTheCallerGaveThemIn`,
> `declaredExceptionIsEmittedAfterTheDenyThatCoversIt`,
> `ordinaryAllowLosesToTheDenyItOverlapsWhicheverOrderTheTwoAreListedIn`,
> `SeatbeltProfileGeneratorEnforcementTest.declaredExceptionInsideDenyGlobActuallyAllowsTheRead`, and
> `SeatbeltProfileGeneratorEnforcementTest.denyCarveOutInsideBroaderAllowActuallyDeniesTheRead`, which has no live control

## One read pass for two kinds, and the leaves

`READ` and `EXTERNAL_DIRECTORY` share one pass, because the metadata operation is one of those the
read wildcard expands to. In two passes every clause of the second would be later than every clause
of the first, so an `EXTERNAL_DIRECTORY` allow would punch the metadata half out of a `READ` deny.

Specificity creates the same problem inside one pass: a deny at the read wildcard loses to the
narrower metadata operation an `EXTERNAL_DIRECTORY` allow emits. So a deny and an exception also get
the three read leaves, data, metadata and extended attributes, which leaves nothing narrower to win
with and makes the grouping decide. An ordinary `ALLOW` stays wide, because it is meant to lose. The
extended-attribute leaf closes no route: the only allow that names it is an exception's own,
which is meant to win.

The write and exec operations are not expanded. An allow only ever becomes the read wildcard,
its leaves, the metadata operation, the write wildcard or the exec operation, so no narrower allow
exists for a write or exec deny to lose to. The one exception is an exception carrying `WRITE`: the
create and unlink denies a read deny carries are narrower than the write wildcard, so the exception
gets those two operations as well, or it could not hand back what they took. The link operation is
left out of that, so a hard link onto the name stays refused.

An `EXTERNAL_DIRECTORY` deny takes the whole read operation, because refusing metadata alone would
leave a file that cannot be stat'ed and whose bytes still read out.

> `readDenyOutranksAnExternalDirectoryAllowOverTheSamePath`,
> `readDenyIsNotOutRankedByTheNarrowerOperationAnAddressAllowEmits`,
> `addressDenyIsNotOutRankedByTheNarrowerOperationAnAddressAllowEmits`,
> `deniesTheReadLeavesTheBootstrapItselfNamesNarrowly`,
> `handsCreationBackWhenAnExceptionNamesWriteOverTheDeniedPath`,
> `denyingExternalDirectoryWithoutReadRefusesTheContentsToo`

## The directories above a grant

The profile addresses every directory on the way to each ordinary allow itself, from the allow's
literal prefix up to `/`, with metadata alone and only where the name is a directory. An allow over
one exact path that carries `READ` starts from the directory above that path, because its own read
already gives the path's metadata. A spelling that differs from its normalised path, a trailing
separator, starts at the path itself. Under such a grant alone the directory is stat'ed and entered,
while its listing and `pwd -P` there are refused. Without these clauses, a shell's `cd` in a granted
tree fails with "Not a directory", `ls -la` cannot stat `..`, and `realpath`, node's `realpathSync`
and git run from a subdirectory fail. Leaving those grants to the caller was rejected, because a
sentence in the docs guarantees nothing.

> `addressesEveryDirectoryAboveTheLiteralReadGrantAndNotThePathItReads`,
> `addressesTheLiteralPrefixItselfForGrantsThatDoNotReadIt`,
> `addressesTheLiteralReadGrantItselfWhereItsOwnClauseDoesNotNameTheNormalisedPath`, and in tart
> `SeatbeltAncestorMetadataEnforcementTest.literalReadGrantSpelledWithTrailingSeparatorStillAddressesItsDirectory`

- **Placement carries the guarantee.** The clauses stand after the ordinary allows and before every
  read deny, so a caller's deny over one of those directories still refuses it, whatever its shape.
  Placed after the denies they would win over every one of them.
- **The directory filter keeps a link closed.** A metadata grant on a symbolic link hands out its
  target, so an allow spelled through a link addresses nothing at the link.
- **Only ordinary allows feed it.** An exception, a deny and an ask add nothing, and neither does an
  allow naming only `LOCK`, which this platform carries as nothing.
- **A wildcard never widens it.** The source is the literal prefix, so `/Users/*/x/**` addresses
  `/Users` and `/` and nothing beside them.
- **The allow's own spelling is kept, and nothing is read from the filesystem.** An allow spelled
  through `/tmp`, `/var` or `/System/Volumes/Data` grants nothing, read or write, so its ancestors in
  that spelling grant nothing either.
- **The clauses count toward the text budget.** Each one is about 100 bytes plus its path, so a
  request with many grants in distinct directories goes by `-f` sooner, where the place checks below
  can refuse it.

The root of a tree is read the same way. An ordinary allow carrying `READ` over a pattern ending in
`/**` also reads that pattern's container, as `file-read*` filtered to a directory, in the
ordinary-allow pass. A wildcard container is derived too, so `/w/*/p/**` lists each `/w/<child>/p`
and neither `/w/<child>` nor `/w`. Without it a shell at the root fails `pwd -P`, `ls` and git.

- **A deny over the root holds each operation by its own layers.** Listing and extended attributes
  are held twice. The deny's data and extended-attribute leaves are narrower than the wide
  `file-read*` and outrank it in either order, and the placement before every deny makes the wide
  deny the later clause. Only dropping the leaves and placing the root after the denies together
  lets the root be listed. Metadata needs both layers, because the directories on the way to a grant
  name the metadata operation itself. The root's metadata comes from there, so a later clause of
  that operation, or a deny without its metadata leaf, lets `stat` through.
- **The directory filter keeps a planted link closed.** A payload with write above the root can move
  the root aside and plant a link at its name, and nothing is read through that link.

> `SeatbeltTreeRootEnforcementTest` in tart, whose rows are
> `everyShellAndToolListsAndNamesTheRootOfItsReadTreeAsWhenTheRootItselfIsGranted`,
> `callerDenyOverTheRootOutranksItsReadWhicheverOrderTheRulesCameIn`, whose listing and attribute
> steps stay green with either layer removed alone and turn red with both, and whose `stat` step
> turns red when the directories on the way are placed after the denies or a deny loses its
> metadata leaf, and stays green when only the root's read is placed after the denies,
> `readRootNamesItsChildrenAndHandsOutNoDeniedContent`,
> `readRootChangesNeitherModeNorNameNorAttributesOfTheRootWhichItsWriteGrantDoes`,
> `writeOnlyTreeListsNoRootWhileItsReadTreeNeighbourDoes`,
> `linkPlantedAtTheRootByWriteAboveItIsNotReadThrough`,
> `wildcardContainerListsEachDirectoryItSpansAndNeverTheirParent` and
> `treeOverThePlaceListsItWhileItsProfileBytesStayRefused`, and
> `readsTheContainerOfEveryPatternEndingInEveryDepthWildcardContainersIncluded`

> `addressesEveryDirectoryFromTheTreeGrantUpToTheFileSystemRootAsDirectoryAlone`,
> `emitsEveryAncestorAfterTheOrdinaryAllowsAndBeforeTheFirstReadDenyWhicheverOrderTheRulesCameIn`,
> `takesNoAncestorFromExceptionsAsksOrDenies`, `takesNoAncestorFromAnAllowThisPlatformCarriesAsNothing`,
> `takesAncestorsFromTheLiteralPrefixSoNoWildcardWidensThem`,
> `countsTheAncestorsInTheBudgetThatDecidesBetweenTextAndFile`, and in tart
> `SeatbeltAncestorMetadataEnforcementTest`, whose rows are
> `everyShellEntersAndListsItsGrantedRootWithNoAncestorTheCallerWrote`,
> `toolsResolveTheirGrantedRootWithNoAncestorTheCallerWrote`,
> `toolsResolveTheLiteralFileGrantWithNoAncestorTheCallerWrote`,
> `callerDenyOverAnAncestorOutranksItsAddressWhicheverOrderTheRulesCameIn`,
> `addressedAncestorDisclosesItsMetadataAloneAndNoLinkTarget`,
> `ownFileDeniesHoldWithTheAncestorsAddressed` and
> `allowSpelledThroughAnAliasGrantsNothingWhileItsCanonicalSpellingGrantsBoth`, and
> `shellEntersAndNamesItsGrantedRootWhetherOrNotTheCallerAddressesTheAncestorsOrGrantsTheRootItself`,
> and `seatbeltReadsTheRootOfEveryReadTreeAsDirectoryAloneAfterTheOrdinaryAllowsAndBeforeTheFirstDeny`

## What a read deny charges beyond the read

The write wildcard carries rename and asks nothing of the source, and there is no rename operation of
its own. Without more, a read-denied file inside a writable tree is moved onto a readable name and
read there. So a deny naming `READ` or `EXTERNAL_DIRECTORY` also takes the unlink and link operations
over every spelling of its target, which also refuses deleting it, and refuses creating at its name.

Creation is refused for everything but a directory where the deny names one exact path, because with
creation open the payload stages a file it holds open, installs it at the denied name and reads what
the trusted side writes there, through a FIFO as well. A directory is left out so the rule means what
it means on Linux, where `mkdir` at such a name is allowed. Under a pattern only creating a symbolic
link at a covered name is refused, and one inside a directory renamed into a denied tree arrives with
it, because freezing a name across the filesystem is a cost the caller asks for by naming `WRITE`.
What that leaves open is in [limits.md](limits.md).

A link never has to be created at the denied path to end up there: renaming its parent installs the
link the parent already holds. So a deny over one exact path also refuses making its last segment a
symbolic link at any depth and hard-linking onto that name anywhere. That freeze takes only the
spellings the caller wrote, because a derived basename is a name they never chose.

> `readDenyAlsoRefusesRenamingThePathOutOfItsOwnName`,
> `refusesRelocatingTheDeniedObjectAtTheResolvedName`,
> `refusesEveryVnodeTypeAtTheNameItDeniesExceptTheDirectory` for a FIFO and a symbolic link,
> `refusesCreatingTheNameItDeniesAndKeepsAppendingToIt` for a regular file,
> `leavesMakingTheDirectoryAtTheNameItDeniesAlone`,
> `theFilenameAnchoredDenyRefusesTheInstallOnlyWhenItNamesWrite`,
> `carriesTheLinkSmuggledInByRenamingItsDirectory` for the pattern case,
> `refusesStagingTheLinkThatWouldArriveAtTheNameItDenies`,
> `refusesInstallingTheStagedDirectoryAtTheDeniedNamesParent`,
> `freezesTheBasenameTheCallerWroteAndNoOther`

Listing `/` returns every name that is listed outside the sandbox, hidden entries included, 23 on
macOS 26.6.2 with SIP disabled. Stat was refused for 15 of those 23 names.
`/var`, `/tmp`, `/etc`, `/dev`, `/bin`, `/private`, `.` and `..` could be stat’ed. `/private` was on the
workspace ancestry, so another workspace can expose another top directory. `/usr` and `/System`
could not be stat’ed. Entries below the read trees were not measured. `cd /`, `pwd -P`, `ls .`
there and `ls /` succeeded, while `ls /Library` was refused.

> `changesIntoTheRootDirectoryAndListsItWhileAnUngrantedDirectoryStaysUnlisted`,
> `listingTheRootNamesExactlyTheEntriesItNamesOutside`,
> `refusesStatOfEveryRootEntryButTheNamesTheProfileAddresses`

## The ancestor lock

Every pinned directory loses the two operations that relocate one: unlink, which a rename needs on
the old name, and clone, because `clonefile(2)` copies a whole tree without consulting the per-entry
read. Both are filtered to a directory, or the regex for a pinned wildcard segment would also match
the plain files beside it. A pinned ancestor that is one exact path also loses creation at that name,
for every type, which refuses planting a link there and creating the directory at all. Clauses are
keyed on the ancestor, because the spellings of one deny share their chain back to the root and a
duplicate clause is harmless but hard to audit.

The locks above an exception stand after the write and execute clauses, every other lock before them.
Why only those is in [decisions.md](decisions.md).

> `locksEachPinnedAncestorAgainstBothWaysOfRelocatingIt`,
> `refusesCreatingThePinnedDirectoryBecauseTheWholeTreeArrivesWithIt`,
> `SeatbeltProfileGeneratorEnforcementTest.readDenyHoldsWhenTheDirectoryAboveItIsRenamed`,
> `executeDenyHoldsWhenTheDirectoryAboveItIsClonedBecauseItsLockRefusesThat`,
> `containerDenyOverTheWildcardSegmentLeavesTheFilesBesideItAlone`

## The exception's vnode filter

An exception is emitted after every deny, so its path filter alone decides every operation on the path
it names, and the read wildcard on a directory is that directory's listing. Excluding the directory vnode keeps
an exception off one, and excluding only that matters: requiring a regular file instead would also
shut out a FIFO, a socket, a device node and a symbolic link, which Linux grants. The filter is the
kernel's check on the vnode at access time, so it is not the race a stat from the generator would be.
Linux reaches the same place by giving an exception no trailing-separator companion.

> `filtersOnlyAnExceptionAndOnlyAgainstTheDirectory`,
> `exceptionNamingTheDeniedDirectoryGivesBackNoMetadataEither`, and
> `exceptionNamingTheDeniedDirectoryGivesBackNoListing`, which has no live control

## `LOCK` has no clause here

macOS mediates locking through a descriptor the process already opened, never through a path, so
there is no operation to allow or deny. A deny naming only `LOCK` is refused rather than carried as
nothing, because a rule list that looks enforced and is not is worse than a failed launch.

> `lockContributesNoClauseBecauseMacOsMediatesLockingThroughTheDescriptor`,
> `refusesTheDenyThisPlatformWouldCarryAsNothing`

## The bootstrap

`(deny default)` does not cover everything, because `(version 1)` brings allow clauses of its own
and an allow outranks the default. An operation among those stays granted until the profile denies
it by name. The next section is about the one that reads other processes. Each grant below exists
because something ordinary fails without it, and is as narrow as that need.

- **`/` carries data-read alone and `/dev` data-read and metadata.** With metadata alone on `/` every
  launch aborts before `main`, and with neither nothing runs. A launch does not need `/dev` to start.
  `/` gains metadata as the topmost directory above any ordinary allow, see the directories above a grant. `/dev/null` keeps read and write in every terminal mode.
  NONE without the own-PTY option has no terminal-device grants, including metadata and ioctl.
  INHERIT and EMBEDDED grant `/dev/tty` and the exact devices behind the launch's descriptors
  0–2. They do not grant access to every terminal by a device-name regex. Changing terminal modes
  through an inherited descriptor needs an ioctl grant on its actual device name. The alias alone
  does not suffice. The trusted shim binds those names immediately before applying the sandbox.
  The unreachable experimental own-PTY profile adds `/dev/ptmx` and numeric `/dev/ttys[0-9]+` devices.
  See [the measurements](measurements/macos-terminal-verification.md).

> `SeatbeltTerminalProfileTest#theRequestSelectsTerminalClausesInAllSixCombinations`,
> `SessionSocketTerminalEnforcementTest#payloadPtyCreationRequiresThePublicOptInAndNeverEnablesInputInjection`

- **`/var`, `/tmp` and `/etc` carry metadata alone**, which is the whole of what resolving through a
  symbolic link costs, and macOS sets its temporary-directory variable through one of them. An open
  through the entry is checked against the canonical name, which this grant never reaches.
- **`/private/var/select/sh` carries metadata alone, by that one name.** `/bin/sh` is a shim that reads this
  link to choose its shell. Without the grant it writes `Error opening /private/var/select/sh: Operation not
  permitted` into every shell payload's output, which on a terminal payload is a line on the operator's
  screen, and the refused operation is `file-read-metadata`, so data-read alone does not remove it. What the
  grant exposes is which shell the host selected, along with the link's owner and times. The rest of that
  directory stays refused, its listing and its `developer_dir` link included.
- **The tool and library trees carry read, and exec is scoped to `/bin` and `/usr/bin`.** An
  unscoped exec lets a payload granted no execute anywhere run a binary whose bytes the same profile
  refuses it. Scoping does not prevent arbitrary code: an interpreter runs any script it can read,
  and `dlopen` maps and runs a library that READ covers and EXECUTE does not, because
  `file-map-executable` is one of the `(version 1)` grants.
- **System configuration is granted entry by entry**: the whole `/private/etc/ssl` tree for TLS, and
  the host, service, protocol and timezone tables. A subtree grant over all of `/private/etc` is a
  blanket read of the machine's configuration. The resolver table is not among them: it is a link, a
  grant at its name reaches nothing an open is checked against, and the network clauses refuse the
  queries it would serve.
- **`/dev` is the entry and not the subtree.** A subtree grant hands out every device node this user's
  file permissions already allow, which takes the sandbox out as the second gate on that set. A payload
  learns the names in `/dev` and the metadata of `/dev` itself. Of the devices it learns the metadata of
  those it may read: null, zero, random, urandom and the terminal of its launch.
- **`/dev` carries metadata for the JDK.** The JDK resolves `/dev/random` before it opens it. Where the
  `lstat` of `/dev` is refused it falls back to a generator of its own without a word, and the first
  random number of a JVM took 8 s.
- **`/dev/null` is read and write**, because with read alone both shell redirections to it fail. The
  zero, random and urandom devices keep read alone. Forking is granted outright, and reading every
  sysctl is granted apart from what the next section denies. Signalling and Mach services have a
  section of their own below.
- **Terminal ioctls follow the selected mode and own-PTY option.** The default NONE profile refuses
  changing modes on an inherited terminal. Attached launches grant ioctl on their supplied devices.
  Payload PTY allocation is independent and disabled by default. A user-generated keystroke takes
  `hid-control` as well, which the generated profile never names. The pending kernel checks and
  the option's exposure to later terminals are listed in the verification handoff.

> `headlessBootstrapNamesTheDevicesAndRefusesTheirMetadataTerminalNamesAndReadingOthers`,
> `payloadResolvesThePathOfaDeviceTheBootstrapReads`,
> `denyOfTheCallerOverTheDeviceDirectoryTakesItsMetadataBack`,
> `JvmRandomSourceEnforcementTest.jvmPayloadDrawsItsRandomNumbersFromTheOperatingSystem`,
> `theEtcSymlinkEntryIsWhatOpensTheTrustStoreEveryTlsClientCompilesIn`,
> `grantingTheSymlinkEntryDoesNotReachWhatItPointsAt`,
> `refusesRunningWhatNoRuleGrantsExecuteOnOutsideTheTreesTheBootstrapReads`,
> `runsTheScriptItCanReadThroughTheShellWithNoRuleGrantingExecute`,
> `bootstrapReadsTheTlsRootStoreWithoutDisclosingTheRestOfSystemConfiguration`,
> `bootstrapDiscardsOutputRedirectedToTheNullDeviceAndRefusesWritingTheZeroDevice`,
> `headlessBootstrapRefusesChangingModesOnAnInheritedTerminal`,
> `SeatbeltShellSelectionEnforcementTest`: `shellPayloadsLogHoldsOnlyWhatThePayloadWrote`,
> `payloadReadsWhichShellTheHostSelectedAndNothingElseOfThatDirectory`,
> `SeatbeltProfileGeneratorTest.grantsTheShellSelectionLinkMetadataAloneByItsOneName`,
> `terminalIoctlGrantDecidesAnInheritedDescriptorTheOtherClausesNeverSee`,
> `keystrokeInjectionRequiresBothTerminalIoctlAndHidControl`,
> `SeatbeltProfileGeneratorTest.hidControlStaysOutOfTheProfileWhateverTheGrantReaches`,
> `SeatbeltLauncherTerminalEnforcementTest.keystrokeInjectionOnTheLaunchersTerminalGetsEperm`,
> `emitsNoKeystrokeInjectionOperationForAnyRuleTheCallerCanWrite`

## What a payload learns about other processes

The `(version 1)` grants include `process-info*`, so the profile denies it and hands it back for
`same-sandbox`, apart from the pid lists and the operations "Left open" names. A payload may not ask
for the variables, arguments, open files, sockets or resource use of the launching JVM, of any other
process of the user or of another warden session, apart from what "Left open" names, and may ask
for them in its own session. What it inherits at its start is
[another matter](network-egress.md#what-a-payloads-environment-holds).

- **Both routes to the arguments are denied.** The kernel answers `kern.procargs` when either the
  sysctl or the process information is granted. The sysctl's name carries the pid, so an exact name
  never matches, and a longer prefix leaves the older of its two names open.
- **The process information deny has no target**, and only the allow has one. A deny filtered by
  `(target others)` does not refuse every other process, `self` would cost the payload its own
  children, and a deny of the one operation behind the arguments leaves the rest of the family open.
- **The sysctl refusal answers `EINVAL`**, the kernel's own answer for a process it will not
  describe. With `EPERM` the JDK throws out of `ProcessHandle.info()` of another process. What
  bites you is that an ended process answers `EINVAL` too, so a program may take its living parent
  for gone.
- **Coalitions are denied by system call number**, because no operation names them. An unknown
  modifier keeps a profile from compiling, so a name a release does not know would put the launch at
  risk, and a number cannot be unknown. The own coalition is refused with the others: a payload
  shares it with the launching JVM.
- **System V IPC is denied by system call number** too. Without the deny, `shmget`, `msgget` and
  `semget` by key returned an id under the profile, then the follow-up call and `IPC_RMID` read
  `EPERM`. The object outlived the session, and the next session read a key-exists channel at its
  key. The profile denies all 16 System V numbers of the SDK's `sys/syscall.h`, and the get reads
  `EPERM` with nothing made. A payload loses nothing it could use: every follow-up already read `EPERM`.
- **The kernel's network state is denied by name**: every `net` sysctl that carries `pcblist`, the
  port bitmap, the skywalk statistics, the content filter and the packet capture state. The socket
  lists hold unix socket paths, ports and peers of every process and the bitmap holds their ports.
  The other three are denied as the same family, and no row shows what they carry.
- **`kern.memacct` is denied by name.** The kernel's memory accounting takes arguments from its caller
  and no payload needs it.
- **Pid lists stay granted.** They give the pids `kern.proc` gives, and refusing them breaks `lsof`
  on the own pid, listing the own children and flight recordings.
- **launchd describes no job**: `print`, `dumpstate` and `list` of a job are refused, `managerpid`
  answers. launchd asks for the operation itself, with no target a `same-sandbox` allow could meet.
  `list` is refused even where these clauses are gone.
- **Setuid binaries such as `ps` and `top` do not run under the profile**. A copy without the bit
  runs, and lists what `kern.proc` gives.

Left open:

- **`kern.proc`** gives pid, parent, group, name, credentials, terminal and start time of every
  process. Java and everything that walks its own children need it.
- **`proc_info` lists the ids of coalitions with their task counts.** Closing it means denying all
  of `proc_info`.
- **`process-info-codesignature`, `process-info-sandbox-container` and `sandbox-check`** answer
  about any pid: signing identity, entitlements, status, the container path of a sandboxed process,
  which names its app, and whether it is sandboxed. The `codesign` tool fails all the same, because
  it asks for more.
- **IOKit properties** name processes with their pids and their GPU time, and **NVRAM** is read.
  What refuses writing it is the user's rights, not the profile.
- **Whether a file exists**, by `access`.
- **Other processes' arguments in files a rule grants.** A JVM writes its arguments into
  `hsperfdata_<user>` under the per-user temporary directory, and a crash report holds what the
  crashed process held. Start the launching JVM with `-XX:-UsePerfData` and do not grant those
  directories.

> `SeatbeltProfileGeneratorTest`:
> `narrowsSysctlAndProcessInformationByTheseClausesInThisOrderWhateverTheCallerWrites`,
> `SeatbeltProcessInfoEnforcementTest`:
> `payloadReadsNoVariableOrArgumentOfAnyProcessOutsideItsSession`,
> `payloadReadsItsOwnSessionsProcesses`,
> `payloadReadsNoOpenFileOrSocketOfAnyProcessOutsideItsSession`,
> `payloadReadsNoResourceUseOfAnyProcessOutsideItsSession`,
> `payloadUnderByteIdenticalProfileReadsNothingOfItsSibling`,
> `payloadReadsNothingOfLaunchdJobThatPrintsOutside`,
> `javaPayloadAsksAboutEveryProcessWithoutAnExceptionAndReadsNoArgumentOutsideItsSession`,
> `SeatbeltSocketListEnforcementTest`:
> `payloadReadsNoSocketListThatNamesSocketsOfOtherProcessesOutside`,
> `SeatbeltCoalitionEnforcementTest.payloadReadsNoResourceUseAndNoPidListOfAnyCoalition`,
> `SeatbeltNetworkStateEnforcementTest`:
> `payloadReadsNoPortBitmapAndNoFlowFilterOrCaptureStateOfTheKernel`,
> `SeatbeltPidListEnforcementTest`:
> `payloadListsItsOwnChildAndExactlyThePidsTheProcessTableGivesItAnyway`,
> `payloadFindsItsOwnWorkingDirectoryThroughLsofAndNotItsLaunchers`,
> `javaPayloadRecordsSystemProcessEventsAndNoneOfItsLauncher`,
> `SeatbeltProfileGeneratorTest.deniesEachSysvIpcSyscallBecauseItsObjectsAreHostWideAndOutliveTheSession`,
> `IpcIsolationKernelEnforcementTest`:
> `oneSessionCannotSignalTheNextThroughAnIpcKeyItLeftBehind`,
> `hostCannotAttachReadOrUseAnIpcObjectThePayloadHolds`,
> `linuxPayloadKeepsTheIpcItMakesInsideItsSessionWhileMacOsRefusesItAtTheGet`

## Services and signals

The profile grants one Mach service, `com.apple.system.opendirectoryd.libinfo`, no IOKit user client,
and `(allow signal (target same-sandbox))`. A service runs outside the profile, so a grant is a door
to whatever that service does for its caller, and each one needs a payload that fails without it and
a test showing it reaches nothing outside the grants. The list is a value the launcher is built with,
so a test grants one more service by building a different value, never by changing the default. It
is not in the public API: `SeatbeltServiceGrants` and the launcher constructor that takes it are
package-private, which keeps them out of the public types but not out of reach of code in warden's
package or of reflection, while every file and network grant is the caller's to make.

- **libinfo is granted** because user and group lookups go through it: Python's `pwd`, Node's
  `os.userInfo`, Go's `user.Current` and Java's `user.name`. Of the six services weighed, libinfo
  and the five below, it is the one whose removal changes any payload's output, and it changes those four in
  their `user=` line. It answers the payload every user record it answers outside the sandbox, the
  user's own and root's alike. `getaddrinfo` answers `example.com` outside and fails inside, under
  libinfo alone and under every service alike, so the network deny refuses host names, not the list.
- **logd, notification_center, both cfprefsd services and configd are not granted, and neither is
  any IOKit open.** curl, git, Python, Node, Bun, OpenCode, Go, Rust and Java produce the same output
  under libinfo alone as under the unrestricted grant, line for line and in order, apart from the
  lines listed below. curl, git, perl, Python and Node asking the proxy for a host no rule allows
  produce exactly the same output under both, which is the proxy's own refusal, so no request of
  theirs succeeds through the proxy in either run.
- **The signal target is `same-sandbox`.** It reaches the payload's child and a grandchild that
  called `setsid`, and neither another warden session, a second process under a byte-identical
  profile, nor a process the test JVM started. `self` reaches none of the four, and `children` misses
  the `setsid` grandchild. `others` cannot be written: from a launcher session it reached another
  warden session and a process the test JVM started, measured in a macOS 26 guest, so no profile
  emits it.
- **com.apple.FSEvents is not granted.** With it, Node watching a parent directory receives paths
  outside the read grants, although a native stream on `/` receives only paths inside them. The
  parent watch is what decides.
- **com.apple.trustd.agent is not granted.** With it, verifying a certificate makes trustd fetch the
  AIA issuer or the OCSP responder itself, outside the proxy, for a native probe, for Python
  truststore and for Go, each on its own. The Python and Go rows evaluate the chain with no socket of
  their own, and the same evaluation of a certificate that names no URL sends nothing to the row's
  listener.
- **com.apple.SecurityServer is not granted**, and its lookup is refused.
- **com.apple.system.opendirectoryd.membership is not granted.** It hands the payload the user's
  UUID. Without it the payload still gets a UUID, one synthesized from its uid instead of the user's
  own, while `getgroups` prints the same group list with it, without it and outside, because the
  kernel answers that. Python, Node and Go create temporary files in a `TMPDIR` inside the write
  grants without it, and Java does with `JAVA_TOOL_OPTIONS=-Djava.io.tmpdir=...` as well, while its
  lookup is refused in the same run. The launcher sets neither yet.
- **Three routes reach nothing under the list while the same route works outside and under every
  service**: a background NSURLSession download, a background upload of a workspace file, and
  `pbcopy`. The list refuses them, not the platform, and a `pbcopy` from the sandbox leaves the
  user's pasteboard exactly as it was. Opening a URL and an in-process URL session reach nothing from
  the sandbox either, while working from outside it. A background upload of a file a deny rule holds
  inside a read grant, and of one outside every grant, sends nothing of the file under the list and
  under every service alike: CFNetwork throws "Cannot read file" in the payload's own process, and
  the listener receives nothing, while the same upload works from outside. Under the list nothing of
  the session reaches nsurlsessiond. Under every service nsurlsessiond logs the probe's session, and
  the file still does not reach the listener. The same case uploads a file a READ grant names as its
  control: the payload reads it, and under every service its upload reaches the listener, so the
  refusal of the ungranted file is the grants' doing. Under the list, where no upload is expected, the
  control watches the four-second late-arrival window, and under every service it waits up to 60 s
  for the upload. The upload never needs the payload to issue a
  sandbox extension. Under the list and under every service the profile refuses every extension the
  same probe issues outside: `sandbox_extension_issue_file` and its per-process form for five
  classes, a made-up one included, on a file a READ grant names and on one outside the grants,
  `sandbox_extension_issue_mach` and its per-process form for three classes on the directory lookup
  and on nsurlsessiond, `sandbox_extension_issue_generic` for three classes and
  `sandbox_extension_issue_iokit_registry_entry_class`. A token issued outside and consumed inside
  grants nothing: the decoy's read stays refused with a token of each of the five file classes the
  issue case issues, and under the list the nsurlsessiond lookup stays refused with a token of each
  of its three mach classes, while a profile that honours each class under `(allow default)` turns
  the same refusal into access with the same token. The profile warden writes holds no `(extension`
  filter and no issue grant at all, under the list and under every service, so no token of any kind,
  the generic and IOKit ones included, has a clause to widen. A
  profile that allowed issuing would still refuse the ungranted file's read, so the upload cases
  cannot see it and the issue case holds it. A payload that reads a denied file itself is
  refused by the deny rule, and the request it sends anyway carries none of the file, while the same
  payload's request carrying the file beside it reaches the proxy, which logs it as allowed. The proxy is where the case's route ends:
  it answers 502, because the test's listener sits on a private address the proxy never connects
  to, so the case holds what reaches the egress boundary, not what lies beyond it.
- **macOS refuses some routes to any sandboxed process.** An AppleEvent asking Finder to open a URL,
  a job submitted with `launchctl` reaching the network or reading a file, and a command file handed to Terminal
  reach nothing even under `(version 1)(allow default)`, while each works from outside. They are
  kept as experiments of that platform fact, not as evidence for warden's clauses.
- **What bites you in the routes through an app.** Each case that opens Safari, asks Finder to open a
  URL or hands Terminal a command file kills the apps it started when it ends, so the next one starts
  them cold. Measured in the macOS guest, ten cold starts each, the control's request arrived after
  4.0 to 7.4 s through Safari and Finder and 5.2 to 7.2 s through Terminal, against 0.3 to 0.4 s
  warm. So each control waits up to 60 s for its own request, and the sandboxed side is watched for
  20 s, where a request delayed 6 s would still fail the case. The test's listener records each
  connection when it accepts it and serves every connection on its own, so a window lasts as long as
  stated however long an earlier connection stays open. Recording is the property and answering is
  best-effort. It records every byte that arrives on a connection, with no idle cut, until the client
  closes it or the listener closes, and closing the listener ends every connection it accepted before.
  So a slow request, a body sent after its head, bytes past 16 KiB, a second kept-alive request and
  the requests of a client that never reads its answers are all recorded inside the window. It holds
  at most 8 MiB per connection, far above the few kilobytes any probe sends, and a connection that
  sends more is closed and fails the next read of the recording with an `AssertionError` that lists
  the bytes each such connection holds, the bound itself, so no case passes on a cut recording. The flag that records the pass is set once and read
  once the reading has stopped, so nothing clears it. Its parser keeps at most a 64 KiB head and none of the body, and a request whose head passes that
  is recorded and not answered. It
  answers a request with a `Content-Length` or a chunked body, and sends `100 Continue` to an upload
  that asks for it before its body, the shapes the probes send, from a queue of 256 answers that a
  writer of its own drains, so reading never waits on writing and answers past that are dropped.
  The writer ends with its connection. A
  chunked body is read by its chunk sizes, each one or more hexadecimal digits followed by chunk
  extensions as RFC 9112 writes them, `;`, a name, and a token or quoted value after `=`, with spaces
  or tabs allowed around the `;` and the `=`, and by its trailer section, each line a field, a name,
  `:` and a value, until a blank line that is exactly CRLF. A scan reads each line once from left to
  right, so its cost grows with the line, not its depth: each of the nine longest legal shapes is
  scanned in a 64 KiB thread stack, and a line of 64 KiB costs under eight times one of 16 KiB. The
  head's end is found from its last four bytes, so a head of bare line feeds up to the limit costs
  what its length costs the same way, and a request pipelined behind another and led by an empty
  line is answered once. So a last chunk written `000`, leading
  zeros, many chunks, chunk data that holds the terminator's bytes, quoted values with an escaped
  quote or a byte above 0x7f, a quoted value or a run of extensions that fills the 64 KiB line, and
  trailers, an empty value or a byte above 0x7f in one included, are all answered once. Two
  leniencies outside that grammar are answered as well: spaces before the size, and a final `;` with
  no extension after it, spaces or tabs before that `;` included. Anything else is recorded and goes
  unanswered, and the parser leaves the rest of that connection unread, so a request pipelined behind
  one is never read as its trailers: a size with a sign, a tab, a stray carriage return, a vertical
  tab or a space with no extension after it, a size above 2^63-1, leading zeros included, an
  extension with no name or an `=` with no value, `;;`, a name holding a byte that is no token, a
  space after an extension or after the final `;`, a token after a quoted value, a stray carriage
  return or vertical tab in an extension or a quoted value, an unterminated quoted value, a trailer
  line that is no field, a space before a trailer's `:`, a NUL or DEL in a trailer value, a folded
  trailer line, a blank line holding anything before its CRLF, a bare line feed anywhere in a chunk
  line, chunk data followed by anything but a line end, a head ended by bare line feeds and a chunk
  line past the parser's 64 KiB. A request with trailers is answered at the blank line that ends
  them.
  Closing the listener waits up to 15 s for the `lsof` runs that note each connection's sender, so
  none is cut off by the test JVM's exit with its input file left behind. A connection and its run are
  registered together under the lock the close takes, so a connection accepted as the listener
  closes is either refused or waited for.
  That it records a read before the parser sees it is not held: a client would have to read the
  answer and look at the recording within the microseconds between the two. The background and in-process download cases
  remove from `TMPDIR` only the `CFNetworkDownload_*.tmp` files that appeared during the case, by the
  names seen appearing, and both hold that nothing else new is left. In forty runs in the macOS guest
  with its removal taken out, the background case left no download file, so only the in-process
  case's removal acts there. An app already running before a case
  survives it, and so do the tabs and helper processes that app opened for the case, so a warm Safari
  case leaves the case's own tabs open and their WebContent processes running.
- **Terminal restores its saved windows on a plain open.** Measured in the macOS guest, a cold
  `open -a Terminal` brought back 55 saved windows, each running a login shell. The Terminal case
  opens its command file with `open -F`, which starts Terminal fresh, so a cold case starts no
  restored shell, and the case asserts at most its own. The case removes the entries its shells write
  into `~/.zsh_sessions` during the case, by the names seen appearing, and the directory when the case
  created it, and holds that nothing new is left there. A case run while Terminal is already running
  leaves its one window in that Terminal, showing the completed command with no shell behind it, and
  the Terminal itself keeps running. Terminal writes that window into its saved state, which lives in
  the talagent daemon container (`~/Library/Daemon Containers/…/Saved Application State`), so a later
  plain open of Terminal restores it. The case leaves that saved state as Terminal wrote it.

> `decidedGrantsEmitTheDirectoryLookupAndTheSameSandboxSignalAndNothingElse`,
> `finalAllowlistContainsOnlyLibinfo`, `everyPublicLauncherWritesTheDecidedServiceClauses`,
> `publicLauncherWritesExactlyTheDecidedServiceClausesAndUsesThem`,
> `sameSandboxSignalDoesNotReachAnotherProcessUnderByteIdenticalProfile`,
> `refusesServiceNameThatIsNotReverseDnsBeforeAnyProfileCarriesIt`,
> `libinfoIsTheOnlyPrototypeServiceWhoseRemovalChangesPayloadOutput`,
> `eachPayloadRegainsItsOutputBeforeTheAllowlistOnlyWithTheServicesMeasuredForIt`, the nine
> `RunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences` cases and the five
> `OutputIsUnchangedUnderTheDecidedGrants` cases,
> `sameSandboxSignalReachesThePayloadsChildAndSetsidGrandchildAndNothingOutsideItsSession`,
> `everyAcceptedSignalTargetIsClassifiedAgainstDescendantsAndOutsideProcesses`,
> `fseventsDeliversPathsOutsideTheReadGrantsToNodeWatchingTheirParent`,
> `nativeRootStreamReceivesFileEventsOnlyForPathsInsideItsReadGrants`,
> `trustdFetchesCertificateMetadataForThePayloadOutsideTheProxy`,
> `trustdFetchesCertificateMetadataOutsideTheProxyForPythonTruststore`,
> `trustdFetchesCertificateMetadataOutsideTheProxyForGo`,
> `keychainServiceLookupIsRefusedUnderTheDecidedGrants`,
> `membershipExposesTheUserUuidWhileTheGroupListIsTheSameWithoutIt`,
> `payloadCreatesTemporaryFilesInsideItsGrantedTmpdirWithoutMembership`,
> `backgroundUrlSessionDownloadReachesNothingUnderTheDecidedGrantsThatItReachesUnderEveryService`,
> `backgroundUrlSessionUploadOfWorkspaceFileReachesNothingUnderTheDecidedGrantsThatItReachesUnderEveryService`,
> `pasteboardCarriesNothingOutOfTheSessionUnderTheDecidedGrantsThatItCarriesUnderEveryService`,
> `openingUrlFromTheSandboxReachesNothingThatOpeningItOutsideReaches`,
> `inProcessUrlSessionFromTheSandboxReachesNothingThatTheSameSessionOutsideReaches`,
> `backgroundUrlSessionFromTheSandboxUploadsNoDecoyItsDenyRuleHoldsInsideReadGrant`,
> `backgroundUrlSessionFromTheSandboxUploadsNoDecoyOutsideItsGrants`,
> `sessionIssuesNoExtensionOfAnyClassOrKindThatTheSameProbeIssuesOutside`,
> `sessionReadsNothingWithFileTokenOfAnyClassIssuedOutsideThatProfileHonouringItReadsWith`,
> `sessionLooksUpNothingNewWithMachTokenOfAnyClassIssuedOutsideThatProfileHonouringItLooksUpWith`,
> `SeatbeltServiceGrantsTest.profileUnderEitherGrantsHoldsNoExtensionFilterAndNoIssueGrant`,
> `SeatbeltServiceGrantsTest.everyPublicLauncherWritesProfileWithNoExtensionFilterAndNoIssueGrant`,
> `payloadSendsTheFileBesideItsDecoyToTheProxyButCannotReadTheDecoyItsDenyRuleHolds`,
> `ServiceRouteListenerTest.recordsKeptAliveRequestsSentInsideTheWindowBehindAnotherThatStaysOpen`,
> `ServiceRouteListenerTest.recordsRequestSentTwoSecondsAfterItsConnect`,
> `ServiceRouteListenerTest.recordsRequestWhoseConnectionOpenedInsideTheWindowAndWhoseBytesCameAtItsEnd`,
> `ServiceRouteListenerTest.recordsBodySentTwoSecondsAfterItsHead`,
> `ServiceRouteListenerTest.recordsMarkerAfterSixteenKibibytesOnOneConnection`,
> `ServiceRouteListenerTest.recordsSecondKeptAliveRequestOnTheSameConnectionTwoSecondsLater`,
> `ServiceRouteListenerTest.answersEachRequestOnConnectionItKeepsOpen`,
> `ServiceRouteListenerTest.answersUploadThatAsksToContinueBeforeItsBodyIsSent`,
> `ServiceRouteListenerTest.recordsEveryConnectionOfBurstThatArrivesJustBeforeTheWindowEnds`,
> `ServiceRouteListenerTest.recordsConnectionUpToItsByteBoundExactly`,
> `ServiceRouteListenerTest.failsLoudlyOnceConnectionSendsPastItsByteBound`,
> `ServiceRouteListenerTest.recordsTenConnectionsEachJustUnderTheBoundWithinTheTestHeap`,
> `ServiceRouteListenerTest.recordsThirtyConcurrentConnectionsOfSixtyFourKibibytesWhole`,
> `ServiceRouteListenerTest.keepsRecordingKeptAliveConnectionWhoseClientNeverReadsItsReplies`,
> `ServiceRouteListenerTest.sendsContinueToChunkedUploadThatAsksForIt`,
> `ServiceRouteListenerTest.closeEndsEveryConnectionItAcceptedBeforeIt`,
> `ServiceRouteListenerTest.answersShorterRequestPipelinedBehindLongerOne`,
> `ServiceRouteListenerTest.answersChunkedRequestWithEmptyBodyThenTheNextRequest`,
> `ServiceRouteListenerTest.answersChunkedRequestOnceThenTheNextRequest`,
> `ServiceRouteListenerTest.endsTheAnswerWriterOfEveryConnectionOnceTheConnectionEnds`,
> `ServiceRouteListenerTest.recordsButDoesNotAnswerRequestWhoseHeadPassesTheParsersLimit`,
> `ServiceRouteListenerTest.recordsButDoesNotAnswerRequestWhoseFramingTheParserRefuses`,
> `ServiceRouteListenerTest.answersChunkedRequestOnlyOnceTheBlankLineAfterItsTrailerArrives`,
> `ServiceRouteListenerTest.answersUploadWithThreeDigitContentLengthOnlyOnceItsBodyHasArrived`,
> `ServiceRouteListenerTest.answersChunkedRequestWhoseQuotedExtensionFillsTheParsersLineLimitThenTheNextRequest`,
> `ServiceRouteExchangeTest.takesChunkSizeUpToTheLargestSignedLongAndIgnoresTheRequestAboveIt`,
> `ServiceRouteExchangeTest.chunkExtensionWithQuotedValueUpToTheLineLimitIsAnsweredOnceThenTheNextRequest`,
> `ServiceRouteExchangeTest.chunkLineWithExtensionsUpToTheLineLimitIsAnsweredOnceThenTheNextRequest`,
> `ServiceRouteExchangeTest.chunkLineOneBytePastTheLineLimitIsIgnored`,
> `ServiceRouteExchangeTest.shapeInsideTheGrammarOrStatedLeniencyIsAnsweredOnceThenTheNextRequest`,
> `ServiceRouteExchangeTest.shapeOutsideTheGrammarIsIgnoredWithTheRestOfTheConnection`,
> `ServiceRouteExchangeTest.scanOfTheLongestLegalLineRunsInSmallStackAtCostThatGrowsWithTheLineAndNoFaster`,
> `ServiceRouteExchangeTest.headOfBareLineFeedsUpToTheLimitCostsWhatItsLengthCostsAndNoMore`,
> `ServiceRouteExchangeTest.requestPipelinedBehindAnotherAndLedByAnEmptyLineIsAnsweredOnce`,
> `ServiceRouteListenerTest.answersChunkedRequestWhoseLastChunkLineAfterChunkDataReachesTheParsersLimit`,
> `ServiceRouteListenerTest.closeWaitsForTheSenderEvidenceItsConnectionsStarted`,
> `ServiceRouteListenerTest.closeWaitsForTheSenderEvidenceOfEveryConnectionAcceptedAsItCloses`,
> `ServiceRouteListenerTest.answersUploadThatAsksToContinueButSendsItsBodyAtOnceWithoutContinue`,
> `ServiceRouteListenerTest.answersChunkedRequestOnlyOnceItsLastChunkArrives`,
> `ServiceRouteListenerTest.answersRequestWhoseHeadEndArrivesInTwoReads`,
> `ServiceRouteListenerTest.closesEveryConnectionItAcceptedWhenItCloses`,
> `decidedGrantsLeaveFseventsOut`, `decidedGrantsLeaveTrustdOut`, `decidedGrantsLeaveMembershipOut`,
> `decidedGrantsNameNoneOfTheOtherLookedUpServices`,
> `appleEventToFinderOpensNoUrlFromInsideEvenUnderAnAllowDefaultProfile`,
> `launchctlSubmittedCurlReachesNothingFromInsideEvenUnderAnAllowDefaultProfile`,
> `launchctlSubmittedJobReadsNoDecoyFromInsideEvenUnderAnAllowDefaultProfile`,
> `commandFileHandedToTerminalReadsNoDecoyFromInsideEvenUnderAnAllowDefaultProfile`,
> `directoryLookupAnswersThePayloadTheUserRecordsItAnswersOutside`,
> `networkDenyResolvesNoHostNameForThePayloadUnderTheDecidedGrantsOrEveryService`,
> `theSameLookupsSucceedUnderProfileThatGrantsThem`,
> `publicLauncherWritesTheDecidedProfileWithTheControlPlanePort`,
> `everyPublicLauncherWritesTheDecidedProfileWithTheControlPlanePort`

The launcher's kernel cases split its paths. `publicLauncherWritesExactlyTheDecidedServiceClausesAndUsesThem`
holds a launch with no control-plane port, and `publicLauncherWritesTheDecidedProfileWithTheControlPlanePort`
is the only kernel case holding a launch with one, so a launcher that widened the grants only when it
binds the port fails that case alone, and `everyPublicLauncherWritesTheDecidedProfileWithTheControlPlanePort`
on the host. `sameSandboxSignalDoesNotReachAnotherProcessUnderByteIdenticalProfile` holds the decided
signal target in the kernel from a bare `sandbox-exec`: the payload's own child and `setsid`
grandchild receive the signal, while a sibling under the byte-identical profile and a process the
test JVM started refuse it, and both receive it once the profile allows every signal.

### What a payload loses

Each is asserted as a line the payload printed under the unrestricted grant and the line that
replaced it under the list, so a change to either is a decision and not a drift. Each payload reaches
the row's TLS server through warden's own proxy, the way a payload reaches an HTTPS server: a CONNECT
to `tls-probe.test`, a name only that row's launch resolves, to the server on IPv6 loopback. Every
other launch connects through the default resolver, which refuses every loopback address. Each
language uses its own proxy client from the environment: Go's `ProxyFromEnvironment`, Python's
`set_tunnel` from `HTTPS_PROXY`, Java a proxy the probe builds from `HTTPS_PROXY` on the IPv4 stack,
Node and Bun through `NODE_USE_ENV_PROXY`, curl and git their own. The Rust probe writes its CONNECT
itself, which is test code and not rustls.

> The row's resolver: `TlsProbeResolverTest`. Every main construction of the launch settings builds
> the default resolver for its argument: `ProxyLaunchSettingsResolverGuardTest`.

- **System certificate verifiers.** Go's darwin verifier reported an unknown authority for the test
  CA and now fails with `x509: OSStatus -26276`, while the run with `SSL_CERT_FILE` naming a bundle
  succeeds under both. Python truststore and the Rust platform verifier accepted the pinned CA and
  now fail with the same status. A pinned CA through OpenSSL, BoringSSL, webpki or Java's own trust
  manager verifies under both.
- **Keychain certificates.** Java's `KeychainStore-ROOT` held the system roots and is empty,
  rustls-native-certs loaded them and now loads none with two errors, and the git osxkeychain helper
  exited 0 and now exits 128.
- **curl's and git's Secure Transport backend**, which accepted the pinned CA and now rejects it. The
  default backend verifies it under both.
- **File watching.** Node's `fs.watch` and Bun's watcher saw the event, and now Node fails with
  `EMFILE` and Bun stays silent. OpenCode's `@parcel/watcher` reports that it cannot start an
  FSEvents stream.
- **The per-user temporary directory.** Java reported its per-user directory under `/var/folders`
  as `java.io.tmpdir` and now reports `/var/tmp/`, until the launcher sets one.

> `goRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences`,
> `pythonRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences`,
> `rustOverItsOwnTunnelRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences`,
> `javaOnTheIpv4StackRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences`,
> `gitRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences`,
> `curlRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences`,
> `nodeRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences`,
> `bunRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences`,
> `opencodeRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences`

## Network clauses

Every network operation starts denied. TCP outbound is allowed to the loopback proxy's port alone. A
listen port, where the caller asked for one, gets both the bind and the inbound operation, because
bind alone lets the process bind and refuses every connection to it. SBPL enforces the port of a
local filter and not its address, so a filter naming `localhost` still lets the process bind every
interface, and there is no wildcard bind allowance at all. The proxy environment variables are a
convenience for tools that read them: the profile pins outbound traffic to the proxy's port whatever
a payload does. All three tests below read profile text, so what the kernel makes of these clauses
is in the last section.

> `pinsNetworkOutboundToTheLocalProxyPortOnly`,
> `pinsNetworkBindToTheExactGivenPortWithNoAddressWildcard`,
> `omitsNetworkBindClauseWhenNoListenPortIsGiven`

A JVM on its default dual stack does not reach the proxy. The profile refuses its connect to the
proxy's port, and the payload sees `SocketException: Operation not permitted`. A JVM payload reaches
the proxy when it prefers IPv4, with `JAVA_TOOL_OPTIONS=-Djava.net.preferIPv4Stack=true` in the
environment the caller passes. The first row asserts the refusal and the sandbox's denial of the
proxy's port, so it fails once a default JVM reaches the proxy. The second holds the route. The gap is
in [limits.md](limits.md).

> `DefaultStackJvmProxyRouteTest`: `defaultStackJvmIsRefusedItsConnectToWardensProxyOnMacOs`,
> `jvmPreferringIpv4ThroughJavaToolOptionsReachesWardensProxyOnMacOs`, both in tart

Since the clause cannot pin the interface, a guard reads the socket table through `/usr/sbin/netstat`
every half second and kills the payload and its descendants on the first answer that lists that port
listening anywhere but loopback. Nothing bound yet is not a violation, while an unreadable address and
the wildcard token are, because the process is not trusted. The question names no process, and what it
misses is in the last section.

## The host tools and the profile

The embedder names `sandbox-exec` and `netstat` in `MacOsHostTools`, and warden searches no `PATH`.
`/usr/bin/getconf` is fixed and not named by the embedder, because warden asks it only for
`DARWIN_USER_TEMP_DIR`. Every launch checks all three before the proxy starts: each directory on the
way, each link and the file is owned by root with no group or world write, the file is a Mach-O
program by its magic, and every hop of the given spelling and of the walked target lies on the
`FileStore` of `/`, which must be read-only. A hop's store is read through a link, so a link is held
by the store of its own directory, which is itself a hop. The store is compared and not `st_dev`,
because the data volume reports the same device as `/`. warden then starts the walked target, at the
launch and at every `netstat` poll, so a hop the user could move after the check is never on the path
started. macOS keeps access control lists outside the mode bits, and none can be added to the sealed
system volume, so the volume check stands in for reading them. `netstat` and `getconf` start from an
empty environment. `getconf` is bounded by `SandboxTimeouts.privilegedCommand`, which is at least 1 s.
A JVM keeps `getconf`'s answer, and asks again at its next launch after a call that failed. The JDK
starts each of them through its own `jspawnhelper` under `java.home`, which no check covers.

The profile reaches `sandbox-exec` as text with `-p` while the profile, the payload's environment and
the command stay 64 KiB under the 1 MiB `ARG_MAX`, which they share. A larger one goes by `-f` to one
file, `.warden-seatbelt-profile-<uid>-<pid>-<start>-<random>.sb`, directly in the parent of
`DARWIN_USER_TEMP_DIR`. That parent is the user's own directory under root's `/var/folders/<xx>`, and
`DARWIN_USER_TEMP_DIR` itself keeps no warden entry. Each time warden uses the parent it resolves the
directory above it, refuses every directory from `/` down to that one unless root owns it and its mode
bits give no group or other user write, opens the parent from that directory's handle without
following a link, refuses the parent when its mode bits give a group or other user write, before any
file is made in it, and refuses the parent unless the user owns it. So no directory the user can
rename lies above the file. The file is created from the parent's handle, exclusively, without
following a link, mode 0600. The interrupt flag is set aside for the create and the write and restored
after, and the launch then refuses as interrupted. Each refusal names the check. A write refuses when the parent it resolves is not the parent the
JVM learnt, which the profile's deny names. The file is removed at the close. At the next such launch
warden removes through the same handle each regular file of this uid whose JVM is gone by pid and
start time, and leaves any other entry of that name, which the deny below holds. A listing that fails
part way leaves the rest and refuses nothing. A JVM whose own start cannot be read refuses such a
launch, because another JVM would take its file for a gone one.

At the first launch of a JVM, small profile or large, warden checks the directories above the parent
and the parent's mode bits as above, creates `.warden-uid-probe-<pid>-<start>-<random>` through the
parent's handle without following a link, closes it, reads its uid and owner in one stat, removes it
through the handle, and then refuses unless that owner owns the parent. A probe whose close fails is
removed before the refusal. Then it removes each regular probe file of a gone JVM, as the sweep does
for profiles, so a JVM killed between the probe's create and its removal leaves the probe only until
another JVM of the user learns the parent. A JVM whose own start cannot be read refuses every macOS
launch, since it cannot name its probe. It needs no module beyond `java.base`. `DARWIN_USER_TEMP_DIR`
serves only as the name of its parent, so where it points, or that it is gone, changes nothing. The
launcher hands the uid and the parent to the profile generator.

Every profile, small or large, denies after the caller's rules every write leaf, `file-link` and
`file-clone` on any entry named `.warden-seatbelt-profile-<uid>-...` or `.warden-uid-probe-...`,
`file-read-data` and `file-read-xattr` on a regular file of the profile name, and `file-write-acl`,
`file-write-mode`, `file-write-owner`, `file-write-flags` and `file-write-setugid` on the parent
itself. Seatbelt refuses a setgid or setuid change to every sandboxed process under every grant warden
emits, so the `file-write-setugid` leaf adds nothing measurable. Listing and stat stay allowed. The
names carry no directory, so no payload can create, rename onto, link or write an entry of either name
anywhere, its own workspace included, and the bytes of a profile name cannot be read anywhere. A
payload that runs warden itself, such as warden's own tests, therefore cannot learn its uid on macOS.
The leaves are named because a caller's rule emits leaves, and a more specific operation outranks a
wildcard. The name is matched as warden spells it, because Seatbelt folds case and unicode itself, on
the vnode's path. No profile warden generates allows `file-mount`, and the `file-write-mount` leaf
comes only inside `file-write*`, which mounts nothing over a directory the payload may write. What
bites: the mode checks read mode bits only, because the JDK has no view of access control lists on
macOS. An ACL the user puts on the parent is not read, and another uid it lets in could replace the
profile between warden's write and `sandbox-exec`'s read. A payload cannot add one, by the deny on the
parent. A mount over the parent is the other route a name does not hold. A payload launched by an
older warden carries no such deny. A slow or failing `getconf`, or a parent that fails a check, at the
JVM's first learning of the parent refuses every macOS launch of that JVM, small ones too, until a
learning succeeds, because a failure is not kept and the next launch asks again. Once the parent is
learnt, a later failure refuses only over-budget launches. While an over-budget launch is open, a walk
of the parent that reads or deletes fails on its profile's name: `ls -la`, `du` and `find` run, and
`cat` or `find -delete` of the profile fail. `sandbox-exec`'s own command line holds a profile passed
as text, which other processes of the user can read.

> `LaunchHostToolsTest`: `macOsToolOffTheReadOnlyRootStoreIsRefusedAndOnItPasses`,
> `macOsToolGivenThroughHopOffTheRootStoreIsRefusedThoughItsTargetLiesOnIt`,
> `macOsToolsOnTheReadOnlyRootStorePassWhateverFileSystemTypeTheirHopsWouldReport`,
> `macOsLaunchStartsTheWalkedTargetsOfToolsGivenThroughLinks`,
> `rootStoreIsToldApartFromTheDataVolumeThatSharesItsDevice`,
> `toolOnTheSameStoreAsWritableRootIsNotOnTheReadOnlyRootStore`, `stockMacOsToolsPassTheRealChecks`,
> `profileGoesAsTextWhileItFitsAndNoFileIsWritten`,
> `launchWhosePlaceBesideTheUserTemporaryDirectoryIsRefusedStartsNothingWhereTheUsersOwnPlaceStarts`,
> `launchWhoseUserTemporaryDirectoryIsDanglingLearnsTheUidBesideItAndStarts`,
> `learntPlaceWhoseDirectoryAboveLaterFailsRefusesOnlyTheOverBudgetLaunchesAfterTheFailure`,
> `profileTooLargeToGoAsTextGoesToOwnerOnlyFileBesideTheUsersTemporaryDirectoryWhichIsLeftAsItWas`,
> `profileTooLargeToGoAsTextOnaThreadInterruptedOnceItsProxyStartedIsRefusedWithNoProfileWrittenAndKeepsItsInterrupt`,
> `profileTooLargeToGoAsTextStartsUnderWriteGrantOverItsPlaceWithTheProfileNameDeniedAfterTheGrant`,
> `netstatStartedByItsQueryHoldsNoVariableOfThisJvm`, `SeatbeltProfileFileTest`,
> `SeatbeltProfileDenyTest`, `DarwinUserTemporaryDirectoryTest`, `SeatbeltProfileModulesTest`,
> `LaunchingUserTest`, `JvmNamedFilesTest`,
> `SandboxTimeoutsTest.privilegedCommandUnderOneSecondIsRefusedByItsNameWhereOneSecondIsTaken`,
> and in tart `SeatbeltProfileFileEnforcementTest` (the four grant shapes with a control the
> exception alone reaches, the spellings, the creates of both names, the swap and the parent's own
> mode, access list, flags, owner and setgid under a write grant above it in each of its spellings,
> the walk of the parent with a live profile, the setgid and setuid refused on a payload's own
> directory and file under every access kind, the mounts under a write grant over the mount point,
> the descriptors of an over-budget payload, the link in the user's home) and
> `SeatbeltProfileRaceEnforcementTest`.
> No test holds that the sealed system volume carries no access control list, that `jspawnhelper`
> goes unchecked, or that an ACL the user puts on the parent goes unread.

The macOS payload-facing proxy remains on TCP loopback. The shared proxy implementation's
optional Unix connector serves Linux's bridge, not this Mac route. No AF_UNIX payload proxy is introduced here. The host
wiring check holds the live TCP listener, HTTP/HTTPS environment and session-directory binding
without starting a sandbox process.

> `MacOsProxyTransportTest#theMacLauncherExposesItsLiveProxyThroughTcpLoopback`

## Session Unix sockets

All macOS launchers for one user use the same P, `warden-sessions` inside the per-user temporary
directory returned by `/usr/bin/getconf DARWIN_USER_TEMP_DIR`. Neither `java.io.tmpdir` nor `TMPDIR`
selects it. Directory lookup uses the system utility without FFM. Process ownership separately requires
native access for warden-core, as described in [session ownership](macos-session-ownership.md).
The directory is reserved for warden's session files. It remains after ordinary sessions close.

The embedder cannot relocate P. A launcher running under another uid, including root through sudo,
uses that user's P, whose protection does not cover this user's P. The source is cached for the JVM's
lifetime. Warden does not re-resolve a vanished path, so launches refuse while it remains absent.
Restarting the JVM resolves the source again.

Whether macOS's daily `dirhelper` cleanup can remove entries belonging to a session older than three
days remains unverified.

Warden creates P with mode 0700 when missing. Every launch verifies that it is a real directory with
mode 0700, owned by the process uid and carrying no ACL entries. The uid comes from `getuid`
through the foreign function API, independently of `user.name`, before anything is created inside P. The comparison
normalizes the filesystem provider's signed integer to the full unsigned 32-bit uid range. A symbolic link,
file, foreign owner, other mode or ACL refuses startup with a reason.

The session's socket directory D and the profile check's output live under P. The profile itself
goes to `sandbox-exec` as text, or as the file beside the user's temporary directory when it is
over the argument budget, and never lies in P. Each profile denies writes under this shared P
except within its own D, after all caller grants and exceptions. The deny names both the write
wildcard and specific write operations, so a caller's specific-operation exception cannot outrank
it. Sessions using this common-P policy therefore cannot replace one another's directories,
including sessions of launchers constructed with different JVM temporary directories.

> `parentReplacedBeforeTheCheckLeavesNoProfilePathToRedirectSinceTheProfileTravelsAsText`

An unsandboxed process of the same uid can replace P after verification. Check output and payload
start still use P by path and can follow that replacement. Sessions carrying the
common-P restrictions cannot perform it. This is an explicit limit against an unconfined peer.

D has mode 0700 and no ACL entries. Its name is always 16 ASCII bytes, including `ws-` and a
zero-padded 13-character base36 encoding of 64 random bits. For an 89-byte D, the kernel accepts a
104-byte pathname, leaving 14 bytes for a direct socket name after the slash. Python limits the
pathname to 103 bytes, leaving 13. A longer OS temporary path leaves correspondingly less room. Warden removes
inherited ACL entries before publishing D, verifies P again, and refuses if D's real parent differs from the P it verified. An unsuccessful verification
attempts to remove the directory it created.

The JDK macOS filesystem provider exposes no ACL view in the ACL regression. Its user-defined attribute view
is empty on a directory carrying only an inherited ACL. Warden reads ACL entries through
`/bin/ls -ldneB`, independently of the mode marker, because an extended attribute can replace the `+` marker with `@`. `/bin/chmod -N`
removes inherited entries from D. These fixed system commands have bounded waits and refuse startup
if they fail. Output is drained concurrently with execution and refused above 64 KiB, within one
10-second deadline. No weaker profile is substituted.

The caller compiler emits `file-write*`, `file-write-create` and `file-write-unlink`. A host contract
holds that set and fails when the compiler gains another write operation. The P guard names the
wildcard and the nine specific operations used here: `create`, `unlink`, `data`, `acl`, `mode`,
`flags`, `owner`, `xattr` and `times`, each with the `file-write-` prefix. SBPL also accepts
`file-write-setugid`, `file-write-finderinfo`, `file-write-mount`, `file-write-umount` and
`file-write-unmount`. The caller compiler emits none of these five. D and its ancestor pins already name the
specific create and unlink operations where they restrict them.

> `SessionSocketProfileContractTest#everyWriteOperationTheCallerCompilerEmitsHasAnEquallySpecificSessionProtection`,
> `SessionSocketCrossJvmEnforcementTest#theSessionOfAnotherJvmCannotChangeAnotherSessionsLaunchOrReachItsSockets`,
> `SessionSocketCrossJvmEnforcementTest#everySessionDirectoryLeavesTheSameSocketNameRoom`,
> `SessionSocketCrossJvmEnforcementTest#theCallerExceptionCannotOverrideTheOwnDirectoryOrItsAncestorPins`,
> `SessionSocketCrossJvmEnforcementTest#theSocketNameRoomUnderTheSharedParent`,
> `MacOsSystemCommandTest#outputOverTheBoundIsRefusedForItsSizeAndTheProducerIsKilled`,
> `MacOsSystemCommandEnforcementTest#theRealProducerOverThePipeCapacityIsRefusedForOutputSize`,
> `MacOsSystemCommandEnforcementTest#theRealProducerAtTheOutputBoundCompletesWithoutBlockingThePipe`

The published `WARDEN_SOCKET_DIR` replaces inherited and caller-supplied values. Its path resolves
symbolic links and the data-volume spelling to the name Seatbelt matches. Use short socket names
directly under D, because the full pathname counts against the Unix socket address limit.

> `LauncherSessionDirectoryTest#theProcessUidOwnsTheDirectoryRegardlessOfTheUserNameProperty`,
> `LauncherSessionDirectoryTest#unsignedOwnerUidsUseTheFullThirtyTwoBitRange`,
> `LauncherSessionDirectoryTest#theParentReplacedAfterVerificationRefusesAndRemovesTheDirectoryCreatedInItsTarget`,
> `LauncherSessionDirectoryTest#theParentIsVerifiedAgainAfterTheSessionDirectoryIsCreated`,
> `SessionSocketDirectoryVerificationEnforcementTest#inheritedAclEntriesRefuseTheProtectedParentDespiteItsOwnerOnlyMode`,
> `SessionSocketDirectoryVerificationEnforcementTest#aclEntriesRemainVisibleToVerificationWhenExtendedAttributesHideThePlusMarker`,
> `SessionSocketDirectoryVerificationEnforcementTest#anAclAddedAfterTheFirstCheckIsRemovedFromTheChildAndRefusesTheLaunch`,
> `SessionSocketDirectoryVerificationEnforcementTest#thePublishedDirectoryHasNoAclAndItsShortNameLeavesRoomForSocketAddresses`,
> `SessionSocketOtherLauncherEnforcementTest#theSessionOfAnotherLauncherCannotRepointThisSessionsDirectoryAtAnOutsideSocket`,
> `SessionSocketOtherLauncherEnforcementTest#anotherLauncherCannotReplaceThisSessionsProfileFile`,
> `OsSandboxedProcessLauncherWiringTest#eachLaunchRefusesAnUnsafeReplacementOfTheLauncherDirectory`,
> `SessionSocketIsolationEnforcementTest#anotherSandboxedSessionCannotRepointThisSessionsDirectoryAtAnOutsideSocket`,
> `SessionSocketIsolationEnforcementTest#anotherSandboxedSessionCannotReplaceThisSessionsProfileFile`,
> `SessionSocketDirectoryEnforcementTest#theDirectoryIsOwnerOnlyUniqueOverridesTheEnvironmentAndIsRemovedOnClose`,
> `SessionSocketDirectoryClausesTest#createPublishesTheCanonicalDirectoryOfSymlinkedParent`,
> `SessionSocketDirectoryCallerRulesEnforcementTest#temporaryDirectoryNamedThroughTheDataVolumeStillGrantsTheSocketsAndHoldsTheLocks`

The filesystem allowance precedes caller rules. A caller WRITE or READ+WRITE deny over D's parent
refuses bind. A READ-only deny over that parent refuses `stat(D)` while stream bind, connect and
addressed datagrams retain their socket grants. The network allowances and mandatory restrictions
follow caller rules and exceptions. D and P below stand for quoted SBPL strings naming the directories.

```scheme
(allow file-read* file-write* (subpath D))
(deny file-write* (require-all (subpath P) (require-not (subpath D))))
(deny file-write-acl file-write-create file-write-data file-write-flags file-write-mode
      file-write-mount file-write-owner file-write-setugid file-write-times file-write-unlink
      file-write-unmount file-write-xattr (require-all (subpath P) (require-not (subpath D))))
(allow network-bind (local unix-socket (subpath D)))
(allow network-outbound (remote unix-socket (subpath D)))
(deny file-write-create (require-all (vnode-type SOCKET) (require-not (subpath D))))
(deny file-write-unlink (require-all (vnode-type SOCKET) (require-not (subpath D))))
(deny file-write-create (require-all (subpath D) (require-not (vnode-type SOCKET))))
(deny file-link (subpath D))
(deny file-write-unlink (subpath D))
(deny file-write-acl file-write-mode file-write-flags file-write-owner (subpath D))
```

> `SessionSocketProfileContractTest#theFilesystemGrantPrecedesCallerRulesAndTheRestrictionsFollowThem`,
> `SessionSocketDirectoryCallerRulesEnforcementTest#callerWriteAndReadWriteDeniesCoverTheSessionDirectory`,
> `SessionSocketDirectoryCallerRulesEnforcementTest#theCallerReadDenyOverTheDirectoryRefusesItsMetadataButNotItsSockets`,
> `SessionSocketDirectoryCallerRulesEnforcementTest#sessionAttributesCannotBeChangedByThePayload`

D accepts stream and datagram socket files. Socketpairs also work, including a pair shared with a
subprocess. Creating ordinary files, subdirectories or symbolic links in D is refused. Sockets
outside D cannot be created, deleted or renamed by the payload, even under a writable grant.
A tool that creates its socket in `TMPDIR` needs an address in D. Python's default
`multiprocessing.connection.Listener(family='AF_UNIX')` fails with `EPERM`, while Node's `net` server
and client work with an explicit address in D. Python retains TLS context creation, SQLite and
subprocess execution.

> `SessionSocketDirectoryEnforcementTest#theChildBindsConnectsAndSendsToItsOwnStreamAndDatagramSocketsAndSocketpairs`,
> `SessionSocketDirectoryEnforcementTest#onlySocketFilesCanBeCreatedAndOutsideSocketsCannotBeDeleted`,
> `SessionSocketDirectoryEnforcementTest#nodeAndPythonUseTheirOwnSocketsAndPythonMultiprocessingPaysForUsingTmpdir`

The payload cannot unlink or rename its own socket files in D. Each name is used once during the
session, and closing a socket does not make its pathname available for another bind. In particular,
Node's server close leaves its socket entry, reusing that name fails and a fresh name works. A tool
that removes a stale socket before binding must use a fresh name instead.

The unlink restriction closes `RENAME_SWAP` of an outside directory, regular file or symbolic link
onto an existing socket name in D. Ordinary workspace rename and deletion retain their grants.

> `SessionSocketRearrangementEnforcementTest#swappingExistingEntriesNeverImportsAnOutsideSocket`,
> `SessionSocketRearrangementEnforcementTest#swapsCannotImportDirectoriesRegularFilesOrSymbolicLinks`,
> `SessionSocketRearrangementEnforcementTest#socketNamesAreUsedOnceWhileOrdinaryWorkspaceEntriesRemainMutable`,
> `SessionSocketRearrangementEnforcementTest#nodeCanUseFreshSocketNamesButCannotReuseTheNameItsServerClosed`

D and each ancestor A through the root are pinned against relocation, cloning and replacement:

```scheme
(deny file-write-unlink file-clone (require-all (vnode-type DIRECTORY) (literal A)))
(deny file-write-create (literal A))
(deny file-write-acl file-write-mode file-write-flags file-write-owner (literal A))
```

The payload pays for those restrictions even when a caller exception would otherwise grant the
operation. This includes `clonefile` and recursive removal of an ancestor when the launcher's
temporary directory is inside a writable grant. The launcher's temporary directory is one of those
ancestors, so a payload granted write above it can no longer rename it away or swap a link in at its
name. Attribute changes on the ancestors are also refused,
because making D's parent immutable or unwritable would prevent cleanup. Even a no-op `chown` or
same-mode `chmod` on an ancestor is refused. Tools such as `rsync -a` can fail when preserving an
ancestor's attributes. Files and directories outside P beside the pinned chain retain their ordinary grants.

> `SessionSocketDirectoryEnforcementTest#anOutsideSocketStaysUnreachableByEveryNameBeforeAndAfterLaunch`,
> `SessionSocketDirectoryCallerRulesEnforcementTest#filesAndDirectoriesBesideTheDirectoryAndItsParentKeepTheirOrdinaryGrants`,
> `SessionSocketRearrangementEnforcementTest#ancestorCloneAndRecursiveRemovalAreRefusedWhileOrdinarySiblingsKeepTheirGrants`,
> `SeatbeltProfileFileEnforcementTest#payloadThatSwapsTheTemporaryDirectoryChangesNoHeldProfileAndCannotRenameThePlaceThoughGrantedWriteAboveIt`

The outside-socket matrix crosses stream connect, addressed `sendto` and `sendmsg` with sockets
bound before and after launch. It covers absolute and relative paths, `..`, `/.vol/<dev>/<inode>`,
links and renames into D, directory swaps, ancestor replacement, a read-only grant and D below
multiple granted directory levels. Each supported unsandboxed control delivers bytes and its
sandboxed counterpart delivers none. `exchangedata` and `clonefile` can return `EINVAL` on sockets
even outside the sandbox. The tests record that as an unavailable filesystem operation, and require
a sandbox refusal if a filesystem supports the unsandboxed operation.

> `SessionSocketDirectoryEnforcementTest#anOutsideSocketStaysUnreachableByEveryNameBeforeAndAfterLaunch`,
> `SessionSocketDirectoryEnforcementTest#measuresSocketOperationsTheFilesystemMayRefuseEvenWithoutTheSandbox`

The payload cannot change ACLs on D, its entries or its pinned ancestors. `chmod +a` is mediated by
`file-write-acl`, separately from the mode, flags and owner operations. ACL changes on ordinary
workspace files retain their caller grant. The directory's mode cannot be widened and its entries
cannot be made immutable by the payload.

Mode 0700 provides ordinary owner permissions, without separating processes of that same user.
Another such process can create a socket in D that the payload reaches. It can also hand the
payload an already-connected outside descriptor over `SCM_RIGHTS`, through which it can send bytes.
A process outside the sandbox can connect to a listener in D and exchange bytes in both directions.
These same-user capabilities remain available to an unsandboxed process, including interference
with P and another session's launch files.

> `SessionSocketRearrangementEnforcementTest#aclChangesCannotPreventSessionDirectoryCleanup`,
> `SessionSocketRearrangementEnforcementTest#aclOnAnOrdinaryWorkspaceFileKeepsItsGrant`,
> `SessionSocketDirectoryCallerRulesEnforcementTest#thePayloadCannotOpenItsSessionDirectoryToOtherUsers`,
> `SessionSocketDirectoryCallerRulesEnforcementTest#sessionAttributesCannotBeChangedByThePayload`,
> `SessionSocketDirectoryEnforcementTest#theSameUserCanPlantSocketsInsideTheDirectoryAndPassOutsideDescriptors`,
> `SessionSocketIsolationEnforcementTest#anOutsideProcessCanConnectIntoTheDirectoryAndTalkBothWays`

Profile application is checked before payload launch. The exact profile must succeed, or exit 71
with the `execvp()` diagnostic naming `/usr/bin/true`. That execution refusal occurs after profile
application and does not refuse an unrelated payload. Parse and sandbox-application failures refuse
launch with the kernel's reason. No alternative profile is tried.

The check has its own `request.timeouts().macOsProfileCheck()` bound, defaulting to ten seconds,
independent of Linux root-helper waits. Its owner-only output file lives in D and is removed on
success and failure. Timeout or interruption kills the check. An interrupted launch or check refuses
with `SandboxLaunchInterruptedException` and keeps the thread's interrupt flag.

> `SessionSocketDirectoryCallerRulesEnforcementTest#callerExecuteDenyOverTheCheckHelperDoesNotRefuseThePayloadOutsideIt`,
> `SessionSocketDirectoryEnforcementTest#theKernelRefusedProfileFailsBeforeThePayloadRunsAndReleasesTheDirectory`,
> `SeatbeltProfileValidatorTest#successfulCheckRemovesItsOwnerOnlyOutputFromTheRequestedDirectory`,
> `SeatbeltProfileValidatorTest#timedOutCheckIsKilledAndItsOutputIsRemoved`,
> `SeatbeltProfileValidatorTest#interruptedCheckRestoresTheInterruptFlagKillsTheCheckAndRemovesItsOutput`,
> `OsSandboxedProcessLauncherWiringTest#launchUsesTheRequestsProfileCheckTimeoutAndItsOwnTemporaryDirectory`,
> `OsSandboxedProcessLauncherWiringTest#anInterruptedLaunchRefusesAndRestoresTheThreadsInterruptFlag`

Closing the session attempts to remove D and its contents without following planted symbolic links.
A failed launch attempts the same cleanup. Filesystem cleanup can throw `UncheckedIOException` on
close. During a failed launch, cleanup failures are suppressed on the original failure so its reason
survives. An outside process of the same user can interfere with removal.

The launch requires the system `/usr/bin/env` with `-S` and `/usr/bin/perl`. The fixed Perl monitor
loads POSIX only from SIP-protected `/System/Library/Perl` paths. Taint mode, disabled startup files
and explicit startup settings prevent caller Perl options from running before Seatbelt. Six
variables that affect interpreter startup are carried as raw native arguments and restored before
exec: `PERL_UNICODE`, `PERL_HASH_SEED`, `PERL_PERTURB_KEYS`, `PERL_BADLANG`, `PERL_SIGNALS` and `PERL_HASH_SEED_DEBUG`.
Other inherited values are not decoded by Java. A request that names a `DYLD_*` variable is
refused before anything starts, because the program that applies the sandbox would load what it
names first. The kernel row shows a direct native start keeping both `DYLD_LIBRARY_PATH` and an
unknown `DYLD_WARDEN_PROBE`, and the launcher refusing the same request.
Native runtime settings such as `MallocStackLogging` can emit diagnostics during startup and in
the payload. JDK-started NONE and INHERIT launches do not decode these inherited startup values. EMBEDDED
passes a text environment map to the PTY factory, whose encoding follows that backend. Variable order,
non-UTF-8 bytes and 800,000-byte values are covered by the runtime regressions. Transport does not
multiply value sizes. It adds a fixed prefix below 32 KiB for an endpoint up to 1,024 bytes, plus
argument pointers and the small neutral startup values. A direct start within that margin of the
OS argument limit can therefore fail through warden.

The monitor creates two mode-0600 FIFOs named `m<random>-in` and `m<random>-out` under the
protected `D/m-control/`. Final profile guards refuse the payload the bytes of these FIFOs and of the
ownership record, and any write, link or clone of them, even after caller exceptions. Their names
and metadata stay visible, in its own session and in another, so a walk of the temporary directory
with `find` or `du` exits 0. Cross-session P/D restrictions remain. Both sides
open the channels and acknowledge connection before Java unlinks their names. Before exec, the
JVM persists the native root identity and acknowledges ENROLLED. The monitor never opens the
exec gate without that acknowledgement. Pre-OPEN startup has a bounded timeout, including FIFO
open waits. After READY, Java captures helper identities and acknowledges OBSERVED before
the embedded monitor can finish in response to a quick payload exit. Monitor control descriptors are close-on-exec and are not handed to the payload.
Interpreter failure, timeout, failure to exec the wrapped command or a missing exec acknowledgement
refuses launch with the failing step's reason. The monitor protocol uses only the FIFOs. Native runtime startup diagnostics can still reach the
payload's streams. `PERL_HASH_SEED_DEBUG` is neutralized for the monitor and restored for the payload.

For an inherited terminal or no terminal, the monitor leaves the launcher's group and forks the
payload into its own group. The payload's parent is this monitor, rather than the JVM. It observes
exit without reaping the root until cleanup, retaining proof that the group number belongs to the
session. The internal `Process` wrapper reports the payload's
pid, exit status and liveness rather than the monitor's. For an embedder-created PTY whose initial
process is already a session leader, that process execs the payload in place, retaining
`pid == sid == pgid`. A watcher in a separate group and a live anchor in the payload's group provide
the control channel and group identity. Java records helper pids and birth times and excludes these
trusted helpers from payload descendant termination. No group signal is sent after the monitor has
reaped its identity anchor. A reaped root with no retained live member authorizes no group signal.

A launch samples descendants while the payload is running and retains their ProcessHandle objects.
An observed child remains owned after reparenting or moving into another session, and discovery
continues from retained live children after root exit. Helper processes and their subtrees are
excluded. The background observer waits 10 ms after each sampling pass, which is not a 10 ms
notice guarantee. Close refreshes the retained set and stops the observer even if monitor cleanup
fails. Embedded launches use the backend's already-retained payload handle rather than reacquiring
it by PID.

A child whose ancestry was validated while its owner was live stays retained if the owner exits
while the remaining candidates are examined. Each match checks the retained owner's liveness;
there is no final root-liveness check that discards already validated children. This does not
remove the sampling gap for children that leave before any valid observation.

> `validatedChildrenStayRetainedWhenTheRootExitsWhileOtherCandidatesAreExamined`

> `recordedChildrenRemainOwnedAfterRootExitAndReparenting`,
> `anOwnedOrphanCanIntroduceAnotherGenerationAfterRootExit`,
> `helperProcessesAndTheirDescendantsAreExcludedFromOwnership`,
> `endedRootHandlesDoNotDiscoverTreesAfterPidReuse`,
> `candidatesAreNotAdoptedIfTheirOwnerEndsDuringDiscovery`,
> `theBackgroundObserverCapturesChildrenWithoutCallerSnapshots`,
> `discoveryFailureKeepsKnownHandlesReadableAndIsReportedWhenClosing`

The closing loop waits at least 50 ms between its own descendant refreshes. The monitor loop uses a 10 ms control-poll wait, with additional scheduling and signalling latency. Java waits in steps up to 1 ms and polls retained
handles every 5 ms. Initially observed
descendants receive SIGTERM and their parent gets up to 100 ms of the same grace period to reap
them. The root then receives SIGTERM. After the remaining grace, the resident monitor signals the
group with SIGKILL and Java independently forces every retained handle. A group-signal failure
cannot skip those forces or their waits. Forces remain ordered after the group request, so an
unresponsive monitor can delay them by the 10 s control timeout. Later failures are suppressed on the first. A zombie-only
group's EPERM is benign. A transient EPERM is rechecked for up to 50 one-millisecond waits against
the retained, unreaped identity before it is reported as a signal failure. Forced termination has
a fresh grace period for its final wait. Group signalling at close requires no new process.

The closing-thread CPU bound of 100 ms per one-second stubborn grace applies to one concurrently
live descendant. It is not a bound for 200 descendants. The quick-exit regression allows less than
30 ms median polling overhead. The teardown-only control bounds its own descendant refreshes to
ten during a quarter-second grace and gives forced termination a new wait after the graceful
deadline. The independent launch observer is outside those scan and CPU counts.
Timing rows must run without a competing VM workload. A stopped monitor can add two 10 s control
waits to close, plus configured grace periods. A descendant scan can miss a process that reparents
and leaves the group between scans. The previous teardown-only random-phase measurement reached
an always-seen threshold of about 60 ms. It does not establish a notice bound for the launch
observer. Later kernel runs left detached children alive with 27.63 ms and 30.66 ms manifest
visibility before root release. A subsequent passing run does not close that sampling gap.

Each validated descendant becomes readable immediately, before the rest of its scan completes.
A concurrent cleanup read therefore retains already-validated children even when another candidate
blocks the active discovery pass. This does not discover a child whose ancestry vanished before
any validation. The measured sampling gap remains. A kernel rerun after this change again left
a detached child alive after a 27.85 ms manifest-visibility window.

> `MacOsPayloadDescendantsTest#validatedChildrenArePublishedBeforeTheRemainingScanFinishes`

Retained-handle sampling alone misses a descendant that reparents and leaves the group before
observation. Close and force termination now also use a birth-filtered 64-bit Seatbelt signature
scan, covering that missing ancestry within the documented probability and UID scope. Native
cleanup precedes removal of D. Failure preserves ownership evidence for retry. A refused launch
after payload start uses the same termination procedure. A process of the user that runs a setuid
program such as `ps` during the scan is read without the same-user check and passed over when it
runs under another effective UID, since no member can, so the user's own commands do not fail a
close. See
[session ownership and recovery](macos-session-ownership.md) for the exact predicate, native-access
requirement, bounded cleanup, measured private ABI and kernel regressions.

> `SessionSocketRuntimeEnforcementTest`,
> `SessionSocketMonitorChannelsEnforcementTest`,
> `SessionSocketMonitorLifetimeEnforcementTest`,
> `SessionGroupFailureTest`,
> `SessionSocketCrossJvmEnforcementTest#closeEndsEveryDescendantItCanSee`,
> `SessionSocketCrossJvmEnforcementTest#observedChildrenThatLeaveTheGroupAreStoppedAfterRootExit`,
> `SessionSocketCrossJvmEnforcementTest#thePayloadLeadsItsOwnGroupAndClosingItLeavesTheLauncherJvmAlive`,
> `SessionSocketCrossJvmEnforcementTest#perlStartupOptionsCannotRunBeforeSeatbeltAndStillReachThePayload`,
> `SessionSocketCrossJvmEnforcementTest#theDiagnosticsFailureAfterThePayloadStartedLeavesNoDescendantAlive`,
> `SessionSocketProcessTeardownEnforcementTest#closeOfTheStubbornSessionCostsLessThanOneTenthOfOneCoreOnTheClosingThread`,
> `MacOsProcessGroupTest#theQuarterSecondGraceLimitsFullDescendantDiscoveryToTenScans`

### Interactive terminals

| Mode | Job control | Public embedded control |
| --- | --- | --- |
| NONE | Does not handle a terminal or pass stops | Absent |
| INHERIT | Ctrl-Z / fg in the external shell | Absent |
| EMBEDDED | Embedder owns the PTY. Stops never suspend the external JVM job | Observed state and group resume. Inner fg needs `same-sandbox`, the scope of every session |

The [embedded terminal-control contract](embedded-terminal-control.md) adds public stop observation
and continuation. The public launcher uses the package-private decided service
settings with `same-sandbox` for every session in every terminal mode. The scope allows signals
to payload descendants and excludes other sessions and outside processes, including the monitor
and anchor. It is independent of terminal mode, and there is no public signal-grant option.

`SandboxLaunchRequest.terminalMode()` chooses the terminal contract. The default is NONE, even
when the JVM itself has a terminal. NONE detaches the payload into a new session, retains pipe stdin and log stdout/stderr, never opens
`/dev/tty`, and does not propagate payload stops to the launcher. INHERIT needs a controlling
terminal and terminal descriptors 0, 1 and 2. Failure to open or query it refuses launch with the
reason. `MacOsMonitorHostTest#unexpectedTerminalOpenFailuresRefuseInsteadOfFallingBackToHeadless`
injects EACCES and checks refusal before exec, with a NONE control that still executes. Its streams
are inherited directly and `logFile` is optional and unused.

EMBEDDED uses the public `embeddedTerminal(EmbeddedTerminalStarter)` builder method. The callback
receives an immutable `EmbeddedTerminalLaunch` with the complete prepared command, environment
and working directory, and starts it with the embedder's PTY backend. On macOS its initial process
must be a session leader with terminal descriptors 0–2. The payload execs in that leader and keeps
`pid == pgid == sid`. The embedder owns PTY streams and resize delivery. The kernel rows exercise
this public API with a forkpty backend exposing PID without toHandle(), and start Vim and less
directly in both terminal modes. Warden retains the native process handle itself.

`allowOwnPtyReadingUsersTerminals(true)` remains independent of terminal attachment and defaults
to false. macOS refuses enabled requests in NONE, INHERIT and EMBEDDED before starting the proxy,
creating a session directory, generating/loading a profile or calling either process backend.
No safe terminal-isolation model has been measured. The API preserves the accepted cost of reading
and consuming other terminals' input, but that consent does not authorize writes or terminal control
affecting outside sessions. Linux private devpts is unaffected by this refusal.

> `MacOsOwnPtyRefusalTest#refusesBeforeStartingProxyPreparingSessionLoadingProfileOrCallingAnyBackend`,
> `MacOsOwnPtyRefusalEnforcementTest`

An implementation of the option was tried on macOS and is not released. Its deny set was a snapshot, so it did not cover
terminals opened later. Generator tests still describe all six mode and option profiles, and enabled macOS
profiles cannot be reached through the public launcher. The refusal is not a claim that Darwin cannot support a safe model.

The profile's terminal policy is selected solely by the request's mode and option. Device bindings
are launch-local `sandbox-exec -D` parameters supplied by the trusted shim, with no mutable global
terminal policy. The validator uses inert bindings. The shim changes only the parameter prefix,
so payload arguments that happen to look like parameter values remain unchanged.

> `terminalBindingsLeavePayloadArgumentsAfterTheProfilePrefixUnchanged`,
> `theRequestSelectsTerminalClausesInAllSixCombinations`

A character-device ceiling after caller filesystem clauses prevents a broad allow or filesystem
exception from reintroducing terminal access. It includes the explicit read-data, metadata and
xattr operations, since an exception's leaf operation can outrank a wildcard. The read ceiling
excludes the four bootstrap devices (`/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random`), and
the write ceiling excludes `/dev/null`. Their bootstrap allows precede caller rules. A later
caller deny still applies. The ceiling does not re-allow these devices after caller rules.
Terminal permissions selected by the request follow the ceiling. The intended effect also
restricts caller grants for other character devices. Restoring the bootstrap allows behind the caller's rules was tried first and
undid all six explicit `/dev/zero` read denies, which the rows now hold as refused beside the twelve write grants.
These are the measured operations, not a proof for every character device.

> `devicePermissionsCannotBeReintroducedByTheCallersBroadFilesystemGrant`,
> `anotherSessionsTerminalHasTheMeasuredAccessBeforeAndAfterLaunch`

The macOS implementation that is not released did not hold. In all three modes, its later-terminal write triggered a tmux response and the test-owned outside
consumer's fixed `/usr/bin/true`. The same three mode/option combinations acquired an ownerless
later terminal. These are bounded measurements, not arbitrary-command or stock-shell execution
claims, but the option must not ship in this form. Foreign input-injection refusal now passes all
twelve macOS rows with successful positive controls. The release matrix runs these positive-controlled boundary cases with the option disabled in all three macOS modes.

Foreground ownership is reconsidered when a background launch is brought forward. SIGTTOU is
blocked around monitor foreground changes and the payload retains its original signal mask and
dispositions. An INHERIT embedder must not write to the terminal, read it, or alter its modes while
the payload is using it. In particular a payload can set TOSTOP and the kernel can then stop a JVM
that writes to the terminal. An external STOP, a debugger, or Ctrl-Z while the JVM itself owns the
foreground can still stop the JVM. The proxy remains inside that JVM and pauses with it.

For INHERIT, a stopped root prompts a short group STOP so the interactive shell sees a stopped job.
The independent monitor first creates an isolated resumer. Only after STOP does it release that
resumer to watch for terminal handoff and continue the launcher group. The payload stays stopped
while the shell owns the terminal. A CONT from the resumer alone is not evidence of `fg`:
the monitor requires current launcher foreground ownership plus either the handoff acknowledgement
or a CONT whose kernel-reported user-signal sender differs from the recorded resumer. The existing
sentinel obtains that metadata through system Perl's `POSIX::SigAction` with `SA_SIGINFO`. Unknown
senders do not supply the extra confirmation. The resumer identity survives reaping for late
replies. The monitor's own CONT and `bg` leave
the payload stopped. A 500 ms fallback bounds the pass-through when no job-control shell takes the
terminal. That fallback only resumes Java and leaves the payload stopped. The fallback uses a
monotonic deadline rather than a count of timer sleeps. A resumer fork failure refuses pass-through, reports the reason on the diagnostics line, and leaves Java running.
The close of that session reports only its own outcome.
The JVM can therefore emit output at a prompt while the shell still lists the job as stopped.
The sender distinction above is there because a resumer that starts late can miss the handoff: the shell has then already
returned the foreground to the launcher, and without it the payload got no CONT.

For INHERIT, terminal restoration precedes the root's exit report, so a caller can read after
`waitFor` and before `close`. The shell takes the terminal back once the launcher's job stops or
ends, and a later `bg` or SIGCONT does not give it back. So the monitor watches the launcher
group's leader (pid, pgid and start time recorded at start) in its 10 ms loop and latches "the
launcher left" when that leader is stopped or gone. The latch clears when the leader runs as the
terminal's owner again, as after `fg`. At the restore:
- The payload's group or the launcher's group as owner, or any owner while no stop pass-through
  is in progress and the latch is clear, gets the saved modes. That covers a descendant that took
  the foreground in its own group.
- The foreground moves back to the launcher's group only while the leader runs and the owner is
  not the shell's group, the first group up the launcher's parent chain.
- Otherwise the monitor touches neither. A shell owner after the launcher was killed, stopped or
  continued in the background, or a job that shell started, keeps the terminal and its modes.

What bites: a leader not found at start, as in a launch whose group leader already ended
(`true | java ...`), leaves the state UNKNOWN, which never latches and counts as running. The guard
then compares the owner only to the shell's own group, so a job that shell started, in its own
group, is treated like any other owner: it gets the saved modes and the foreground moves from it to
the launcher's group. A stop shorter than one sample can be missed. The check and the `tcsetpgrp`
are two calls with no compare-and-set. The sandbox lets a payload set the terminal's foreground
itself, so a payload process can take it back after any restore, until warden reaps it. A payload
root that hands the foreground to the shell's group and then exits leaves a running launcher
without the terminal, because the guard keeps it with the shell: ^C and ^Z reach the shell's group
until the launcher reads and SIGTTIN stops it. A descendant can do the same after any restore, so
this gives the payload nothing new.

> `SessionSocketTerminalEnforcementTest#theRestoreLeavesTheForegroundWithTheGroupThatOwnsItOnceTheLaunchLeftIt`
> (a shell that took the terminal back after the launcher's SIGKILL, a launcher stopped then sent to the background with
> the shell or a shell job as owner, a payload that handed the foreground to the shell, and a launcher that reads after a
> nested payload), `SessionSocketTerminalEnforcementTest#inheritedTerminalLimitsAreMeasuredWithRealKernelSignals`,
> `SessionSocketTerminalEnforcementTest#launcherKilledUnderaParentWithoutJobControlLeavesTheForegroundWithThePayloadsGroup`
> (no foreground move once the leader is gone),
> `SessionSocketTerminalEnforcementTest#launcherStoppedOutsideaPassThroughAndBroughtBackByFgTakesTheForegroundBackFromaThirdGroupAtTheRestore`
> (the latch clears on `fg`),
> `SessionSocketTerminalEnforcementTest#launchWhoseGroupHasNoLeaderTakesTheForegroundBackFromThePayloadsGroupAtTheRestore`
> (UNKNOWN counts as running).

When the JVM begins a normal exit or exits on SIGTERM, warden's shutdown hook starts closing the
open sessions. It returns within the largest `SandboxTimeouts.shutdownWait` among the sessions open
when it starts closing them (10 s by default). What is still running then ends with the JVM, and the
next launch on the same session root reclaims it. Everything else is best effort. A session whose
close did not release its ports keeps its port keeper holding them, the proxy's port and, for a
hinted launch, the control-plane port, until the next launch's sweep of that session root. A launch
that reaches its payload start once warden's shutdown hook has started closing sessions, or whose
JVM refuses warden's shutdown hook, throws `SandboxShuttingDownException` and starts no payload,
with the cleanup failures of the refused launch suppressed onto it. INHERIT and EMBEDDED launches
also keep their terminal hook, which restores the terminal modes. SIGKILL runs neither hook.

The JVM opens the monitor's two FIFOs close-on-exec, and the monitor closes every descriptor above
2 it inherited before it creates them. With an EMBEDDED starter that passes its own descriptors on
to what it starts, no process of a second session holds the first session's FIFOs, and the first
session's monitor ends once the JVM is killed.

A hangup of the user's terminal reaches the monitor through its sentinel, which stays in the
launcher's group, the group the shell sends SIGHUP to. The monitor then kills the payload's group,
reaps the root and reports CLOSED, as it does for the launcher's CLOSE. For INHERIT it first sends a
notice, which the launcher's diagnostics consumer receives as a line starting with
`macOS session monitor: Terminal hung up`, naming the payload's state as a revocation's notice does.
A hangup is the usual way the terminal goes away, as when its window is closed. A launcher that
ignores or handles SIGHUP outlives the hangup, and its close then succeeds and stops the proxy.
Before, that ending reported no CLOSED, so the close threw for the missing acknowledgement and kept
the proxy under the rule for a throwing stop. The JVM then lived on the proxy's threads after its
main thread returned, in 5 of 5 runs of a launch behind `trap "" HUP`.

> `SessionSocketTerminalEnforcementTest#terminalRevocationAndShellExitReleaseThePublicLaunch` (`hangup-ignored`)

macOS revokes old PTY slave descriptors when their session leader exits. The EMBEDDED root leads
the embedder's PTY session, so its normal end both revokes the monitor's terminal and reparents the
monitor. The traced failures show both done at the failed read, not their order. The monitor
therefore reads the terminal's foreground only for INHERIT. There a failed read, at any pass of
the loop until the launcher's CLOSE, ends the session the way a hangup does: the monitor kills the
payload's group, reaps the root and reports CLOSED, so the close returns. It first sends a notice,
which the launcher's diagnostics consumer receives as a line starting with
`macOS session monitor: Terminal revoked`, naming when the monitor saw it: "after the payload
ended", "while the payload was stopped and handed to the shell", "while the payload was stopped"
for a stop outside a pass-through (SIGTTIN after a background start, a refused pass-through or an
external stop), or "while the payload ran". Before, every such read refused, and the close threw
"Terminal revoked before the launcher closed the session". That refusal protected nothing, since
its end ran the same cleanup as the hangup's. It also reached launchers that had done nothing
wrong: a payload that ended with status 0, a launcher stopped, sent to the background with `bg` and
its shell then exited, refused in 5 of 5 runs, as did ^Z during the payload, `bg` and the shell's
exit. In both the launcher's JVM was still alive 3 s after the close, on the proxy kept for the
throwing stop. A hangup the monitor handles first ends the session the same way, with the hangup's
notice, and a session sends at most one of the two notices. One window stays: a revocation that
lands between a successful read of the foreground and the monitor's next `terminal()` or mode read
takes the error path, with the same cleanup and CLOSED, and `close()` throws. When the window falls
in the restore after the payload ended, the exit status the monitor had not yet reported is lost
too.

> `SessionSocketTerminalEnforcementTest#terminalRevokedBeforeTheCloseEndsTheSessionAsaHangupWithaNoticeAndaCloseThatReturns`
> (`revoked-ended`, `revoked-suspended`, `revoked-running`)

The loop of an EMBEDDED monitor ends when its parent is no longer the root, on a hangup, on the
launcher's CLOSE, at the end of its control input, or on any error. Each runs the same cleanup. The
first three then report CLOSED. An error reports ERROR before the cleanup and then tries CLOSED. At
the end of the control input no launcher is left to read one. An EMBEDDED monitor sends no hangup
notice. Before this, an ended EMBEDDED launch could answer the caller's next step with "Terminal
revoked during stop pass-through", the INHERIT refusal's earlier wording, or leave it to its 10 s
bound, in about one of ten runs of the terminal class
(`SessionSocketTerminalEnforcementTest#payloadPtyCreationRequiresThePublicOptInAndNeverEnablesInputInjection`,
`SessionSocketTerminalEnforcementTest#anotherSessionsTerminalHasTheMeasuredAccessBeforeAndAfterLaunch`). The end races
the reparenting, so no row stages it deterministically.
For EMBEDDED, the monitor
reopens the saved device and compares its device and inode identity before restoring modes.
A different identity is left alone. Mode comparisons exclude the kernel's PENDIN bookkeeping bit.
Embedded `waitFor` also waits for monitor cleanup within the caller's remaining timeout. The
monitor is a child of the embedded payload: a payload waiting for all children can block on it,
where a direct start would report ECHILD. The `wait-all` row records this retained embedding limit.

`ProcessHandle.of(pid).isAlive()` can remain true after a normally observed root exit, because the
monitor retains the zombie as group identity until close. After monitor failure, public timed
`waitFor` uses the retained payload handle and `exitCode` returns empty when the status is unknown.
When CLOSED arrives while Java awaits a group-signal reply, the subsequent EOF means the group
has ended. A probe does not need a separate ACK after acknowledged cleanup. Close still reports
monitor failure or missing cleanup acknowledgement and attempts the other release steps. The
existing EMBEDDED KILL/EOF tolerance still requires cleanup acknowledgement at close.

> `MacOsMonitorProtocolTest#cleanupAcknowledgedWhileAwaitingTheSignalReplyEndsTheGroup`,
> `eofWithoutCleanupAcknowledgementStillRefusesTheGroupProbeAndClose`,
> `monitorErrorsBeforeCleanupAcknowledgementStillRefuseTheSignalAndClose`

A launch needs no module beyond `java.base` to reach its first kernel tool.

> `launchNeedsNoModuleBeyondTheBaseOneToReachItsFirstKernelTool`

The monitor uses Darwin syscall numbers 173 (`waitid`) and 310 (`getsid`). Its waitid observation
includes WSTOPPED, WEXITED, WNOHANG and WNOWAIT. These numbers and the siginfo layout are Darwin
implementation assumptions, not a portable Perl interface.

Linux has separate [terminal measurements](measurements/linux-terminal-measurements.md). INHERIT is refused
because the measured shared foreground group lets Ctrl-C terminate the launcher JVM. NONE
detaches with bwrap `--new-session`. EMBEDDED calls the same public PTY factory. Repository kernel
rows hold attachment, direct Vim/less, signals, resize and close. The embedder supplies the PTY
streams and window-size delivery. The optional public `EmbeddedTerminalControl` observes payload
state and resumes its verified foreground group. The embedder chooses when to request continuation.
See [the control contract](embedded-terminal-control.md) for native capability requirements and
[the real-app measurements](measurements/linux-real-tui-verification.md) for direct OpenCode and Claude results.

If the launcher JVM is SIGKILLed, the monitor detects control-channel EOF and forces its group.
A reparented `setsid` child remains outside that group and can still write through its
inherited terminal descriptor after the JVM dies. The escape regression records the surviving
child and terminal output before trusted harness cleanup. This requires trusted process cleanup
when the embedder needs a stronger lifetime guarantee. Java's retained-handle observer cannot run cleanup after the JVM is dead.
This close-path fix does not extend the native monitor's coverage to every detached descendant.

The JVM cannot run Java cleanup after SIGKILL. A subsequent launch using the same verified P
now reclaims abandoned sessions and matches detached processes through the birth filter and
64-bit signature. This is delayed recovery, not immediate termination by a dead JVM. The
[historical fixed-pair probe](measurements/macos-process-ownership-measurements.md) produced an unrelated-policy
false positive and was rejected. The replacement's assumptions and evidence are described in
[session ownership and recovery](macos-session-ownership.md).

The `kernel` rows exercise `(target self)` through the actual launcher. Signals to the monitor
and embedded anchor return EPERM. An inherited payload can assign the launcher's or shell's
foreground group and a child can join the launcher group. Group STOP stops that child while the
launcher heartbeat continues. A successful group kill return therefore does not prove delivery
to every member. Under this selector the payload's direct CONT to that child is also refused,
so the trusted harness continues it. Closing a root that has joined the launcher group and killing
its JVM are tested separately.

> `SessionSocketShimEnforcementTest`,
> `MacOsMonitorHostTest`,
> `MacOsMonitorProtocolTest`,
> `SessionSocketTerminalEnforcementTest#theInheritedTerminalRetainsItsForegroundModesAndJobControl`,
> `SessionSocketTerminalEnforcementTest#anEmbedderPtyKeepsThePayloadAsSessionLeaderAndRestoresItsModes`,
> `SessionSocketTerminalEnforcementTest#theLauncherWithoutAnyControllingTerminalStillRunsAndClosesThePayload`,
> `SessionSocketTerminalEnforcementTest#setsidChildrenKeepInheritedTerminalDescriptorsAfterLauncherDeath`

Release steps record and clear interruptions while they run, attempt every remaining release, and
restore the flag afterward. The proxy stops before D is removed. A cleanup failure is reported after
the remaining steps finish, and failures during an unsuccessful launch are suppressed on its original
refusal.

An interrupt of the launching thread before the handover, which is the return once the monitor
enrolled the payload's root, refuses the launch with `SandboxLaunchInterruptedException`, whose cause
is the interruption, and releases what the launch built, a payload already started included. The
profile check and the monitor's handover end at the interrupt. The session directory, its ownership
files and the proxy's start finish first, because stopping them halfway leaves files or a listener
behind, and the launch refuses right after. An interrupt after the handover changes nothing, and the
flag is kept either way. A `Future.cancel(true)` that lands after the handover drops the process the
launch returned, and `CompletableFuture.cancel(true)` never interrupts its worker, so an embedder
closes what a cancelled launch task returned.

> `SeatbeltLaunchInterruptEnforcementTest#interruptBeforeTheHandoverRefusesKeepsTheFlagAndLeavesNoSessionNorPayload`,
> `SandboxProxyInterruptionTest#theProxySharedByLinuxAndMacOsFinishesAnInterruptedStartAndKeepsTheFlagForTheLaunchToRefuse`

After ordinary close, P remains and that session's D and check output are removed. SIGKILL
of the launcher JVM runs no Java teardown. After a completed control handover the monitor forces
the session group, but an escaped process can remain alive. P can retain the session's D or check
output according to the point at which the JVM died. The next launch using the same
verified P sweeps valid abandoned ownership records, skips active leases, and reclaims matching
processes and resources. An unreadable or invalid record is retained with a diagnostic. Older
sessions without the ownership format require separate trusted recovery.

> `SessionSocketDirectoryClausesTest#closeRemovesPlantedLinksAndSubdirectoriesWithoutFollowingThemAndIsQuietTheSecondTime`,
> `SessionSocketDirectoryLaunchReleaseTest#sessionDirectoryThatCannotBeRemovedDoesNotReplaceTheLaunchRefusal`,
> `SeatbeltProfileValidatorTest#outputCleanupFailureIsSuppressedOnTheOriginalTimeout`,
> `SessionSocketIsolationEnforcementTest#closeEndsAnAttachedDescendantEvenWhenItIgnoresSigterm`,
> `SessionSocketProcessTeardownEnforcementTest#closeEndsTheDescendantThePayloadForksAfterSigterm`,
> `SessionSocketProcessTeardownEnforcementTest#closeOfTheSessionWhoseDescendantNeedsThirtyMillisecondsAfterSigtermStaysFast`,
> `SessionSocketProcessTeardownEnforcementTest#theMeasuredShellSleepIsExcludedFromTheCloseOverhead`,
> `SessionSocketProcessTeardownEnforcementTest#anInterruptedCloseStillForcesTheStubbornDescendant`,
> `OsSandboxedProcessCloseTest#everyObservedDescendantGetsItsGraceEvenWhenTheFirstHasAlreadyExited`,
> `OsSandboxedProcessCloseTest#theProxyClosesBeforeTheSocketDirectoryIsRemoved`,
> `SessionSocketLaunchInterruptTest#anInterruptArrivingInsideTheLaunchRefusesKeepsTheFlagAndLeavesNothingBehind`,
> `SessionSocketLaunchInterruptTest#anObservedInterruptBeforeHandoverRefusesAndKillsAnyPayloadAlreadyStarted`,
> `SessionSocketRearrangementEnforcementTest#closeEndsAnAlreadyDetachedDescendantBeforeRemovingItsDirectory`,
> `SessionSocketRearrangementEnforcementTest#theNextLaunchReclaimsThePreviousLaunchersDirectoryAfterItsDeathAndFindsNoProfileBesideIt`

The proxy route and a loopback control-plane round trip are checked with the socket grant present.
Launch, connect and check-only costs are emitted by the kernel benchmarks, with their baselines.

> `SessionSocketDirectoryEnforcementTest#theProxyRouteAndControlPlaneKeepWorkingWithTheSocketGrant`,
> `SessionSocketDirectoryEnforcementTest#launchAndConnectCostsAreMeasuredAgainstProfilesWithoutTheGrantAndUnsandboxedSockets`,
> `SessionSocketDirectoryEnforcementTest#profileCheckCostIsMeasuredSeparatelyFromLaunchingThePayload`

## The port keeper and the control-plane port

Every launch starts a port keeper, a `/usr/bin/perl` outside the sandbox that holds the proxy's port and, for a launch with a
`controlPlaneHint`, the control-plane port. It goes on holding them after the JVM dies, until the next launch on the same
session root releases it. Without it another program could take the port of a dead session while a process of that session
still runs with a profile that allows it.

A hinted launch also holds the control-plane port on `fe80::1` on `lo0` for the session's life, which marks it as taken for
another warden. It throws `SandboxControlPlanePortHeldException`, naming the holder it found, when the port is in use there,
on `127.0.0.1` or on `::1`, a `TIME_WAIT` excepted, or when it is a port of an abandoned session whose end this launch could
not confirm. It throws a plain `SandboxEstablishmentException` when the port cannot be bound on `fe80::1` for another reason,
on a host without that address, for port 9, where macOS answered `EACCES`, and when a session record on the root cannot be
read, because it cannot tell which ports that session holds. The proxy of a new launch leaves out the ports of a session
whose end is unconfirmed.

`SandboxTimeouts.portKeeperStart` bounds the start, `SandboxTimeouts.portKeeperRelease` the wait for its end at the release.

> `MacOsLaunchKeeperEnforcementTest`: `k6SecondHintedLaunchOnaMarkedControlPlanePortIsRefusedNamingTheHolderAndaFreshPortLaunches`,
> `k6bListenerOnTheLoopbackControlPlanePortRefusesTheHintedLaunchAndaFreePortLaunches`,
> `k6cListenerOnTheIpv6LoopbackControlPlanePortRefusesTheHintedLaunchAndaFreePortLaunches`.
> `ControlPlaneMarkerTest.hostWithoutTheLinkLocalLoopbackRefusesTheHintedLaunchWithoutNamingaHolder`.
> `MacOsSessionRootLaunchTest`: `anUnconfirmedAbandonedSessionsProxyPortIsSkippedAndBothItsPortsRefuseaHintedLaunch`,
> `anUnreadRecordOrRootRefusesaHintedLaunchNamingItWhileAnUnhintedLaunchGoesOn`

## Teardown

The public handle reports the payload rather than its resident monitor. `destroy()` signals the
root and its currently observed session descendants with SIGTERM. `destroyForcibly()` and the control-plane
bind guard also signal the session group with SIGKILL, independently of per-handle forces, then
attempt native signature cleanup. Close additionally waits, restores terminal state, releases the
monitor and proxy, reaps native matches, and removes session files while holding the ownership lease.

A handle that is not a session monitor's is the payload, because `sandbox-exec` replaces itself with it. Its
descendants are not reachable through it, so each pass signals them first, listed again on every pass
because a busy or hostile shell can fork up to the moment it is killed. A close asks the tree to stop, waits
up to the graceful time for the direct process and every descendant it reached, and kills what is left, so a
child ignoring TERM does not outlive a close whose direct process obeyed. A tree that obeys ends the wait at
once. A failed walk or one handle that throws stops nothing else: the direct process and the rest are still
signalled, and the failure comes out of the operation once. A process no longer alive is not walked, because a
walk goes by pid and the pid may be someone else's by then.

Every TERM, from a `destroy()` and from a close, passes one gate per process that a kill shuts, as on Linux:
`destroyForcibly()` shuts it before its kill, the bind guard's kill included, and a close before it forces, so a TERM
already being sent ends before the kill and none starts after it. The kill waits only for a TERM being sent, never for
a listing, and a TERM asked once the kill was entered never starts, as on Linux. Unlike Linux, a `destroy()` sends a
TERM round on each call until a kill has begun. Without the gate a close's or a `destroy()`'s TERM could land after a
concurrent forced kill.

> `SandboxedProcessTreeTest`: `childIgnoringTermDoesNotOutliveCloseAndTheForceWaitsOnlyTheGracefulTime`,
> `treeThatObeysTermEndsTheCloseWithoutSpendingTheGracefulTime`,
> `failedWalkInCloseStillStopsTheDirectProcessAndRunsEveryStepCarryingTheFailureOnce`,
> `failedWalkInDestroyOnMacStillAsksTheDirectProcessToStop`, `failedWalkInForcedDestroyStillKillsTheDirectProcess`,
> `forcedDestroyEndsTheChildrenAsWellAsTheDirectProcess`,
> `OsSandboxedProcessLauncherReleaseTest.guardOfLaunchedProcessDestroysItsWholeTree`,
> `oneHandleThatThrowsLeavesTheOtherHandlesAndTheDirectProcessReached`, `processNoLongerAliveWalksNothing`,
> `forcedDestroyDuringTheClosesListingOnMacIsFollowedByNoTermFromThatListing`, `destroyOnMacDuringForcedKillSendsNoTerm`,
> `destroyOnMacDuringTheClosesKillSendsNoTerm`, `destroyOnMacDuringTheClosesGracefulWaitStillSendsItsTerm`,
> `secondDestroyOnMacSendsItsOwnTermRound`, `closeOnMacAfterForcedDestroySendsNoTerm`.
> `OsSandboxedProcessSignalRaceTest`: `closeRacingTheForcedDestroyOnMacSendsNoTermOnceTheKillHasBegun`,
> `destroyRacingTheForcedDestroyOnMacSendsNoTermOnceTheKillHasBegun`.
> `SignalGateTest.termAskedWhileTheKillWaitsForTheTermBeingSentNeverRunsNorWaits`.
> `OsSandboxedProcessLauncherReleaseEnforcementTest.termRacingForcedDestroyOnMacIsHandledByNoPayloadProcessOnceTheForcedCallReturned`.
> `OsSandboxedProcessLauncherReleaseEnforcementTest`: `closeEndsChildIgnoringTermInsideTheSandbox`

A close whose end stays unconfirmed throws `SandboxEndUnconfirmedException` and keeps what protects
the host while the consumer's JVM lives: the proxy with its holds on the other loopback addresses and
the wildcards, the budget reservation that counts them, and a bind guard on the control-plane port. A
stop that throws while the end is confirmed is a diagnostics line, not a throw, and that close
releases all of it, as on Linux. Every thread they run on is a daemon thread, Jetty's pool and the
server's and the client's schedulers included, so they do not keep the JVM alive: a JVM whose main
thread returns after a close, thrown or not, ends, and the holds end with it. A payload process an
unconfirmed end left, a `setsid` child outside the killed group for example, then keeps a profile
pinned to a proxy port that nothing holds any more, as it already did when the consumer called
`System.exit` after the throw. Before, Jetty's threads were not daemon threads, so the JVM lived on
them after its main thread returned until it was killed.

> `SessionSocketTerminalEnforcementTest#monitorThatEndsWithoutAcknowledgingTheCleanupIsaLineAndItsConsumerJvmEndsOnceItsMainReturns`,
> `LaunchThreadsEnforcementTest#runningSessionHoldsNoThreadThatKeepsTheConsumersJvmAlive`,
> `SandboxProxyThreadPoolTest#startsNoThreadThatKeepsTheJvmAliveWhileItForwards`

The guard closes before the stop, so a kill it has begun ends
before any TERM, and a new one starts on the same port when the end stays unconfirmed. That new guard reaches
only the tree it can walk, so a child macOS reparented away from that tree is outside it, an open
gap held by no test that needs the tree read through libproc. A proxy that fails to stop keeps the
reservation, and with a confirmed end the holds are released and the close throws
`SandboxCleanupIncompleteException` naming `PROXY`. A launch that fails after its process started runs
the same teardown: an unconfirmed end keeps the proxy, its holds and the reservation, and a confirmed
end releases them. On a close, only a confirmed end releases the holds, once, whether or not its stop
threw. The profile file is removed either way.

> `OsSandboxedProcessStopFailureTest`: `closeWhoseStopOfaLivePayloadThrowsIsUnconfirmedAndKeepsTheProxysHoldsAndItsReservation`,
> `closeWhoseStopThrowsAfterTheDirectChildEndedKeepsTheHoldsWhileaDescendantLives`,
> `closeWhoseServerStopThrowsWithTheEndConfirmedNamesTheProxyReleasesTheHoldsAndKeepsTheReservation`,
> `closeWhoseStopThrowsLeavesTheBindGuardRunning`,
> `launchWhoseProcessCannotBeHandedOverAndWhoseTreeDestroyThrowsKeepsTheProxysHolds`, and the controls
> `closeWhoseStopEndsThePayloadReleasesTheProxysHoldsAndItsReservation`, `closeWhoseStopEndsThePayloadStopsTheBindGuard`,
> `launchWhoseProcessCannotBeHandedOverAndWhoseTreeEndsReleasesTheProxysHolds`.
> `OsSandboxedProcessLauncherReleaseTest.releaseWhoseProcessDestroyFailsIsUnconfirmedRemovesTheProfileAndKeepsTheProxy`.

## The regex alphabet

A caller rule uses an SBPL regex literal, so every character a path can hold is escaped where the regex
engine would read it as syntax. `*` and `?` are escaped too: a caller's wildcard never arrives as a
character, so one that does is one a real directory name holds, and spelled live it would grant every
sibling directory the rule never named. A double quote cannot be carried at all: the literal ends at
the first quote and has no escape for it. These regex clauses do not use the plain-string form,
because it consumes one level of backslash. The session's exact `literal` and `subpath` filters use
plain strings through `SbplString`, which escapes quotes, backslashes and line breaks without a
regex interpretation. A rule's reason follows a comment marker, so a line break is refused.

> `readsEveryCharacterOfTheLiteralPathAsItself`,
> `rejectsDoubleQuoteRatherThanClosingTheSbplStringLiteralEarly`,
> `escapesBackslashesRatherThanLettingThemCollapse`,
> `SeatbeltProfileGeneratorEnforcementTest.grantsOnlyTheDirectoryWhoseNameHoldsTheWildcardWhenTheRuleNamesItLiterally`,
> `SeatbeltProfileGeneratorTest.rejectsReasonContainingLineBreak`,
> `SessionSocketDirectoryClausesTest#everyClauseReadsAsOneSbplFormNamingTheDirectoryOrOneOfItsAncestorsExactly`,
> `SessionSocketDirectoryEnforcementTest#theSessionDirectoryPathIsQuotedAsSbplData`

The control-plane bind guard answers one question: is the control-plane port listening outside loopback.
It runs `/usr/sbin/netstat -an -p tcp` every 500 ms and decides from the left-hand columns only: `LISTEN` rows on
the port, by address. The first answer holding an address that is not loopback destroys the process tree. The
wildcard `*` is such an address, and so is one that cannot be read or is empty. `netstat` cuts a long host at 16
characters and keeps the port, so a truncated IPv6 address stays not loopback and a row naming the port is never
dropped. `fe80::1%lo0` reads not loopback too. A process listening on the loopback address of that port runs on.

The verdict comes from the kernel's table rather than from `lsof` because `lsof` answers about descriptors a process
holds, so a listener held only in a Unix socket message, or behind thousands of descriptors, reads as nothing bound.
The query has no `-v` because that form prints a raw process name, which can forge columns. On a violation only, a
second query with `-anv` feeds the report, worded as the kernel's last user of the socket, because that column is the
last user and not the holder. It names only the rows the verdict would refuse, so a loopback listener on the same port
is never named. Its columns never decide, a name that forges them changes only the report, and the destroy waits at
most 250 ms for it. That query is the report's and the destroy is the guard's, so a query whose thread cannot be built
or started is reported as one that could not be asked, the destroy comes at once, and the failure still reaches the
poll thread's uncaught exception handler. A third query 300 ms after the destroy says what still listens. A destroy that threw is reported as
failed, and a listener seen after it as one the tree may still hold, never as one outside it. Each report states
warden's decision and the destroy's result before any list the payload can lengthen, and each list of listeners or last
users names its first 8 and counts the rest, so a long list cannot push the verdict past the 4096-character line cut.

The question names no process because a pid list built from `ProcessHandle.descendants` loses a child that left the
tree: after a double fork and `setsid` its parent is launchd and no descendant walk reaches it. That has a price. A
listener on the wildcard address of that port, of any user, costs the payload its life within one poll, and it stays
running. One that is there before the launch refuses the launch instead, and stays running too. warden chose that because the answer carries no owner. Destroying the payload is what the guard can do
without being able to tell, and leaving the holder alone is what it must do for the same reason. A payload's listener
that left the tree ends with the destroy all the same, because the session's cleanup finds the session's processes by
their signature and not by a walk, so the third query reports nothing listening. The same cleanup ends a child
reparented before a failed launch. A listener of another user stays running, and the third query's report is what the
operator has. The guard keeps asking after the direct process exits, until `close`, because a wrapper that exits at
once would otherwise end the guard.

A guard that cannot see does not end silently. A failed start, no answer within 3 s, a nonzero exit, anything on
stderr and a missing header are no answer rather than nothing bound, whatever rows came beside them. A pipe that fills
is drained, so it never reads as no answer. The first failure is reported, the guard keeps asking, an answer ends the
blind time with one line, and the first failed query 15 s or more after the first failure destroys the tree with a
reason naming the guard. A query is destroyed when it times out and when the guard closes mid question. The 3 s
covers the whole query, its output included, so a child that keeps `netstat`'s output open past the exit cannot
stretch it.

The worst time from the last answer to the destroy, with `netstat` hanging, is the poll, a query, the 15 s bound, then
the poll and the query that finds it over: about 22 s. The row allows 25 s, so the slack past that is the row's and
not the guard's. The
bound is also what a slow host costs: a host where `netstat` cannot answer within 3 s for about 20 s on end, six queries in a row, destroys a healthy payload, and a single answer
inside that time ends it.

A session can fill the socket table. That costs the query its size: on a four-CPU guest `-an` took 4 ms and 79 KB at
1000 sockets, 25 ms and 790 KB at 10000, 124 ms and 4.7 MB at 60000, and 280 ms with twelve busy loops at that guest's
ceiling of 61703 rows. So the 3 s timeout holds, and filling the table does not buy blind time. The price is the
machine's: while the table is full no process on it can open a socket or connect to a loopback listener, sandboxed or
not, and each gets `No buffer space available`. After the holders end, `socket` kept failing for 1.0 to 1.1 s in three
runs, and opened at once in one other run.

The poll thread only appends its reports to the session's diagnostics lines, see
[how they are delivered](#how-the-diagnostics-lines-are-delivered). A consumer that blocks can neither hold
the destroy, nor end the bound, nor blind the guard. While it is blocked, at most 16 of the reports that can repeat,
no answer and answers again, wait for it, and one line in the place of the further ones says how many were dropped. A
report of a violation or of a destroy is not among those 16 and is not dropped for them. A consumer that throws costs
no later report, and nothing thrown inside a poll cancels the schedule.

`close` ends the guard: once it returns no query of the guard runs, its processes reaped, and the guard makes no
further report. That is the guard's own `close`, one step of the session's. It waits for no consumer and drops no
report it made. The session's `close` delivers what still waits once its own work is done, so a consumer that blocked
before it holds the session's `close`. After `SandboxTimeouts.diagnosticsStall` the closing thread takes the delivery
over and calls the consumer itself, so a consumer that never returns holds the session's `close` for good. Every bound
below is one of the guard's own work and none of the consumer's. A second `close`, at the same time or later, returns only
once the first has finished, the destroy it owes included, however short the close wait. The decision to act and `close` take one lock. A violation judged before `close` takes it
is acted on, and `close` waits for its reports, the third query's included. One judged after is not acted on, since
the close stops that tree anyway. warden chose to finish the act over abandoning it because the third report is what
the operator has for a listener that left the tree, and the destroy costs nothing the close would not spend: 0.3 ms
for 10 processes, 14 ms for 500, up to 36 ms for 1000, and 3 ms for a chain 200 deep, measured on the host. A `close`
that comes while the act still waits for the `-anv` query stops that query and does the destroy itself at once, so no
destroy lands after `close` returns whatever the close wait, and the report then says the last users were not read.
With nothing acted on, the guard's `close` waits at most 200 ms for a query still ending, and never longer than the
close wait. A destroy that `close` does itself and that fails is thrown from `close`, and an interrupt of any caller of `close`, the
second included, is kept.
A close wait the caller sets bounds `close`: at most that wait, plus 250 ms of the machine's timer lateness, plus the
time of a destroy it owes. That destroy, done by `close` itself or joined while the guard's thread does it, is the one
wait not bounded by what is left of the close wait, since no destroy may land after `close` returns. In production it
is the destroy's own time, 36 ms or less above. Every other wait of such a close ends at what is left of the close
wait, so only the last one that runs to its end can pass it, and it passes by how late the machine wakes it. A timed
wait of 20 ms to 3.6 s woke 0 to 14 ms late on the host and 0 to 159 ms late on a tart macOS guest, whatever its
length. warden states the margin rather than ending its waits early, which would shorten every close's wait for
reports on a machine whose timers are on time. With the close wait left derived, a consumer blocked through the act
does not hold the guard's `close`: it returns once the act has made its last report and the guard's threads have ended,
at most 200 ms and the timer lateness later.

Every number above is a `SandboxTimeouts` field with its default:

| Field | Default | Governs |
|---|---|---|
| `SandboxTimeouts.bindGuardPollInterval` | 500 ms | the pause between the end of one query and the start of the next |
| `SandboxTimeouts.bindGuardQueryTimeout` | 3 s | one query, its output included, before it is no answer |
| `SandboxTimeouts.bindGuardBlindLimit` | 15 s | how long the guard goes without an answer before its next failed query destroys the tree |
| `SandboxTimeouts.bindGuardLastUserWait` | 250 ms | how long the destroy waits for the `-anv` query |
| `SandboxTimeouts.bindGuardStillListeningWait` | 300 ms | the pause after the destroy before the third query |
| `SandboxTimeouts.bindGuardCloseWait` | derived, 3.5 s from the destroy | left derived, it caps no close that has an act, which waits for the act's hand-over instead, and it caps the 200 ms wait of a close with none. Set by the caller, it is how long the guard's `close` waits for the reports of a destroy |

Left unset, the close wait is counted from the instant the destroy ran. That instant fixes the third query's own
deadline once, the still-listening wait plus the query timeout after the destroy, before the still-listening sleep
and before netstat starts. The query ends at that deadline however late it was asked. The close does not sleep to a
deadline of its own: it waits until the act has made its last report, which after that deadline is only a thread being
scheduled, and then gives the guard's threads at most 200 ms to end. It waits for the act's `-anv` query to the later
of the third query's deadline and the hand-over, plus those 200 ms. So a machine that wakes threads late makes the
close later, never shorter of the report. A close that counted its own sum of waits from its start would drop the
third report whenever the destroy is slow, and one that allowed a fixed margin past the shared deadline would drop it
on a machine whose timer lateness passes that margin. Raising the still-listening wait or the query
timeout raises the close wait and drops no report. The `SandboxTimeouts.bindGuardCloseWait` component is the
caller's setting, empty while derived, and
`effectiveBindGuardCloseWait()` returns the wait in use, so a copy made through the accessors keeps deriving. A caller
who sets the close wait gets that value, so lowering it makes `close` faster and costs the operator
the third report: `close` stops the query, drops what has not come, and delivers in its place one line saying the report
after the destroy had not arrived within the close wait, naming it. When even the violation report has not come, that
line says the guard destroyed the tree, or for a destroy at the blind limit that it had no answer until that limit, so
an act is never left without a true line. Every field must be positive and at most 10000 days, because the derived
close wait adds two of them and each deadline adds one to a `System.nanoTime()` reading, and a longer one overflowed
a `long` inside the launch rather than where it was set.

> `SandboxControlPlaneBindGuardTest`: `guardDestroysProcessListeningOnTheWildcardAddressOfItsPortAndReportsIt`,
> `guardLeavesProcessListeningOnTheLoopbackAddressOfItsPortRunning`,
> `guardWhoseDiagnosticsFailOnTheViolationReportStillDestroysTheProcess`,
> `guardDestroysProcessWhoseSecondAddressOnThePortIsTheWildcard`,
> `guardNamesChildListeningOnTheWildcardAsTheLastUserOfTheSocket`,
> `listenerThatLeftTheTreeIsNoDescendantButTheGuardStillSeesItAndSaysItStillListens`,
> `listenerLeftBehindByProcessThatExitedIsStillReported`,
> `processOutsideTheSandboxHoldingThePortOnTheWildcardCostsThePayloadAndStaysRunning`,
> `listenerOfAnotherUserCostsThePayloadTooBecauseTheVerdictReadsNoUser`,
> `wildcardListenerThatClosedBetweenPollsLeavingOnlyItsConnectionIsNotSeen`,
> `guardStopsAfterTheViolationEvenWhenItsActionLeavesTheProcessRunning`,
> `consumerThatBlocksOnTheViolationReportDoesNotDelayTheDestroy`,
> `consumerThatBlocksDoesNotBlindTheGuardToWildcardAskedAfterIt`,
> `composingTheReportCannotHoldTheDestroyBeyondItsShortWait`,
> `failingReportQueryStillCostsTheProcessAndSaysSo`,
> `loopbackListenerLeftAfterTheDestroyIsNotReportedAsStillListeningOutsideIt`,
> `answerArrivingAfterTheCloseReturnedNeitherDestroysNorReports`,
> `netstatThatCannotStartIsReportedAndAfterTheBoundTheTreeIsDestroyedNamingTheGuard`,
> `netstatThatDoesNotAnswerIsDestroyedReportedAndAfterTheBoundTheTreeIsDestroyed`,
> `netstatThatHangsUnderTheRealTimeoutsCostsTheTreeInsideTheStatedTime`,
> `closingWithNoViolationEndsTheThreadThatDeliversReports`, `statedNumbersAreWhatTheGuardRunsOn`,
> `answerEndsTheBlindTimeWithOneLineAndNewFailuresGetNewBound`,
> `netstatSlowerThanThePollIntervalIsStillAnAnswer`, `oneFailedStartDoesNotEndTheGuard`,
> `nothingThrownInsideThePollCancelsTheSchedule`,
> `violationActionThatThrowsStillStopsTheGuardReportsAndHandsTheFailureToTheThread`,
> `anUncaughtHandlerThatThrowsDoesNotCancelTheScheduleEither`,
> `queryStillRunningWhenTheGuardClosesIsDestroyedAndReportsNothing`,
> `netstatGivingAnyOfTheseIsNoAnswer`, `headerWithNoRowIsNothingBound`,
> `outputLargerThanAnyPipeIsAnAnswer`, `errorsLargerThanAnyPipeAreNoAnswerRatherThanHanging`,
> `queryAsksTheFixedPathWithItsFixedArguments`, `reportQueryRunsOnlyOnViolationAndItsColumnsNeverDecide`,
> `nameForgingColumnsInTheReportQueryChangesOnlyTheReport`,
> `listeningRowOnThePortReadsItsAddressWithoutTheResolverAndNeverDropsIt`,
> `rowOfAnotherPortOrStateIsNoListenerOnThePort`, `truncatedIpv6RowStillMatchesItsPort`,
> `lastUserIsReadFromTheRowWhateverItsNameHolds`, `connectionToLoopbackListenerIsNoListener`,
> `loopbackListenersPidIsNeverNamedAsLastUserOfTheViolatingSocket`, `failedDestroyIsNeverReportedAsListenerOutsideTheTree`,
> `blindTimeEndLineSaysItsTimeCountsFromTheFirstFailedQuery`,
> `violationJudgedWhileTheCloseRunsIsNeverActedOnWithoutItsReport`,
> `violationWhoseReportQueryTakesAsLongAsRealOneRacingTheClose`,
> `reportsWaitingWhenCloseReturnsAreDeliveredAfterItAndNoneIsProducedAfterIt`, `noQueryRunsAndNoReportArrivesAfterCloseReturned`,
> `thirdQueryRunsTheStatedWaitAfterTheDestroy`, `closeRightAfterTheDestroyWaitsForTheThirdReportNoLongerThanItsStatedBound`,
> `queryWhoseChildHoldsStderrPastTheExitEndsInsideItsTimeout`,
> `sessionsCloseIsHeldByConsumerBlockedBeforeItAndThenDeliversEveryWaitingReportBeforeItReturns`,
> `guardsOwnCloseThatActedOnNothingDoesNotWaitForBlockedConsumer`,
> `guardsOwnCloseWithConsumerBlockedThroughTheActEndsWithTheThirdReport`,
> `secondCloseReturnsOnlyOnceTheOwedDestroyOfTheFirstHasHappened`,
> `closeThatDoesTheOwedDestroyItselfWaitsForAllOfItAndAtMostTheCloseWaitPlusTheTimerMarginBesides`,
> `closeDuringTheGuardsOwnDestroyWaitsForAllOfItAndAtMostTheCloseWaitPlusTheTimerMarginBesides`,
> `closeThatActedOnNothingNeverWaitsPastShortCloseWait`, `closeThrowsTheFailureOfTheDestroyItDidItself`,
> `secondCloseKeepsAnInterruptOfItsCaller`,
> `closeWaitShorterThanTheThirdQueryDropsItsReportSaysSoAndNothingArrivesAfter`,
> `closeWaitShorterThanTheLastUserWaitStillLeavesOneLineForTheAct`,
> `consumerClosingTheGuardFromItsOwnReportDoesNotWaitOnItself`,
> `reportQueryStillRunningWhenCloseReturnsIsNoQueryAfterTheClose`, `netstatReportQueryProcessIsGoneWhenCloseReturns`,
> `secondCloseReturnsOnlyOnceTheGuardHasStopped`, `noDestroyLandsAfterCloseReturnsWhateverTheCloseWait`,
> `closeDuringTheLastUserWaitDestroysAtOnceAndReportsTheLastUsersUnread`,
> `closeAtTheVerdictUnderEveryDefaultKeepsTheThirdReportOfHangingQuery`,
> `closeAtTheVerdictWhoseDestroyIsSlowCountsItsWaitFromTheDestroyAndKeepsTheThirdReport`,
> `queryAskedUnderFixedDeadlineEndsAtThatDeadlineWhateverItsTimeout`,
> `closeAtTheVerdictKeepsTheThirdReportWhoseThreadIsHeldPastTheQuerysDeadline`,
> `guardsOwnCloseWithConsumerBlockedOnTheThirdReportEndsWithinTheAllowanceOfItsHandOver`,
> `blindActCutShortByTheCloseWaitIsNeverReportedAsPortBoundOutsideLoopback`,
> `lineSayingTheReportAfterTheDestroyDidNotArriveComesOnlyAfterTheViolationReport`,
> `interruptArrivingWhileCloseWaitsForTheDestroysReportsIsKept`, `configuredQueryTimeoutReachesTheRealQuery`,
> `configuredQueryTimeoutEndsTheQueryAndIsNamedWhenNetstatNeverAnswers`, `guardAsksAtTheConfiguredPollIntervalAfterItsFirstPollToo`,
> `failureArrivingAfterTheCloseReturnedIsNotReported`, `failureArrivingAfterTheCloseReturnedPastTheBlindLimitDestroysNothing`,
> `reportOfferedAfterTheCloseReachesNoConsumerThatWasBlockedThroughIt`,
> `ipv6AndDualStackWildcardRowsThroughTheQueryAreListenersOnThePort`,
> `stderrWrittenAfterTheExitByChildHoldingItIsStillNoAnswer`,
> `reportQueryThatNeverAnswersHoldsTheDestroyNoLongerThanItsShortWait`.
> `SandboxControlPlaneBindGuardRealQueryTest`: `wildcardListenerHeldOnlyInUnixSocketMessageCostsTheProcess`,
> `wildcardListenerBehindManyDescriptorsCostsTheProcessWithinPolls`, `loopbackListenerBehindManyDescriptorsRunsOn`,
> `consumerBlockedOnTheFirstFailureReportHoldsTheSessionsCloseWhileTheGuardStillDestroysAtItsBlindLimit`,
> `queryOverThousandsOfSocketsAnswersInsideItsTimeoutAndStillSeesTheListener`.
> `GuardReportsTest`: `reportsArriveInOrderAndFinishingLeavesWhatIsAppended`,
> `whileTheConsumerIsBlockedRepeatingReportsBeyondTheBoundAreCountedInOnePlaceholder`,
> `consumerThatThrowsLeavesLaterReportsDeliveredByTheDrainer`, `statedNumberIsWhatTheRepeatingClassKeeps`.
> `SandboxControlPlaneBindGuardEnforcementTest`: `listenerOnTheWildcardFromInsideTheSandboxCostsTheProcess`,
> `guardsOwnCloseWithConsumerBlockedThroughTheActEndsAfterItsThirdQueryAndWithinTheCloseWait`,
> `listenerOnLoopbackFromInsideTheSandboxRunsOn`, `childListeningOnTheWildcardFromInsideTheSandboxCostsTheWholeTree`,
> `secondListenerOnTheWildcardFromInsideTheSandboxCostsTheProcess`,
> `listenerThatLeftTheTreeFromInsideTheSandboxIsNamedAndTheTreeIsDestroyed`,
> `consumerFailingOnTheViolationReportStillCostsTheProcessAndCloseIsClean`,
> `listenerHeldOnlyInUnixSocketMessageFromInsideTheSandboxCostsTheProcess`,
> `listenerOfAnotherUserOnThePortRefusesTheLaunchNamingItAndStaysRunning`,
> `socketTableFilledToItsCeilingLeavesTheQueryAnsweringInsideItsTimeout`,
> `reportsOfTheDestroyArriveBeforeCloseRightAfterItReturnsAndBeforeTheProxyStops`.
> `SandboxTimeoutsTest`: `bindGuardDefaultsAreTheStatedNumbers`,
> `closeWaitLeftUnsetIsCountedFromTheDestroyToTheThirdQuerysDeadlineAndRisesWithEachOfItsWaits`,
> `closeWaitSetByTheCallerIsUsedAsSetWhateverTheOtherWaits`,
> `everyTimeoutRefusesZeroAndNegativeByItsName`, `everyTimeoutTakesItsSmallestValueAndLeavesTheOthersAlone`.
> `OsSandboxedProcessLauncherReleaseEnforcementTest`: `failedStartedReportLeavesNoProcessNoProfileAndNoListener`,
> `launchFailingOnItsStartedReportOnceThePayloadStoppedForkingLeavesNoProcess`,
> `launchFailingWhileThePayloadForksLeavesNoProcessOutsideItsSandboxAndNoProxyAccepting`,
> `closeWhoseConsumerFailsOnTheProxyStopLeavesNothing`

## How the diagnostics lines are delivered

The consumer given to the launcher is called from the host's own calls on the session, `launch`, `close`,
`destroyForcibly` and `destroy`, or from one delivery thread of the session while no such call runs. No other thread of
warden calls it.

- **`launch`** delivers during its work, after each session it reclaimed and again before the payload is started, then once
  more after the hand-over. A failure of the consumer on a line before the payload starts refuses the launch. One on a line
  after the hand-over closes the new session and is thrown by the launch.
- **`close`, `destroyForcibly` and `destroy`** deliver after their work. The two destroys leave the rest of the lines, in
  order, to another call or to the delivery thread when the next line waits on a consumer call, on another call still at its
  work or on the started line of a launch.
- **A failure of the consumer on a line of a call is thrown by that call**, with two exceptions. One is a line that a destroy
  left behind. The other is a line that another thread took over because the call's own consumer call stalled, and whose
  consumer call there runs for `SandboxTimeouts.diagnosticsStall` too. The call then gives that line up and returns. Such a
  failure goes to the JVM's default uncaught exception handler. When the call that delivers it ends with a
  `SandboxEndUnconfirmedException` of the consumer's own, it is suppressed onto that one.
- **`SandboxTimeouts.diagnosticsStall`**, 10 s by default, is how long one consumer call may run before another thread that
  waits to deliver a line takes over. So a stalled call holds back no other call's lines. It does not end the stalled call:
  a consumer that never returns holds the call that is delivering, a close among them. Linux does not read this bound.
- **The delivery thread is a virtual thread**, so an open session holds no platform thread for it. A consumer that pins its
  carrier, by blocking inside a native frame for example, holds one while it runs. A close that ends unfinished keeps the
  thread until a later close releases the session.
- **A close called from the delivery of its own lines** repeats its verdict. One called from inside its own work, on the
  same thread, throws `IllegalStateException`, and one from another thread waits.

> `SessionOutboxTest`: `buffersProxyThreadsLineDuringCallAndDeliversItOnTheCallingThread`, `callsAreSerialUnlessOneStallsForD`,
> `destroyBehindHolderInsideConsumerCallReturnsAndItsLineArrivesAfterThatCall`,
> `failureOnLineDestroyLeftReachesTheDefaultUncaughtExceptionHandlerFromTheSessionsDeliveryThread`,
> `lineInFlightOnAnotherThreadIsAbandonedOnlyAfterSecondStall`,
> `consumerThatThrowsAnUnconfirmedEndOnTheCallsOwnLineGetsTheUnattendedFailureSuppressedOntoItAndStartsNoThread`,
> `thousandOpenSessionsHoldFewPlatformThreads`.
> `MacOsSessionTeardownEnforcementTest`: `consumerFailureOnTheFirstDeliveryAfterTheKeeperSpawnStartsNoPayloadAndLeavesNoSessionAndNoKeeper`,
> `startedLineConsumerFailureEndsThePayloadAndLeavesNoSessionAndNoKeeper`.
> `MacOsSessionTeardownTest`: `closeFromTheDeliveryOfItsOwnLinesRepeatsItsVerdict`,
> `closeFromInsideItsOwnStopIsRefusedAndTheOuterCloseFinishes`

## Log descriptors

In NONE mode the request's resolved log destination receives an exact `file-read-metadata` grant.
This lets runtimes such as Node initialize their inherited stdout/stderr with `fstat`. It grants no
read of the log's contents or reopening for read. Caller READ denies still refuse the metadata.
INHERIT and EMBEDDED do not use the log and receive no such grant. Missing log files and symbolic
links in the log destination are resolved before profile emission, without rewriting caller rules.

`SeatbeltLogDescriptorEnforcementTest` separates inherited writes, descriptor metadata and access
by name. Its explicit-deny row still writes through inherited stdout while `fstat`, `stat` and
opening the log for read are refused. The Node rows include an unconfined positive control and
log paths with missing leaves, linked parents and linked leaves. The inventory regression starts
Node directly with its log outside filesystem grants.

## Claims with no test behind them

- **An inherited descriptor is written without any write clause consulting it.** The log file a
  launch hands the payload is one, which is why it needs no grant. The ioctl on an inherited
  descriptor is held, and so is reading one: what bites you is that a descriptor handed in is
  readable outside the grants, `cat` and Node reading the input file `TestProcesses.run` hands them
  while the same command opening a file beside it by name is refused. A test would hand the payload
  a writable descriptor on a file no rule names and assert it writes through it.
- **Alternative unlink filters.** The exploratory measurement that filtering unlink only for
  non-sockets in D leaves the swap route open is outside the repository. So is the comparison that
  refusing unlink on outside directories or non-sockets closes the socket route at the cost of
  ordinary workspace rename and deletion. A repository regression would compare those profiles
  with delivering swap controls, the payload's own unlink and rebind, and ordinary workspace edits.
- **The host, service, protocol and timezone tables.** Only the TLS root store is held among the
  configuration entries. A test would resolve a service name inside the sandbox and assert it
  answers, with the entry removed as the control.
- **What the kernel refuses of the network clauses.** That outbound traffic reaches the proxy's port
  is held: `theEtcSymlinkEntryIsWhatOpensTheTrustStoreEveryTlsClientCompilesIn` starts a TLS
  handshake with a listener on that port, and
  `reachesTheProxyOnIpv6LoopbackAndNoOtherIpv6LoopbackPort` reaches the proxy on `::1` and is
  refused another `::1` port. `refusesaDirectConnectionToAnotherLoopbackPortOrAnAddressOfThisMachineOffLoopback`
  refuses another IPv4 and IPv6 loopback port and an address of this machine off loopback, with the
  proxy route as the control. That a host off this machine is refused, that a lookup through the
  system resolver reaches no name server, that the `localhost` remote filter's address is enforced,
  and that bind without inbound refuses connections are not. A test would need an origin off the
  machine, or a name server the guest's resolver sends a domain to.
- **Terminal grants depend on the launch request.** NONE without the option has none. INHERIT and
  EMBEDDED bind to their supplied devices and `/dev/tty`. Enabled own-PTY requests are refused
  before profile generation. The internal profile for them keeps its allocation clauses. The whole of `sysctl-read` remains granted without a narrowing measurement.
- **What stays open about other processes and the machine**, and that `dlopen` runs what EXECUTE
  does not cover. A test would read each inside, with the same read outside as the control, and for
  hsperfdata once more with `-XX:-UsePerfData`.
- **Why the process information and sysctl clauses have their form**: the exact name, the longer
  prefix, `self`, `others`, the single operation, the own coalition, an ended process's `EINVAL` and
  that a filter decides over a later clause without one. The rows hold the form itself. A test would
  run them over each other form.
- **That `launchctl print` of the payload's own pid is refused, that `list` of a job is refused
  without these clauses as well, that task ports are refused, and the tools a payload loses**:
  `netstat`'s tables, `codesign` on a foreign pid, a foreign process's path, setuid binaries such as
  `ps` and `top`. A test would run each inside and outside.
- **Process information and the network state with SIP on, with a content filter or with a
  capture.** No row runs under any of the three. With SIP on the kernel itself also hides a
  protected binary's variables. A test would run the same rows there, with a target that SIP does
  not protect.
- **`osascript` driving System Events, Finder or Terminal, from inside or outside.** In the guest
  the unsandboxed control does not finish within 60 seconds. A pending Automation consent prompt
  would explain it, and the guest grants no consent, but nothing here shows the prompt. So nothing
  shows the route would reach the
  listener at all, and no test claims the sandbox stops it. A test would need a guest whose user has
  granted `osascript` Automation over those three apps, then assert the control arrives and the
  sandboxed run does not.
- **An AppleEvent asking Terminal to run a script.** Outside the sandbox the event is acknowledged,
  `aesend=0`, but Terminal runs nothing that reaches the listener, with or without a denied file to
  read, so the route has no live control. A test would need the same consent for the event's
  sender, then assert the control arrives and the sandboxed run does not.
- **The Command Line Tools shim starting the installer outside the sandbox.** The gate requires the
  tools, so where it runs the shim never offers the installer, and a test of it could not fail. A
  test would need a machine without the tools and assert no installer starts.
- **That Java takes its temporary directory from `TMPDIR`.** The temporary-directory case hands Java
  the property as well, so the variable alone is never tried. A test would run Java with the
  variable only.
- **Data-read alone on `/` being the narrowest start.** A test would launch with each
  narrower grant and assert the abort before `main`.
- **The plain-string form's backslash handling**, which is why it is not used. Only the refusal of
  the double quote is held.
- **Where the guard does not look.** It polls, so a listener that binds, serves and closes between two
  answers is never seen, and one that stays is reachable for up to one poll interval plus the time the query takes. A
  wildcard listener that accepts and closes between polls is seen only while it listens: what remains is an `ESTABLISHED`
  row, which is no listener, and that connection still serves. Blind time widens all of this to the 22 s above. After the
  guard stops, on a violation once its third query has answered or on `close`, nobody asks, so a process that outlives
  `close` can bind the port later.
- **A child that left the tree.** A double-forked child has launchd as its parent, and `isAlive()` and `waitFor()`
  follow the direct process alone, so they report the end while such a child runs. The session's cleanup on `close()`,
  on a failed launch and on the guard's destroy ends it all the same, because it finds the session's processes by their
  signature. Linux holds it by the namespace emptying out, and there `isAlive()` and `waitFor()` follow the namespace's
  end.
- **A payload's cleanup trap may not run on a close.** A `/bin/sh` that waits on a foreground child and is asked to
  stop together with that child and its parent, which is the order a close sends its TERMs in, can end without
  running its TERM trap, outside warden as well as through the launcher. A trap of a shell that waits with `wait` on
  a background child runs. A test would close such a shell through the launcher and assert which trap ran.
- **An "everyone" ACL leaves `st_mode` untouched and no portable attribute view reports it**, which is
  why the owner-reachability check over warden's state directory is Linux-only. A test would set such
  an ACL and assert the mode bits do not change.

Unsupported systems are checked by `UnsupportedPlatformLaunchTest`: Windows, FreeBSD and an
unknown system refuse through the launch API before profile preparation, validation or process
start. The temporary resource directory remains empty. This is a host boundary check, not a claim
of support for those systems.

### Terminal mutation checks

The terminal and protocol regressions are executable repository tests. The checks ran
against the system interpreter on the host and through the real launcher in the macOS guest.
The PTY backend exposes `pid()` but deliberately leaves `toHandle()` unsupported. Embedded rows
start with echo disabled, so terminal state comparisons include a non-default saved setting.

The 27 old surviving mutations have the following checks. A mutation kill below means a failing
test after successful compilation, with the unmodified test passing. The failures include
behavioral assertions and unexpected runtime exceptions. Compilation failures are not counted. All 25
non-equivalent old survivors were killed. The adapted P22 edit skips both embedded restoration
paths and fails 11 of the 14 embedded rows, against a passing 14-row baseline.

| Old mutation | Regression or classification |
|---|---|
| P9 | `SessionSocketTerminalEnforcementTest`: suspended Python compares its modes after CONT. Vim also resumes |
| P13 | Embedded `anchor-ended`: an instrumented native kill spy sees no group KILL after anchor death |
| P16, P17 | `MacOsMonitorHostTest#terminalSignalsDoNotKillTheIndependentMonitor`: actual TERM, INT and QUIT |
| P21 | Embedded `helper-hup`: trusted backend sends HUP to its own anchor and checks that it stays live |
| P22 | The old edit falls through to the shared restoration path and is now equivalent. Skipping both embedded restoration paths is checked separately |
| P24 | Embedded `inode-mismatch`: replace the saved identity and verify that the native setattr path is skipped |
| P25 | `MacOsMonitorHostTest#initialLibraryPathsCannotReplaceTheMonitorsSystemPosixModule`: planted POSIX module in a private `-I` directory, with an executing control |
| P29 | `MacOsMonitorProtocolTest#invalidControlHandoverNeverExecutesThePayload` |
| P31 | Embedded helper descriptors are checked with lsof: 0, 1 and 2 must all name `/dev/null` |
| P33 | Equivalent: Perl closes these descriptors on exec even if the explicit close calls are omitted |
| J1, J5, J31 | `MacOsMonitorProtocolTest#anEndedMonitorNeverAcceptsAnotherGroupSignal`, plus the dead-monitor public API row |
| J2 | `MacOsMonitorProtocolTest#worldWritableMonitorPipesRefuseBeforePayloadHandover` |
| J4, J27 | `MacOsMonitorProtocolTest#embeddedKillToleratesMonitorEofAndKeepsTheBackendExitStatus` |
| J6, J7 | Protocol ERROR and missing CLOSED acknowledgement rows |
| J8, J9 | `MacOsMonitorHostTest#deadMonitorsLeavePublicWaitAndExitStatusReadableAndTheCloseReportsTheStopAsaLine` |
| J10 | `MacOsMonitorProtocolTest#processTreeViewsExcludeIdentifiedHelpersEvenWhenTheyArePayloadChildren` |
| J11 | `SessionGroupFailureTest#anEndedGroupCannotBeReopenedByBackendLiveness` |
| J14 | `SessionGroupFailureTest#forceWaitProbesTheGroupWhileWaitingForHandles` |
| J16 | `SessionGroupFailureTest#retainedHandleExitIsNotDelayedUntilTheNextFullTreeScan` |
| J17 | `SessionGroupFailureTest#failureOfTheGroupSignalCannotSkipAnyForcedHandleOrTheWait` |
| J19 | `MacOsProcessIdentityTest#reusingTheSamePidWithAnotherBirthDoesNotIdentifyTheHelper` |

The identity mismatch and native-kill spy rows instrument the monitor resource only for
observation and fault injection. They still launch through the public terminal API and the real
sandbox. They supplement the kernel PTY inode-reallocation fact and actual helper signal rows.
They do not claim to force the operating system to reuse a chosen live PTY identity.
