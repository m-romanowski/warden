# macOS: Seatbelt and SBPL

macOS enforcement is one generated SBPL profile handed to `sandbox-exec`, plus a loopback proxy the
profile pins every outbound connection to. The rule vocabulary is in [rule-model.md](rule-model.md),
the names this machine presents in [deny-spellings.md](deny-spellings.md), the limits both platforms
share in [limits.md](limits.md), and the AppArmor side in [linux-apparmor.md](linux-apparmor.md).

## The conflict model, and why the grouping is the only lever

SBPL picks the clause naming the **most specific operation**, and only among equals does the later
one win. AppArmor resolves the same pair by set subtraction, where the deny wins whatever either
names. One model has to hold on both, so this generator builds AppArmor's out of SBPL's by emitting in
three groups: ordinary allows, then denies, then exceptions. A deny is then always the later clause of
any allow and deny pair, and an exception always later than the deny it is carved out of. Order inside
a group does not matter, because two overlapping allows both allow and two denies both deny. Getting
this wrong is silent in the profile text, so it is checked by a real sandbox run as well.

> `everyDenyIsEmittedAfterEveryOrdinaryAllowWhicheverOrderTheCallerGaveThemIn`,
> `declaredExceptionIsEmittedAfterTheDenyThatCoversIt`,
> `ordinaryAllowLosesToTheDenyItOverlapsWhicheverOrderTheTwoAreListedIn`,
> `declaredExceptionInsideDenyGlobActuallyAllowsTheRead`, and
> `denyCarveOutInsideBroaderAllowActuallyDeniesTheRead`, which has no live control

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

## The ancestor lock

Every pinned directory loses the two operations that relocate one: unlink, which a rename needs on
the old name, and clone, because `clonefile(2)` copies a whole tree without consulting the per-entry
read. Both are filtered to a directory, or the regex for a pinned wildcard segment would also match
the plain files beside it. A pinned ancestor that is one exact path also loses creation at that name,
for every type, which refuses planting a link there and creating the directory at all. Clauses are
keyed on the ancestor, because the spellings of one deny share their chain back to the root and a
duplicate clause is harmless but hard to audit.

> `locksEachPinnedAncestorAgainstBothWaysOfRelocatingIt`,
> `refusesCreatingThePinnedDirectoryBecauseTheWholeTreeArrivesWithIt`,
> `readDenyHoldsWhenTheDirectoryAboveItIsRenamed`,
> `executeDenyHoldsWhenTheDirectoryAboveItIsClonedBecauseItsLockRefusesThat`,
> `containerDenyOverTheWildcardSegmentLeavesTheFilesBesideItAlone`

## The exception's vnode filter

An exception is emitted last, so its path filter alone decides every operation on the path it names,
and the read wildcard on a directory is that directory's listing. Excluding the directory vnode keeps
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

`(deny default)` covers everything, so each grant exists because something ordinary fails without it,
and is as narrow as that need.

- **`/` and `/dev` carry data-read alone.** With metadata alone every launch aborts before `main`,
  and with neither nothing runs. A payload that resolves its own terminal by name scans `/dev`, so
  every `/dev/tty*` device carries metadata and write as well, which hands out writing to every
  terminal this user's permissions allow, and `/dev/tty` itself and `/dev/ptmx` carry read and
  write. The test refuses reopening the terminal by its device name for reading, which `/dev/tty`
  does not reach.
- **`/var`, `/tmp` and `/etc` carry metadata alone**, which is the whole of what resolving through a
  symbolic link costs, and macOS sets its temporary-directory variable through one of them. An open
  through the entry is checked against the canonical name, which this grant never reaches.
- **The tool and library trees carry read, and exec is scoped to `/bin` and `/usr/bin`.** An
  unscoped exec lets a payload granted no execute anywhere run a binary whose bytes the same profile
  refuses it. Scoping does not prevent arbitrary code: an interpreter runs any script it can read.
- **System configuration is granted entry by entry**: the whole `/private/etc/ssl` tree for TLS, and
  the host, service, protocol and timezone tables. A subtree grant over all of `/private/etc` is a
  blanket read of the machine's configuration. The resolver table is not among them: it is a link, a
  grant at its name reaches nothing an open is checked against, and the network clauses refuse the
  queries it would serve.
- **`/dev` is the entry and not the subtree.** A subtree grant hands out every device node this user's
  file permissions already allow, which takes the sandbox out as the second gate on that set.
- **`/dev/null` is read and write**, because with read alone both shell redirections to it fail. The
  zero, random and urandom devices keep read alone. Forking, signalling with `(target self)` and
  reading every sysctl are granted outright.
- **The terminal ioctl** is scoped to terminal devices. Without it a payload can read the terminal
  state and not set it, which is a terminal UI that cannot start. The scope is the only thing
  deciding an ioctl on an inherited descriptor. Typing into another shell through a terminal needs a
  second operation, and no rule a caller can write emits it. The pseudoterminal multiplexer is left
  out of the ioctl grant: it would grant the two calls that prepare a slave, and both dead-end, since
  the slave regex grants metadata and write and not read. A payload inherits a terminal rather than
  driving a child through one of its own.

> `bootstrapResolvesTheTerminalByNameAndRefusesListingDevicesReadingOthersOrReopeningItForReading`,
> `theEtcSymlinkEntryIsWhatOpensTheTrustStoreEveryTlsClientCompilesIn`,
> `grantingTheSymlinkEntryDoesNotReachWhatItPointsAt`,
> `refusesRunningWhatNoRuleGrantsExecuteOnOutsideTheTreesTheBootstrapReads`,
> `runsTheScriptItCanReadThroughTheShellWithNoRuleGrantingExecute`,
> `bootstrapReadsTheTlsRootStoreWithoutDisclosingTheRestOfSystemConfiguration`,
> `bootstrapDiscardsOutputRedirectedToTheNullDeviceAndRefusesWritingTheZeroDevice`,
> `bootstrapGrantsTheTerminalIoctlsRawModeNeeds`,
> `terminalIoctlGrantDecidesAnInheritedDescriptorTheOtherClausesNeverSee`,
> `keystrokeInjectionNeedsOneMoreOperationThisGeneratorCannotEmit`,
> `emitsNoKeystrokeInjectionOperationForAnyRuleTheCallerCanWrite`

## Network clauses

Every network operation is denied, then outbound is allowed to the loopback proxy's port alone. A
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

Since the clause cannot pin the interface, a guard polls the control-plane port's bound address
through `lsof` every half second and kills the payload and its descendants on the first poll that
finds that address anything but loopback. Nothing bound yet is not a violation, while an unparseable
address and the wildcard token are, because the process is not trusted. The guard asks about the
payload's own pid alone, so what it misses is in the last section.

## Teardown

`sandbox-exec` replaces itself with the target, so the handle a launch returns is the payload. Its
descendants are not reachable through it, so each pass signals them first, listed again on every pass
because a busy or hostile shell can fork up to the moment it is killed.

## The regex alphabet

A path filter is an SBPL regex literal, so every character a path can hold is escaped where the regex
engine would read it as syntax. `*` and `?` are escaped too: a caller's wildcard never arrives as a
character, so one that does is one a real directory name holds, and spelled live it would grant every
sibling directory the rule never named. A double quote cannot be carried at all: the literal ends at
the first quote and has no escape for it. The plain-string form accepts an escaped quote and is not
used, because it eats one level of backslash, so an escaped dot there would become any character. A
rule's reason follows a comment marker, so a reason carrying a line break is refused.

> `readsEveryCharacterOfTheLiteralPathAsItself`,
> `rejectsDoubleQuoteRatherThanClosingTheSbplStringLiteralEarly`,
> `escapesBackslashesRatherThanLettingThemCollapse`,
> `grantsOnlyTheDirectoryWhoseNameHoldsTheWildcardWhenTheRuleNamesItLiterally`,
> `rejectsReasonContainingLineBreak`

## Claims with no test behind them

- **An inherited descriptor is read and written without any read or write clause consulting it.**
  The log file a launch hands the payload is one, which is why it needs no grant. Only the ioctl on
  an inherited descriptor is held. A test would hand the payload a descriptor on a file no rule names
  and assert it reads and writes through it.
- **Every Mach service lookup and every IOKit open is allowed.** A test would look up a service no
  payload needs and assert the refusal, which it would not get.
- **The host, service, protocol and timezone tables.** Only the TLS root store is held among the
  configuration entries. A test would resolve a service name inside the sandbox and assert it
  answers, with the entry removed as the control.
- **The whole of the control-plane bind guard**: that a process under the `localhost` token binds
  the wildcard address, that the guard notices it and kills on the first non-loopback reading, and
  that an unparseable address and the wildcard token are violations. A test would bind the wildcard
  address on the control-plane port and assert the process is gone, with a loopback bind as the
  control.
- **What the kernel refuses of the network clauses.** That outbound traffic reaches the proxy's port
  is held: `theEtcSymlinkEntryIsWhatOpensTheTrustStoreEveryTlsClientCompilesIn` starts a TLS
  handshake with a listener on that port. That nothing else is reachable, that the `localhost`
  remote filter's address is enforced, and that bind without inbound refuses connections are not. A
  test would connect to another local port and to a remote host from inside, with the proxy port as
  the control.
- **The terminal write grant, read and write on `/dev/tty` and `/dev/ptmx`, and the whole
  `sysctl-read`.** A test would write to another terminal this user owns, and reopen `/dev/tty` for
  reading, and assert what happens.
- **A readdir of `/` returns the entry names.** `/` carries data-read and not metadata, so a listing
  should return names while stat of most of them is refused, `/var`, `/tmp`, `/etc` and what sits
  under `/bin` and the other read trees excepted. A test would list `/` inside the sandbox.
- **What `(target self)` lets a payload signal.** It most likely means the signalling process
  itself, not its children, and no test sends a signal. A test would have the payload signal itself
  and a child, and assert which arrives.
- **Data-read alone on `/` and `/dev` being the narrowest start.** A test would launch with each
  narrower grant and assert the abort before `main`.
- **The plain-string form's backslash handling**, which is why it is not used. Only the refusal of
  the double quote is held.
- **Where the guard does not look.** It asks `lsof` about the payload's own pid, so a descendant that
  binds the port is not seen, and it reads only the first address `lsof` lists, so a second listener
  on the same port is not either. An `lsof` that does not answer within one poll interval counts as
  nothing bound, and one that cannot be started stops the polling for good. A test would bind the
  wildcard address from a child of the payload and assert the process tree is gone.
- **Teardown reaching the payload's descendants.** Linux holds it by the namespace emptying out. A
  test would have the payload fork a child that outlives it and assert that neither survives a close.
- **An "everyone" ACL leaves `st_mode` untouched and no portable attribute view reports it**, which is
  why the owner-reachability check over warden's state directory is Linux-only. A test would set such
  an ACL and assert the mode bits do not change.
- **The launcher fails closed on a platform that is neither macOS nor Linux.** A test would spoof the
  platform string to a third value and assert the establishment failure.
