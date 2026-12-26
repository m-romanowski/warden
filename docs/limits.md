# Limits

What the sandbox does not hold, what a path-based policy cannot do, what the two platforms do differently, and which
of warden's own claims nothing holds. A limit is here because a caller who does not know it would believe something is
enforced that is not. Each platform page carries the limits that belong to one kernel only.

## What the sandbox does not hold

Read this before you call a session closed.

**On both systems**

- **warden confines a program as a whole, and not one part of it from another.** The processes a program starts have the
  same file grants as the program and may send it signals. So a question that a program asks inside its session, a coding
  agent before it runs a command for example, is no boundary against that command. What has to hold belongs in the rules or is
  decided outside the session. The systems differ in what else a child can do. On Linux it can connect to every port its
  parent serves, and it can [answer a caller of the control plane](#a-bridged-control-plane-holds-a-bounded-number-of-callers-at-a-time)
  in its parent's place. On macOS it cannot connect to that port, but it can read its parent's environment.
- **The payload runs as your user.** A session has no account of its own. The files a payload makes belong to you, and
  nothing but the policy keeps it from what you may read. It is held against the payload and not against your other programs:
  one that runs as you outside the sandbox can interfere with a session.
- **The rules hold names, not contents.** A second hard link to a denied file
  [reads it out](#a-path-blacklist-cannot-follow-an-inode).
- **A grant over what your own programs load later gives the payload those programs**, see
  [What the host runs later](#what-the-host-runs-later).
- **A payload makes no POSIX shared memory and no named semaphore** under the grants of warden alone. `shm_open` and `sem_open` fail, with `EACCES` on
  Linux and `EPERM` on macOS, so the locks of Python's `multiprocessing` do not work. System V objects work on Linux inside
  the session and are refused on macOS.

**On macOS**

- **A process can outlive `close()`.** warden lists the processes of your user, looks at each and lists again until none
  is new, so a child that is forked meanwhile is found. A process that execs or ends while warden looks at it can read as
  one that is not of the session. warden looks again at a process it has recognized once, and can miss one it has not. A
  missed process keeps its profile. The proxy's port is free again by then, and where a later proxy or program takes that
  port, the process may reach it.
- **A close can end without a confirmation.** It then throws `SandboxEndUnconfirmedException`, and another `close()` looks
  again. A payload that forks without a pause can bring that about, and another program of your user that starts processes
  without a pause may too. On Linux the kernel ends every process of a session with its namespace.
- **The proxy's port is open to every program on the machine while the session lives**, of every user. It asks nobody who
  he is, so such a program reaches the hosts the session's rules allow, has your `NetworkAskHandler` asked and gets the
  answers of a [brokered upstream](#who-can-reach-a-brokered-upstream). On Linux the proxy is a Unix socket that only your
  user and root can reach.
- **A payload cannot serve a TCP port of its own and connect to it.** It may bind the port of the `controlPlaneHint` and no
  other, and connect to the proxy's port and no other. A program that starts a local server for itself, a test suite or a
  development server for example, fails there and runs on Linux, where a session has a loopback interface of its own. A Unix
  socket in `WARDEN_SOCKET_DIR` works.
- **Gradle does not run**, not even `gradle help`. It binds a UDP socket when it starts, and that is refused. Its daemon
  and a Java build need TCP ports of their own as well. Maven compiles and runs tests with Surefire and Failsafe when its
  dependencies are on the disk, unless the project has Surefire talk to the test JVM over TCP (`SurefireForkNodeFactory`).
  Downloading them is another matter, see
  [A JVM on its default dual stack](#a-jvm-on-its-default-dual-stack-has-no-network-on-macos). On Linux both run.
- **A payload can start and stop the launchd jobs of your user.** A job that you have registered runs outside the sandbox,
  whoever starts it. A job that a payload disables stays off after the session. Registering a job is refused inside. What
  else launchd lets a payload change about a job was not measured. See also
  [What the host runs later](#what-the-host-runs-later).
- **A hard link that the payload made before a file got its denied name reads the file out.** Many programs save by writing a
  new file and renaming it. While that file has a name the payload may read, it can link it. A deny over the directory in
  which the new file is made closes this. On Linux every hard link that was tried was refused.
- **Setuid programs do not run**, `/bin/ps`, `top` and `sudo` among them, in any macOS sandbox and whatever the rules say. A
  script that calls `ps` fails there and runs on Linux.

**On Linux**

- **A Unix socket in a granted path is a way out past the proxy.** The rules decide by the path of a socket and not by who
  listens. A payload that may write a directory reaches every service that listens on a socket in it. So grant and mount no
  directory that holds one, `/run/docker.sock` first of all, which gives the payload the machine. On macOS a payload reaches
  only the sockets of its own session.
- **git stops where the machine has an `/etc/gitconfig`**, with `fatal: unknown error occurred while reading the configuration
  files`. A session cannot read that file, and git takes a system configuration it cannot read for an error. Allow `READ` on
  it, or give the payload `GIT_CONFIG_NOSYSTEM=1`.
- **A payload cannot trace a process or read its environment, not even its own child's.** `strace`, `gdb` and
  `/proc/<pid>/environ` of another process fail with `EACCES`. macOS lets a payload read the variables of its own session.
- **Every ended session leaves kernel memory that only a reboot frees**, about 125 KB and 45 inodes. The kernel keeps them
  when an AppArmor profile is removed. Ten thousand sessions cost more than 1 GB.

> `macOsRefusesTheChildsConnectToThePortItsParentServesWithEperm` and
> `linuxTodayLetsTheChildReadTheLineFromThePortItsParentServes` for the port a parent serves,
> `payloadReachesTheControlSocketDirectly` for a payload that answers a caller itself,
> `payloadReadsItsOwnSessionsProcesses` for the environment on macOS,
> `payloadUnderTheSessionProfileIsRefusedTheExecOfaSetuidProgramWhileItsCopyWithoutTheBitRuns` for `/bin/ps`,
> `anyClientThatReachesTheProxyGetsTheHooksAnswerWithoutTheKeyOfThePayload` for the open proxy,
> `anotherSandboxedSessionCannotRepointThisSessionsDirectoryAtAnOutsideSocket` for the sockets on macOS,
> `refusesaDirectConnectionToAnotherLoopbackPortOrAnAddressOfThisMachineOffLoopback` for the refused connection,
> `pinsNetworkBindToTheExactGivenPortWithNoAddressWildcard` for the port it may bind, as profile text,
> `everyPeerAnswersaPayloadAsItDidWhenItsLabelHeldThreeNames` for tracing a child and the environment of the parent,
> `linuxPayloadKeepsTheIpcItMakesInsideItsSessionWhileMacOsRefusesItAtTheGet` for System V,
> `setsidChainWhoseLinksForkAndEndIsNotRunningOnceCloseReturnsAndIsNamedUnconfirmedOtherwise` for a payload that forks
> without a pause. That a macOS child outlives the close and reaches the port later, and that a payload on Linux reaches
> a listener outside through a granted path, is held by no test. The first follows from the code, the second was measured once with `curl --unix-socket`.
> That a child may signal its parent follows from the rules and is held by no test. Neither is the end of git, seen with
> git 2.53 on Ubuntu 26.04.
> No test holds what is said of Gradle and Maven, measured offline with Gradle 9.8.2 and Maven 3.10.0 on JDK 25, macOS 26.6
> and Ubuntu 26.04.
> No test holds the launchd jobs and the link made before the rename, both measured on macOS 26.6. No test holds the refused
> `shm_open` and `sem_open`, measured on Ubuntu 26.04 and macOS 26. No test holds the kernel
> memory either. It was measured on Ubuntu 26.04 with kernel 7.0 and three profiles for each session, a session has four now.

## Too many rules

A launch with very many rules is slow, and past a bound it is refused. On Linux the policy helper takes
at most 1 MiB of policy text. 2753 denies over exact paths fit into it, starting in 53 s, and 3003 do not. The refusal of a
longer text says `session profile body is too large`. On macOS
the bound is a time: warden lets the system apply the profile once before the payload starts and gives it
`SandboxTimeouts.macOsProfileCheck`, 10 s by default. A launch with 4003 rules started in 15 s and one with 6003 was refused.
An embedding application measured these numbers, they depend on the length of the paths, and no test holds them. One pattern in place of many exact paths is the way out, see
[rule-model.md](rule-model.md#writing-a-credential-blacklist).

## A path blacklist cannot follow an inode

**An existing second hard link to a denied file reads it out, on both platforms**, and it is written through that
link where the other name may be written. The deny covers a name, and the bytes are the same behind the other one. Why
this is accepted rather than closed is in [decisions.md](decisions.md).

> `AppArmorDenyEnforcementMatrixTest` and `SeatbeltDenyEnforcementMatrixTest`, row
> `a second hard link beside the region`

On Linux no allow warden emits carries AppArmor's link letter, for any access kinds a caller can
name. On macOS the payload **can** make a hard link. It cannot link onto a
name a deny covers, and it cannot link, clone or rename a read-denied file to a granted name, whether
the deny is an exact path or a filename pattern such as `**/.env`. A deny of `WRITE` alone leaves the
clone open: the payload may read that file, and the clone is a separate copy. Renaming the directory
of a file denied by its name alone succeeds, and the file stays denied at its new place.

> `grantsNoLinkPermissionForAnyAccessKindsTheCallerCanName` as profile text,
> `refusesHardLinkingOntoTheNameItDenies`,
> `readDeniedFileNeverYieldsItsBytesThroughTheNameThePayloadGivesIt`,
> `fileDeniedByItsNameAloneNeverYieldsItsBytesThroughNameThePatternDoesNotMatch`,
> `macOsLinkAndClonePreserveTheDeniedFilesAccessAtAnException`

## A pattern holds a file, only an exact path holds a place

A `WRITE` deny over a pattern keeps the program from changing a file it covers. What a process outside the
sandbox finds at a path is another question, and there a pattern leaves four things open:

- **Own content at a path where nothing was.** For `**/locked/inner/**` the payload makes `inner` and the file
  in a directory of another name and gives that directory the name `locked`, by a rename on macOS and by a
  symbolic link on both platforms. Under a rule whose directories may move the rename works on Linux as well.
  The path then reads as the payload's file. A free name inside an existing `locked` can be filled the same way
  where the pattern spells further directories, and on both platforms by a link where a `/**` rule covers that
  directory.
- **The directory above can be moved.** `mv app aside` takes `app/locked/inner/policy` along. The file stays
  covered at its new place, but its old path is empty, and after `mkdir app` the name `locked` is free there.
  A process that takes a missing file for a missing rule loses the rule.
- **Two places that the pattern covers can be swapped,** by moving the directories above them.
- **Under a rule whose directories may move, the file itself can be changed,** see
  [rule-model.md](rule-model.md#a-write-deny-whose-directories-may-move).

A deny over the exact path closes all four for that path, because it locks every directory above it. So name the
paths that a process outside the sandbox trusts exactly, and **as the machine resolves them,** with
`toRealPath()`. warden locks the path as it is written and as it resolves to its end, and nothing in between:

- **Two links behind each other in a tree that the payload may write,** `first -> second -> real`, with the deny
  over `first/locked/inner/policy`. No rule names `second`, so the payload turns it to a directory of its own, and
  the path then reads as the payload's file. The file at its resolved path stays as it was.
- **One link, on macOS.** The payload can remove it and put nothing in its place, so the path ends empty. On
  Linux the link stays.

**On macOS the payload can change how a held name is spelled,** `config` to `Config` or one Unicode form to the other,
for the denied path and for a directory above it, where the volume takes both for one name. A profile that refuses every
write operation on the name does not stop that rename. The content stays refused and the place cannot be moved away under
either spelling, in the next launch too. A process that lists the directory and compares names byte by byte no longer
finds the name it knows, so let it open the path instead. On a volume that tells the two apart the rename is refused, as
an embedding application measured.

> `payloadPutsItsOwnContentAtPathWhereTheNameOfTheDirectoryWasFree`,
> `payloadPutsItsOwnContentAtFreeNameInsideTheNamedDirectory`,
> `writeDeniedFileTakesNoWriteAfterRename`, `payloadSwapsTwoPlacesThatTheSamePatternCovers`,
> `hostNeverReadsWhatThePayloadWroteAtTheDeniedPath` for what stays closed,
> `exactPathBesidePatternWhoseDirectoriesMayMoveHoldsTheFileItsPlaceAndEveryDirectoryAbove`,
> `payloadReplacesTheSecondOfTwoLinksInFrontOfAnExactPathThatNamesTheFirst`,
> `linkInFrontOfAnExactPathIsNeverReplacedAndOnMacOsCanBeRemoved`,
> `payloadChangesTheSpellingTheHostListsAndNeitherTheContentNorThePlace`,
> `anotherSpellingIsAnotherNameAndTheRenameToItIsRefused`

## The directories above an exception

The payload cannot rename, remove, replace or create a directory above an exception, whatever else
the rules grant there. That has costs and leaves gaps:

- **On Linux it cannot change their mode or owner either.** Archive extraction and tools that restore
  directory modes can fail there.
- **A missing directory in the caller's content stays missing** until a process outside the session
  creates it, so `mkdir -p dist` fails there. Where `dist` exists, `rm -rf dist` empties it, leaves the
  directory and exits 1, so `rm -rf dist && mkdir -p dist` and a script under `set -e` stop.
- **On Linux a directory in a filesystem the launch creates already exists**, with mode 0755, in the
  private root, `/tmp` and `/dev/shm` alike. A plain `mkdir` reports that, and `git clone` into it
  finds it not empty. Where the sandbox root is spelled through a link, the directories of its resolved
  name exist too, with nothing of the caller's in them.
- **On Linux nothing can be created at or below a start directory that does not exist inside, if an
  exception lies below it.** The same holds for a `HOME` that does not exist inside, where the start
  directory does not either. The launch does not make such a directory, because bwrap would start the
  payload in it, empty. Bind it, or start the payload in a directory that exists inside.
- **On macOS `clonefile` of a directory above an exception is refused**, `cp -c` of a whole tree included.
- **An exception naming the directory above another exception never matches.** Where a file stands at
  that name it keeps its read. On Linux it cannot be written, removed or created again, on macOS it
  cannot be created again.
- **Another session is not bound by these locks.** One without the exception, before or during this
  one, can replace the directory or what stands at its name, and so can a process outside the sandbox.
  An exception names a path, not a file.
- **A `WRITE` exception over the name above the caller's own deny gives that name away.** The payload
  can put a symbolic link there, reads what a process outside the sandbox later writes through it, and
  chooses what such a process reads through it. It takes a name that is missing or not a directory, and
  one that is not also above an exception.
- **The bytes of an excepted file are not fixed.** Writing them follows the caller's own `WRITE` grant.

The launch reports a missing directory, the exceptions such a missing start directory costs, and an
exception whose path is above another one, one event a directory, sixteen at most and then the number
left out.

> `missingCallerDirectoryIsReportedWithoutRefusingTheGeneratedException`,
> `diagnosticsGroupExceptionsAndBoundTheNumberOfEvents`,
> `exceptionWhosePathIsTheDirectoryAboveAnotherExceptionIsReported`,
> `makesExceptionParentsInPrivateFilesystemsBeforeAnyCallerBind`,
> `startDirectoryAndHomeThatNothingBindsAreLeftMissingWithWhatLiesBelowThem`. At the kernel on both
> platforms: `ReadExceptionReplacementEnforcementTest`, `ExceptionAncestorEnforcementTest`,
> `ExceptionAncestorRegressionEnforcementTest`, `AncestorLockStrengthEnforcementTest`. At the kernel on
> Linux: `ExceptionAncestorNamespaceEnforcementTest`, `StartDirectoryEnforcementTest`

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

warden does not resolve the allow itself, because a grant that follows a link goes wherever the link points
at the launch, and a payload of an earlier session can have written a link inside its workspace. An
`ALLOW_EXCEPTION` through a link is refused for the same reason. An ordinary allow through one is taken and
opens nothing, so what a caller meets is a payload refused at a path the rule list seems to grant.

> `SeatbeltResolvedSpellingEnforcementTest`:
> `allowThroughLinkedDirectoryOpensNothingUntilAnAllowNamesTheResolvedDirectoryAndTheDenyHoldsBesideIt`,
> `allowThroughTheDataVolumePrefixOpensNothingUntilAnAllowNamesTheStrippedPathAndTheDenyHoldsBesideIt`,
> `refusesTheFileWhenTheDenyNamesItThroughTheDataVolumePrefix` for the deny half of the data volume. The six
> `linked root` rows of `SeatbeltDenyEnforcementMatrixTest` name the resolved workspace beside the linked one
> and hold every deny over it.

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

## Who can reach a brokered upstream

The session's proxy asks no client who it is, so a program outside every sandbox that reaches it and names the
sentinel gets the hook's answer. It does not see the credential, but it uses it. On macOS the proxy is a TCP port
on loopback, open to every program of every local user while the session lives, see
[What the sandbox does not hold](#what-the-sandbox-does-not-hold). On Linux it is a Unix socket in the
session's directory, which only its owner may enter, so it is open to the programs of the same user and to root.
The remedy is a placeholder the hook compares, see
[network-egress.md](network-egress.md#a-brokered-upstream).

> `anyClientThatReachesTheProxyGetsTheHooksAnswerWithoutTheKeyOfThePayload` on both transports. That another local
> user is kept out on Linux and not on macOS is held by no test.

**No real service has stood behind a brokered upstream yet.** The tests and the sample run against local stand-ins with
invented credentials. The login of a real provider, its renewal and its answers under load have not gone through a hook.

**A client that speaks HTTP/1.0 cannot tell a broken brokered answer from a whole one.** That version has no chunks,
so a body without a length ends with its connection, whether the hook finished it or failed.

> `clientOfTheOldVersionCannotTellaBrokenAnswer`

## Answers whose end reads like a break

An upstream that sends no length and no chunks marks the end by closing its connection. When that connection breaks in
the middle, by a clean close or by a reset, warden passes a whole answer on. A clean close cannot be told from the end,
and Jetty's client reads a reset as the end too. A client that speaks HTTP/1.0 gets no chunks, so it cannot tell a break
of any answer without a length.

> `answerThatEndsWithItsConnectionReadsWholeAfteraCleanCloseAndAfteraReset`,
> `clientOfTheOldVersionGetsTheBareBody`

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

## A bridged control plane holds a bounded number of callers at a time

On Linux a session's control plane reaches the payload over `SandboxLimits.controlPlaneConnections`
bridged connections, 4 by default and 50 at most, which are used again after each caller, so the
number of requests in a session is not limited. The number at a time is. The next caller waits for a
free connection up to `SandboxTimeouts.controlPlanePairingWait`, 10 seconds by default, and is closed
with no byte when none frees in that time.

A connection frees when the payload ends its side, not when the caller leaves. A caller that gives up
on a payload that stays silent keeps its connection taken until the payload answers or closes, or for
300 seconds, the bridge's idle timeout. Those 300 seconds count only once the payload listens. While it
does not, the connection stays taken until it does, without a limit. As many such callers as the session
has connections leave none for the next. The test holds the part up to the payload's answer. The 300
seconds and the payload that does not listen are held by no test and no measurement. A connection also
stays taken while its caller has not read the answer, because such a caller still holds threads and
descriptors of the host.

A payload can connect to the control socket itself. Such a connection counts against the same number, and
no timeout ends it. A payload that keeps as many of them silent as the session has connections leaves its
own control plane without a free one until it lets go or the session closes.

A caller that connects and sends nothing for longer than the payload keeps an idle connection open
gets the end of the stream and no byte: against a payload that closes idle connections after 2
seconds, a caller pausing 2.5 seconds before its request gets the end at 2.5 seconds. Once the
payload ends its sending side, the caller's direction stays open until the relay has read nothing
from the caller for 500 milliseconds, and `SandboxTimeouts.controlPlaneRelayDrain`, 5 seconds by
default, bounds the whole. One byte every 100 milliseconds for 3 seconds reaches the payload whole. A
byte sent after 1 second of silence does not.

Closing the session gives the exchanges still running up to `SandboxTimeouts.controlPlaneRelayDrain`,
to hand over what the payload sent before it ended. A caller too slow for the relay to hand it the
rest by then is cut with a reset, so it does not read a normal end after a part of the answer. Where
the relay had handed everything to the kernel, the caller reads the whole answer and the normal end,
also later. The relay's threads are daemon threads, so a host that exits after the close ends such an
exchange at once. Bytes the bridge had not passed out of the sandbox when it ended are lost, and no
test holds that part. See [network-egress.md](network-egress.md).

> `asManyCallersAsTheSessionIsGivenAreServedAtOnceAndTheNextOneWaitsAndGetsItsTurn`,
> `callersThatGaveUpOnSilentConnectionsOfThePayloadHoldNoMoreThanTheReservedShareUntilItLetsGo`,
> `callersThatHaveNotReadTheirAnswerKeepTheirConnectionFromTheNextUntilTheyHave`,
> `answersEverySequentialControlPlaneRequestPastItsBridgedConnections`,
> `keptAliveCallersHoldEveryBridgedConnectionOnlyUntilTheyClose`,
> `callersThatGaveUpKeepTheirBridgedConnectionsUntilTheSilentPayloadAnswers`,
> `callerThatPausesLongerThanThePayloadIdleBeforeItsFirstByteGetsNoByte`,
> `whatTheCallerSendsShortlyAfterThePayloadEndedItsSideReachesThePayload`,
> `whatTheCallerKeepsSendingAfterThePayloadEndedItsSideReachesThePayloadWhole`,
> `whatTheCallerSendsOneSecondAfterThePayloadEndedItsSideNeverReachesThePayload`,
> `lastAnswerThroughTheBridgeReachesaSlowCallerWholeWhenTheHostClosesAtOnce`,
> `callerCutAtTheDrainReadsaResetAndNotTheEndOfItsAnswer`,
> `answerHandedOverBeforeTheDrainArrivesWholeAndEndsNormallyForaCallerThatReadsAfterIt`,
> `callerThatStoppedReadingIsCutAtTheDrainAndTheCloseDoesNotWaitForIt`

## The list of primitives is not closed

A path-based policy cannot follow an inode, so the set of primitives a deny has to lock is discovered
rather than enumerated: more than one syscall acts on the container of a denied path rather than on
the path itself. The search builds every pattern one deny can carry from eleven segment shapes and six
leaves, up to three segments deep, and checks the locks against a model of rename alone, so a
primitive nobody has found passes it, and so does a shape outside that alphabet or depth.

> `locksEveryDirectoryWhoseRenameWouldCarryTheDeniedPathOutOfEveryClauseEmitted`

## Claims with no test behind them

Each one is a behaviour a reader could reasonably assume is held. None is.

- **That no process of a macOS session outlives its close.** One that execs or ends under
  warden's look can, see [above](#what-the-sandbox-does-not-hold) and
  [macos-session-ownership.md](macos-session-ownership.md#termination-and-recovery).
- **That the payload cannot make any hard link on Linux.** Three Linux runs refused hard links
  from a read-denied file and a granted neighbour, both in the workspace and in another granted
  directory on the same mount. Linking the denied file succeeded outside the sandbox, and creating a
  directory succeeded inside. The granted neighbour was not linked outside. These rows do not
  isolate AppArmor from bwrap, have no audit record, and do not cover a directory bound by its own
  mount.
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
