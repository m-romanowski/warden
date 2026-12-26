# Moving from 4.0.0 to 5.0.0

For a caller of 4.0.0. The steps come first, in the order that works, then what refuses a launch, what behaves
differently without saying so, what no longer compiles, and what is new.

## The steps, in order

1. **End every session and stop every program that uses warden on the machine.** On Linux the two releases cannot
   share one: they need different versions of the installed policy helper, so once one of them is installed the other
   refuses to launch.
2. **Raise the version of both modules and add ICU4J.** warden-api and warden-core need `com.ibm.icu:icu4j`, which
   4.0.0 did not. A release brings no dependency with it, so a build without it compiles and fails with a
   `NoClassDefFoundError` at the first network rule or request. The versions are in the
   [README](../README.md#get-it).
3. **Name the host tools.** `OsSandboxedProcessLauncher` takes a `LinuxHostTools` or a `MacOsHostTools` and searches no
   `PATH`. The [README](../README.md#a-first-launch) has both sets. They take the place of a resolver of your own too:
   programs and no wrapper scripts, and for a tool in a tree of your own its sha256.
4. **Give warden native access**, on both systems and for every kind of launch: start the JVM with
   `--enable-native-access=ALL-UNNAMED`, or with `--enable-native-access=dev.marcinromanowski.warden.core` where warden
   is on the module path.
5. **On Linux run the install step of 5.0.0 on every machine**, with the name of the user the JVM runs as. The
   [README](../README.md#set-up-a-linux-machine) says where to get the script.
6. **Go through the filesystem rules.** Turn every allow that stood ahead of a deny it overlaps into an exception,
   anchor credential denies on the file name, and on macOS grant `EXECUTE` on every program outside `/bin` and
   `/usr/bin`. See [below](#what-behaves-differently-without-a-refusal).
7. **Look at every network rule with a bare `*`.** It matched no host in 4.0.0 and matches every host now.
8. **Name the variables the payload needs** with `inheritEnvironment`. It no longer gets the environment of your JVM.
9. **Launch once on each system** and read the refusals against the next section.

## What refuses your launch, and what to do

A launch throws `SandboxEstablishmentException` or a subclass of it, as before. Two subclasses carry a `reason()` to
act on: `SandboxHostNotReadyException` when the machine has to be set up, and `SandboxRuleRejectedException` when the
request has to change. What is refused while a rule or a request is built never reaches `launch`, so a catch around the
launch does not see it.

**The machine and the JVM**

| refused | what to do |
| --- | --- |
| no native access, on Linux already in the constructor of the launcher | the flag of step 4. `--illegal-native-access=allow` alone does not do |
| Linux, `OTHER_CONTRACT`: the installed policy helper belongs to another release | run the install step of 5.0.0. If `installedContract()` is higher than `requiredContract()`, raise warden instead |
| Linux, `NOT_INSTALLED`, `INSTALLED_FOR_ANOTHER_USER`, `INSTALLATION_ALTERED`, `SUDO_GRANT_MISSING` | the install step, for the user the JVM runs as. Look at an altered part before you run it again |
| `HOST_TOOL_MISSING` | install the program, or name its real path |
| `HOST_TOOL_REFUSED`: the way to a program is open to others | what the message says about `path()`. A component that a group or everybody can write needs `chmod go-w`. That is what a tool in your own tree meets first on Ubuntu, where the usual umask of a user is 0002. Another owner, a network file system or a missing sha256 needs another place or the sha256 |
| `HOST_TOOL_CHANGED`: a program is not the one that was meant, its sha256 does not fit for example | install it again from its source. Do not take the new sha256 over, an earlier payload may have written the file |
| Linux, the JVM runs as root | run it as an ordinary user |
| Linux on another architecture than amd64 and arm64 | nothing helps, warden carries its loader for these two |
| macOS, the JVM was started with `-Djava.net.preferIPv4Stack=true` | leave it out for the launching JVM. The proxy has to hold its port on `::1` too |
| macOS, a tool that does not lie on the read-only system volume | name `/usr/bin/sandbox-exec` and `/usr/sbin/netstat` |
| `LinuxHostTools` on macOS or `MacOsHostTools` on Linux | give the set of the system you run on |

**The request**

| refused | what to do |
| --- | --- |
| a deny such as `<root>/**/.env`, where the rule is built | write `**/.env`, see [rule-model.md](rule-model.md#writing-a-credential-blacklist) |
| a rule path that starts neither with `/` nor with `**`, or that holds `.` or `..` as a segment, where the rule is built | write the absolute path without them |
| `PATH_UNRESOLVABLE`: a deny whose path warden cannot resolve, for a link loop, an unreadable directory or a link that leads to `/` | look at the path from outside the sandbox and put it right, or do not launch. **Never leave the deny out**: a payload of an earlier session may have made the link, and without the rule the file is open |
| Linux, `PATH_UNRESOLVABLE`: a sandbox root or a mount that does not exist | create it before the launch |
| a network rule with a port in the host, a URL, a path, white space, a `*` in the middle or a name under `.invalid`, where the rule is built, with `IllegalArgumentException` | a host, `*.suffix` or `*`, and the port in the rule's own field |
| an environment variable whose name ends in `_proxy`, `NO_PROXY` among them, and on macOS `DYLD_*` and `MallocStackLogging*`, at `build()`, with `IllegalArgumentException` | leave it out, warden sets the proxy variables itself |
| macOS, a deny that names `LOCK` alone | name another kind too, or leave the rule out there. 4.0.0 took it and enforced nothing |
| Linux, a mount whose path runs through a symbolic link | look where the link leads and declare the real path. Do not resolve it blindly, a payload may have written the link |
| Linux, a mount or a sandbox root inside or above `/bin`, `/usr/bin`, `/usr/lib`, `/usr/lib64`, `/lib`, `/lib64` or `/usr/share` | place it elsewhere, warden's own grants would cover it |
| a mount or a root that would hide one of warden's own paths, now `SandboxRuleRejectedException` where 4.0.0 threw `IllegalArgumentException` | place it elsewhere |
| Linux, an allow that names an encrypted home, `/home/*/.Private`, `/root/.Private` or `/home/.ecryptfs/*/.Private` | keep the file outside. An allow that reaches it only through a wildcard is taken and grants nothing there |

**The moment**

| refused | what to do |
| --- | --- |
| the thread that called `launch` was interrupted before the payload was handed over, `SandboxLaunchInterruptedException` | nothing, the flag is kept. 4.0.0 noticed an interrupt only while the policy helper ran and otherwise went on. A task that is cancelled closes what its own launch returned |
| the session does not fit into what warden keeps for its sessions, half of the JVM's descriptor limit and on macOS half of the thread limit too | close a session or lower the `SandboxLimits` the message names. Raise the host's limit before the JVM starts, warden reads it once |
| macOS, `SandboxControlPlanePortHeldException`: the port of the `controlPlaneHint` is in use | another port |
| macOS, `SandboxShuttingDownException`: the JVM is already ending | nothing |
| macOS, another launch holds the session root for longer than `SandboxTimeouts.sessionRootWait`, 60 s | try again |
| the system refuses the sandbox itself, bwrap on Linux or the check of the profile on macOS. 4.0.0 returned a process that ended with an error | the message holds the reason |

> Machine: `linuxLauncherIsRefusedAtConstructionUnlessNativeAccessIsEnabled`,
> `missingNativeAccessRefusesBeforePayloadExecAndReleasesTheSession`,
> `helperOfAnotherContractInRootsTreeIsNamedWithItsNumberWhereTheInstalledOnePasses`,
> `sessionStoreOfAnotherUserIsInstalledForThatUser`, `loadOfUserWithoutTheGrantIsRefusedBySudoItselfAndNamedTheMissingGrant`,
> `missingToolAndToolThatIsNotTrustedAndMissingHelperAndAlteredHelperEachHaveTheirReasonAndPath`,
> `directoryThatGroupCanWriteIsRefusedWithTheWayOutAndStickyOneWithoutChmod`, `launchingAsRootIsRefusedAtOnce`,
> `architectureWardenCarriesNoLoaderForRefusesTheLaunchNamingIt`,
> `refusesaRealLaunchWhoseJvmCannotOpenIpv6AtLoopbackAndHoldsIpv6LoopbackOtherwise`,
> `macOsToolOffTheReadOnlyRootStoreIsRefusedAndOnItPasses`, `linuxSetOnMacOsIsRefusedNamingTheSetToGive`,
> `macOsSetOnLinuxIsRefusedNamingTheSetToGive`

> Request: `refusesTheDenyEnforceableOnlyByFreezingEveryDirectoryBelowItsPrefix`,
> `refusesTheRuleWhoseTargetDoesNotStartAtTheRoot`, `refusesTheSegmentNoFilenameCanBe`, `refusesTheSymbolicLinkLoop`,
> `refusesTheSandboxRootNothingResolves`, `refusesTheDeclaredMountNothingResolves`, `refusesPatternOutsideTheOneGrammarNamingWhatItIs`,
> `refusesEveryPatternUnderTheReservedInvalidNameWhichTheProxyDecidesBeforeAnyRule`,
> `theCanonicalConstructorRefusesProxySettingNamingTheVariable`, `loaderVariableOfMacOsIsRefusedAtBuildOnMacOs`,
> `refusesTheDenyThisPlatformWouldCarryAsNothing`, `refusesTheDeclaredMountSpelledThroughLink`,
> `refusesTheDeclaredMountTheBootstrapWouldGrantOnItsOwn`, `refusesTheSandboxRootTheBootstrapWouldGrantOnItsOwn`,
> `refusesTheDeclaredMountThatWouldShadowItsOwnSetup`, `refusesTheAllowItsOwnBootstrapDenyWouldSubtractFrom`

> Moment: `anObservedInterruptBeforeHandoverRefusesAndKillsAnyPayloadAlreadyStarted`,
> `interruptWhileTheSessionsStartIsBlockedRefusesAtOnceKeepsTheFlagAndReleasesTheSessionOnceThatStartEnds`,
> `refusesaLaunchWhoseReservationPassesTheHalfKeptForSessions`,
> `k6SecondHintedLaunchOnaMarkedControlPlanePortIsRefusedNamingTheHolderAndaFreshPortLaunches`,
> `launchWhoseShutdownHookCannotBeAddedRefusesBeforeTheStartAsTheFlagDoes`,
> `launchThatOutwaitsItsRootWaitRefusesNamingTheRootLock`,
> `bwrapWhoseSetupFailsIsRefusedNamingItsExitOneWhileTheSameLaunchWithoutTheFailingBindRunsItsPayload`,
> `refusedProfileCheckReleasesTheSessionDirectory`

## What behaves differently without a refusal

Read this part even if everything compiles and launches.

### Rules

- **The order of filesystem rules decides nothing any more.** In 4.0.0 the first rule in the list won, on macOS for every
  rule and on Linux for an allow of one exact path ahead of a deny. Now a deny beats every allow it overlaps, wherever
  either stands. A list with `allow <dir>/.env.example` ahead of `deny **/.env*` opened that file and now closes it. Write
  `exceptFilesystem(RulePath.literal("<dir>/.env.example"), "template", AccessKind.READ)` in its place, one exact path
  for each. It names a file by its resolved path and never a directory, so it does not bring back an allow over a tree.
  An exception also locks the directories above its path, see
  [limits.md](limits.md#the-directories-above-an-exception). The order of **network** rules decides as before, the first
  match wins.
- **A bare `*` in a network rule matches every host.** In 4.0.0 it matched none. So `allowNetwork("*", ...)`, which
  opened nothing, opens every public host. `NetworkRule.denyAll` and `denyNetwork("*", ...)` now refuse an unlisted host
  without asking your `NetworkAskHandler`, which 4.0.0 asked.
- **On macOS a program needs an `EXECUTE` grant unless it lies in `/bin` or `/usr/bin`.** 4.0.0 let a payload run every
  program that no deny named. That is the payload itself, and every tool and script it starts from Homebrew, a home
  directory or the workspace. Linux asked for the grant before, outside these two and the library trees.
- **A deny now holds the directories its pattern names.** The payload cannot move or remove them, and on Linux it
  cannot make one either, because one `mv` took a covered file out of a rule of 4.0.0. A deny over `**/locked/inner/**` refuses
  `mkdir node_modules/x/locked` on Linux, and `git clone` of a tree that holds such a directory. A deny of `WRITE`
  alone can give the hold up, see [rule-model.md](rule-model.md#a-write-deny-whose-directories-may-move).
- **A `READ` deny refuses changes too.** On macOS a file it covers can no longer be deleted, moved or linked. On Linux a
  deny over one exact path refuses writing, appending, deleting and creating at that name. In 4.0.0 a payload with a write
  grant could do all of that. The details are in [limits.md](limits.md#a-read-deny-written-as-a-pattern-leaves-its-names-fillable).
- **A deny over a path that runs through a symbolic link also holds where the link leads.** In 4.0.0 it held nothing on
  macOS.
- **A `READ` allow over a tree also lists the directory of the tree**, and on macOS the directories above a grant can be
  passed without a rule of their own. Rules you added for that can go.

> `denyStillWinsRegardlessOfEmissionOrder`,
> `ordinaryAllowLosesToTheDenyItOverlapsWhicheverOrderTheTwoAreListedIn`, `theAnyHostPatternMatchesEveryHost`,
> `refusesRunningWhatNoRuleGrantsExecuteOnOutsideTheTreesTheBootstrapReads`,
> `directoryThePatternSpellsCannotBeMovedAwayFromItsDeny`,
> `unrelatedDirectoryOfThatNameStaysWhereItIsAndOnLinuxCannotBeMade`,
> `gitCloneBringsDirectoryOfThePinnedNameWhereItCanBeMade`, `addsTheUnlinkDenyForEveryShapeOfReadDeny`,
> `readDenyAlsoRefusesRenamingThePathOutOfItsOwnName`,
> `permitsCreatingTheDirectoryAtTheReadDeniedNameWhileStillRefusingTheFile`,
> `refusesTheFileWhenTheDenyNamesItThroughLinkedDirectory`,
> `seatbeltReadsTheRootOfEveryReadTreeAsDirectoryAloneAfterTheOrdinaryAllowsAndBeforeTheFirstDeny`,
> `appArmorListsTheRootOfEveryReadTreeWithTheListingModeAloneWhateverTheTreeCarries`,
> `everyShellEntersAndListsItsGrantedRootWithNoAncestorTheCallerWrote`

### The payload's environment

**A payload gets no more than sixteen variables of your JVM**, those of them that are set, then your own map, then
warden's own values. The sixteen names are `PATH`, `HOME`, `USER`, `LOGNAME`, `TERM`, `COLORTERM`, `TZ` and nine locale names. 4.0.0 passed the whole
environment on. What is missing is missing without a word: an API key, `JAVA_HOME`, `XDG_*`, `SSH_AUTH_SOCK`,
`SSL_CERT_FILE`, `SHELL` and `TMPDIR`. Name each one it needs with `inheritEnvironment`. See
[network-egress.md](network-egress.md#what-a-payloads-environment-holds).

warden now also sets the proxy variables in lower case and `ALL_PROXY`. So curl sends plain http through the proxy,
which it did not before, and ends with 0 on a refused host unless it runs with `-f`.

Three values of warden win over your map without a word. `NODE_USE_ENV_PROXY` is always 1. On Linux `NO_PROXY` and `no_proxy`
name the loopback addresses. On macOS `WARDEN_SOCKET_DIR` is the session's own directory.

> `payloadHoldsTheListedVariablesOfTheJvmThenTheCallersThenTheProxySetAndNothingElse`,
> `curlExitsZeroOnTheProxysRefusalUnlessRunWithFail`,
> `pointsEveryProxyVariableAtTheProxyAndKeepsLoopbackOffItOnLinux`

### The network

- **The proxy no longer connects to an address it finds to be this machine's, nor to one in the prefix of a global
  address the machine holds**, whatever the rules say. On a server with a public address its neighbours are out of reach.
  How it finds them, and what it does not see on macOS, is in
  [limits.md](limits.md#how-the-proxy-finds-this-machines-own-addresses).
- **A deny rule over an address also refuses a name that resolves to it.**
- **A session serves 256 connections at once.** The next 64 get 503, and any beyond them are closed
  unanswered. `SandboxLimits.withProxyConnections` changes it.
- **On Linux at most four callers reach the payload's control plane at once.** 4.0.0 had no limit. The fifth waits
  10 s and is closed without a byte. If your callers keep connections open, an event stream for example, raise
  `SandboxLimits.withControlPlaneConnections`, see
  [limits.md](limits.md#a-bridged-control-plane-holds-a-bounded-number-of-callers-at-a-time).
- **On macOS any program that listens on the control-plane port outside loopback ends the session.** 4.0.0 looked at the
  payload's own listeners alone.
- **A CONNECT without a port is refused with 400.** 4.0.0 took port 80.

> `refusesAnOnLinkNeighbourInsideaGlobalPrefixOfThisMachine`,
> `refusesConnectionToAnAddressAnAddressRuleDeniesWhateverNameResolvedToIt`,
> `refusesTheConnectionPastTheBoundAtOnceWhateverTheServedOnesHold`,
> `asManyCallersAsTheSessionIsGivenAreServedAtOnceAndTheNextOneWaitsAndGetsItsTurn`,
> `processOutsideTheSandboxHoldingThePortOnTheWildcardCostsThePayloadAndStaysRunning`,
> `refusesaConnectTargetWithNoReadablePortWith400NamingTheTargetAsSent`

### What a payload loses on macOS

- **All system services but the user lookup.** 4.0.0 allowed every Mach service and every IOKit client. Now the
  keychain, certificate checks through the system, the pasteboard and FSEvents are closed, and no setting opens them.
  Give a client that checks certificates through the system a bundle, with `SSL_CERT_FILE` for Go. What was measured
  with each language is in [macos-seatbelt.md](macos-seatbelt.md#what-a-payload-loses).
- **The terminal, unless you give it one.** In the default mode a payload has no terminal and cannot open `/dev/tty`,
  which 4.0.0 allowed. Use `TerminalMode.INHERIT` or an embedded terminal for a program that needs one. On both systems
  the default mode puts the payload into a session of its own, so Ctrl-C in your terminal no longer reaches it.
- **Character devices.** A rule can open no device but `/dev/null`, `/dev/zero`, `/dev/random` and `/dev/urandom`, and
  none but `/dev/null` for writing. The terminal you give a payload comes on top.

> `keychainServiceLookupIsRefusedUnderTheDecidedGrants`,
> `pasteboardCarriesNothingOutOfTheSessionUnderTheDecidedGrantsThatItCarriesUnderEveryService`,
> `goRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences`,
> `theLauncherWithoutAnyControllingTerminalStillRunsAndClosesThePayload`,
> `devicePermissionsCannotBeReintroducedByTheCallersBroadFilesystemGrant`

### What a payload loses on Linux

- **PTYs of its own.** A payload that makes one, such as `script`, `tmux`, `expect` or an agent that runs its tools in a
  terminal, fails unless the request has `.allowOwnPtyReadingUsersTerminals(true)` beside a `READ` and `WRITE` grant over
  `RulePath.tree("/dev")`. In 4.0.0 the grant was enough. The PTYs are private to the session. macOS refuses the option, and a payload could not use a PTY of its own on 4.0.0 either.

> `privatePtyAllocationFollowsThePublicOptionInBothAcceptedModes`

### Your side of a session

- **`close()` can throw where it returned before.** `SandboxEndUnconfirmedException`: processes may still run, `pids()`
  names those found. Call `close()` again. `SandboxCleanupIncompleteException`: the sandbox has ended and `resources()`
  names what could not be released. On macOS `destroyForcibly()` throws the first one too.
- **`close()` ends more.** On macOS it also ends the processes of the session that left its process tree, and a later
  launch ends those of a JVM that died. On Linux the end of the namespace is awaited, and `isAlive()` and `waitFor()`
  follow it.
- **On macOS `exitCode()` can stay empty after `waitFor` returned true**, when the session's monitor ended without
  reporting the status. Do not call `orElseThrow` on it.
- **Your diagnostics consumer is called more often and has to return.** There are many more lines, and on macOS `destroy()`
  and `destroyForcibly()` deliver them too, not only `launch()` and `close()`. As in 4.0.0, a consumer that never returns on a
  line of a close holds that close for good. New on macOS: the lines come one after the other, so a consumer call
  still running on an earlier line holds a call that has lines of its own for up to `SandboxTimeouts.diagnosticsStall`,
  10 s. So let the consumer hand each line on and return.
  See [macos-seatbelt.md](macos-seatbelt.md#how-the-diagnostics-lines-are-delivered).
- **The text of the diagnostics lines changed.** They are for people. A program that matched a line has to be checked.
- **An open session no longer keeps the JVM alive.** The proxy's threads are daemon threads. Wait for the process before
  `main` returns. On macOS a JVM that ends with an open session waits up to `SandboxTimeouts.shutdownWait`, 10 s, for its
  close.
- **On Linux `launch` returns once the payload may run**, after all mounts are made. It gives up when the setup does not
  appear or uses no processor time for `SandboxTimeouts.payloadStart`, 63 s, when it takes longer than
  `SandboxTimeouts.setupCeiling`, 26 minutes, and when starting the process itself takes 30 s, which no setting changes.
- **On macOS a `/usr/bin/perl` stands beside every session** and another one holds its ports until the next launch if the
  JVM dies. A leftover of that kind after a crash is meant.
- **On Linux a payload carries four AppArmor profiles**, `warden-denies-<id>` is the new one. A launcher that runs in a
  profile of its own needs its `signal` rule for that label too.

> `failureOfAnUnconfirmedCloseIsRememberedAndSurfacesAtTheFirstConfirmedClose`,
> `stopThatAlwaysFailsKeepsTheLaunchGuardAskingUntilTheReapConfirmsAndThenReportsTheStopAsaLine`,
> `closeWhoseServerStopThrowsWithTheEndConfirmedNamesTheProxyReleasesTheHoldsAndKeepsTheReservation`,
> `everyPidIsKeptWhileTheMessageNamesTheFirstSixteen`,
> `setsidMembersThatContinueEachOtherInaLoopAreGoneOnceCloseReturns`,
> `theSweepReapsTheSignatureMemberAfterItsOriginalJvmReleasesTheLease`,
> `initHeldPastTheOutersEndIsAliveUntilItsPidfdReadsAndTheCloseEndsIt`,
> `runningSessionHoldsNoThreadThatKeepsTheConsumersJvmAlive`,
> `k5JvmExitWhileaConsumerCloseSticksWaitsTheShutdownWaitAndTheNextSweepDeletesTheDeferredDirectory`,
> `loadsAndRemovesExactlyTheFourProfilesTheSessionIdNames`

## What no longer compiles, by type

Build the request with its builder and the timeouts from `SandboxTimeouts.defaults()` and its `with` methods, and most of
this table does not concern you.

| type | change |
| --- | --- |
| `OsSandboxedProcessLauncher` | the constructors without arguments, with `(Consumer)` and with `(Consumer, Function)` are gone. `(HostTools)` and `(HostTools, Consumer)` take their place |
| `SandboxLaunchRequest` | six new components: `inheritedEnvironmentVariables` after `environmentVariables`, `terminalMode`, `ownPtyReadingUsersTerminalsAllowed` and `embeddedTerminalStarter` after `logFile`, `brokeredUpstreams` after `networkAskHandler`, `limits` at the end. `toString()` no longer shows the values of environment variables |
| `SandboxTimeouts` | 21 components in place of 4. A timeout over 10 000 days and a `privilegedCommand` under 1 s are refused |
| `Decision` | a fourth value, `ALLOW_EXCEPTION`, so an exhaustive switch needs a branch. A network rule cannot carry it |
| `FilesystemRule` | a fifth component, `patternDirectories`. The constructor with four stays, a record pattern does not |
| `SandboxRuleRejectedException` | the constructor needs a `SandboxRuleRejectedReason`. A serialized one of 4.0.0 cannot be read |
| `RulePath` | `glob`, `literal` and `tree` refuse a pattern no platform can carry when they are called, not at the launch. Two paths are equal when their patterns read the same, so a doubled separator makes no difference |
| `NetworkRule` | keeps the host in one spelling: lower case, ASCII, no trailing dot, an IPv6 address in full and without brackets. A `NetworkAskRequest` from warden carries it the same way, one you build yourself keeps what you give |
| `NetworkAskHandler` | runs on a thread of its own, which is interrupted when the answer comes too late or the session closes |
| `SandboxedProcess` | `embeddedTerminalControl()` is new and has a default, so your own implementation compiles |

An unknown value of `SandboxHostNotReadyReason` and `SandboxRuleRejectedReason` means do not launch, a later release may
add one.

> `everyShapeThatNoMachineCanCarryIsRefusedForTheRuleItself`, `refusalWithoutReasonCannotBeMade`,
> `refusesThePatternWhereTheCallerWroteItRatherThanAtLaunch`,
> `keepsEveryPatternOfTheGrammarInTheSpellingRequestsAreReadInto`,
> `endsEveryTimedOutAskAtItsTimeoutCancellingTheFutureItsHandlerReturned`

## What is new

- **An exception to a deny**, `exceptFilesystem`, over one exact path. See
  [rule-model.md](rule-model.md#precedence-and-the-bounds-on-an-exception).
- **A write deny whose directories may move**, `FilesystemRule.lettingItsDirectoriesMove()`.
- **A service without its credential in the sandbox**, `brokeredUpstream`: the payload sends plain http to a name under
  `.invalid` and a hook of yours answers. See [network-egress.md](network-egress.md#a-brokered-upstream). The names
  under `.invalid` are reserved for that whether you use it or not: a request to one that nothing binds gets 403, without
  an ask and without a lookup. It is tested against local stand-ins with invented credentials, and
  [no real service has stood behind it yet](limits.md#who-can-reach-a-brokered-upstream).
- **Terminals.** `TerminalMode.INHERIT` hands your terminal on, on macOS only. `embeddedTerminal` starts the payload on a
  PTY of yours, on Linux from kernel 6.9, see [embedded-terminal-control.md](embedded-terminal-control.md).
  `allowOwnPtyReadingUsersTerminals(true)` gives a payload PTYs of its own, on Linux only, macOS refuses it in every mode.
- **Unix sockets inside the sandbox on macOS**, in the directory `WARDEN_SOCKET_DIR` names and nowhere else. See
  [macos-seatbelt.md](macos-seatbelt.md#session-unix-sockets).
- **`SandboxLimits`**: how many connections, threads and control-plane callers one session may hold.
- **Refusals a program can act on**: `reason()` on the two exceptions above, `path()` for the file at fault, and
  `targetPattern()` for the rule.
- **Long deny lists load faster on Linux.** Measured once on Ubuntu 26.04, a list of 214 denies went from 29 s to under
  three. Opening and closing a file costs about a third of a microsecond more, see
  [decisions.md](decisions.md#the-denies-compile-in-a-profile-of-their-own).
- **On macOS a payload reads neither the variables nor the arguments of your other processes**, the launching JVM among
  them. See [macos-seatbelt.md](macos-seatbelt.md#what-a-payload-learns-about-other-processes).
- **System V IPC and message queues of its own for each session on Linux.** 4.0.0 shared those of the host.

> `refusesAnUnboundInvalidHostOnTheForwardPathBeforeAnyDecisionAskOrLookup`,
> `refusesaTunnelToaBoundAndAnUnboundInvalidHostAndKeepsAnAllowedTunnel`,
> `refusesBeforeStartingProxyPreparingSessionLoadingProfileOrCallingAnyBackend`,
> `payloadReadsNoVariableOrArgumentOfAnyProcessOutsideItsSession`,
> `inheritKeepsItsRefusalReasonForEitherPtyOption`, `twoConcurrentPayloadsCannotMeetThroughAnIpcObject`

## Rare

Changes that few callers of 4.0.0 meet.

| where | what |
| --- | --- |
| macOS, a deny that ends in `/` | now refuses listing that directory. 4.0.0 matched nothing with it there, so guard a rule meant for Linux alone |
| Linux in a container or under a restricting profile | the launcher also needs the pidfd calls, a `/proc` of its own pid namespace and readable AppArmor profile state, and refuses without them |
| a host with an unusual network setup | the launch is refused when the proxy cannot read the interfaces, their prefix lengths or on Linux the loopback routes, even for a payload without network |
| macOS, the user's temporary directory | comes from `getconf DARWIN_USER_TEMP_DIR` and not from `java.io.tmpdir`. A wrong owner, mode or access list there refuses the launch |
| a network deny over an international name | also covers its compatibility spellings, an allow does not, see [deny-spellings.md](deny-spellings.md) |
| an IPv6 target that holds a private IPv4 address, by NAT64 or 6to4 for example | refused like the private address |
| a proxy client written by hand | `https://` works through CONNECT only, and a `Host` field that names another host than the target gets 400 |
| macOS, signals | a payload may signal every process of its own session, where 4.0.0 allowed it itself alone |
| macOS, a line break in a rule's reason | `SandboxRuleRejectedException` in place of `IllegalArgumentException`, and `targetPattern()` holds the reason |
| the same `AccessKind` twice in one rule | taken as one, where 4.0.0 threw |

> `selfTestsTheIpv6LoopbackWhenThisMachineListsItAndRefusesUnlessItAnswersLocalOnLinux`,
> `refusesIpv6AddressThatEmbedsPrivateOrLocalIpv4Address`, `refusesSchemeTheForwardPathCannotCarryBeforeAnyDecision`,
> `answersHostHeaderDisagreeingWithTheTargetWith400BeforeAnyDecision`,
> `sameSandboxSignalReachesThePayloadsChildAndSetsidGrandchildAndNothingOutsideItsSession`,
> `rejectsReasonContainingLineBreak`, `acceptsTheSameAccessKindNamedTwiceBecauseThatSaysNothingNew`, and the row
> `trailing separator` of both deny matrices

## Claims with no test behind them

The comparison with 4.0.0 rests on reading both versions. No test runs a caller of 4.0.0 against 5.0.0. That a payload
of 4.0.0 on macOS could bind no Unix socket follows from its profile, which denied every network operation but TCP on
two ports. That a bare `*` matched no host in 4.0.0 follows from its matcher, which compared it as a name.
