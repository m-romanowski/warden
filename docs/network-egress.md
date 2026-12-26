# Network egress

Egress leaves a sandbox through one local forward proxy and nothing else. The proxy decides per host
from the caller's own rule list, and a kernel boundary is what makes it the only route: bwrap's
`--unshare-net` on Linux, an SBPL profile pinning outbound traffic to the proxy's port on macOS, see
[linux-apparmor.md](linux-apparmor.md) and [macos-seatbelt.md](macos-seatbelt.md).

This is the most thinly held stack in the repository. Most of what this page says has no test, and
the last section says which.

## The proxy is the boundary, the environment variables are not

`HTTP_PROXY` and `HTTPS_PROXY` are a convention a subprocess can ignore, through a raw socket, a
`--noproxy` flag or a runtime that never reads them. What enforces is that no other route exists:
inside the network namespace only loopback exists, and the only way off it is the bridge into the
proxy. On Linux the variables point at the in-sandbox bridge port rather than at the proxy's own
host-side port. On macOS they name the proxy's loopback address, bracketed when the JVM prefers IPv6
and that address is `::1`.

**A direct TCP connection leaves the session by nothing but the proxy, on both kernels.** On Linux it also
reaches what the session itself serves on its own loopback. A child that ignores the
proxy variables gets a refused connection to another IPv4 or IPv6 loopback port and to an address of
this machine off loopback, while the proxy route answers it, and a listener on each address records
nothing. **Unix sockets are open on Linux**, which this mechanism does not hold there. Nothing limits a
child there to the Unix sockets its own session created.

> `refusesaDirectConnectionToAnotherLoopbackPortOrAnAddressOfThisMachineOffLoopback`,
> `reachesTheProxyOnIpv6LoopbackAndNoOtherIpv6LoopbackPort`,
> `isolatesNetworkEgressThroughTheFullBwrapAppArmorChain`

**Warden owns the proxy variables the child starts with.** Any name whose lower case ends in `_proxy`
steers some client, so a caller cannot pass one, the request refuses it when it is built, and every
inherited one is dropped in any case. Warden sets `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy`,
`ALL_PROXY` and `all_proxy` to its URL, both spellings because curl reads `http_proxy` only in lower
case, and `NODE_USE_ENV_PROXY=1`, without which Node's own http and fetch ignore all of them.
Of the JVM's other variables only the listed names reach the child, with the caller's own variables
on top, see [What a payload's environment holds](#what-a-payloads-environment-holds). A launch from a
JVM carrying `http_proxy`, `https_proxy`, `ALL_PROXY` and `NO_PROXY` hands the child warden's values,
and on macOS no `NO_PROXY`.

> `payloadHoldsTheListedVariablesOfTheJvmThenTheCallersThenTheProxySetAndNothingElse` in both
> `PayloadInheritanceEnforcementTest` and `SeatbeltPayloadInheritanceEnforcementTest`

**A client's own configuration can still steer that client direct, and the kernel refuses every such
attempt.** `CURL_HOME` naming a `.curlrc`, `WGETRC`, `NODE_OPTIONS=--no-use-env-proxy` and a command
that exports `NO_PROXY` itself each take one client off the proxy, and warden refuses none of them,
because no list of configuration files and options is complete. What holds is the cage: the direct
attempt each of them makes fails, and nothing reaches a host listener, while the
same client without its configuration reaches the proxy. This is held on both kernels for `CURL_HOME`,
`WGETRC` and a command that exports `NO_PROXY`, and for `NODE_OPTIONS` on macOS.
The Linux guest has no Node, so that case runs only where Node is installed.

> `refusesTheDirectAttemptOfaClientItsOwnConfigurationSteersOffTheProxy`,
> `leavesCurlSteeredByCurlHomeOnlyTheRouteTheKernelRefusesWhetherItNamesRemoteOrLoopback`,
> `leavesCurlAndWgetSteeredByTheirOwnConfigurationOnlyTheRouteTheKernelRefuses`

**A caller cannot pass `NO_PROXY` either.** The request refuses it in any case when it is built,
naming the variable, as it refuses every other `_proxy` name. On Linux warden sets `NO_PROXY` and
`no_proxy` to `localhost,127.0.0.1,::1`, because loopback inside the namespace is the child's own. On
macOS loopback is the host's, so warden sets no no-proxy name. A caller's entries are not merged on
Linux. A direct connection there cannot leave the namespace, so an entry could only ever turn a
connect failure into a launch refusal, and reading the entries the way each client matches them kept
meeting entry sets that reading got wrong: Unicode whitespace before `*`, `[*]`, `[0]`, curl reading
a port by its `atoi` prefix, requests reading an address the way `inet_aton` does, and a port large
enough to make the reading throw.

**On Linux each client measured sends every host but the loopback spellings to the proxy, and by
each loopback spelling it reaches what this table says**, for curl 8.18.0, wget 1.25.0, git 2.53.0,
urllib on Python 3.14.4 and requests 2.32.5:

| client   | `127.0.0.1`        | `[::1]`            | `localhost`        |
|----------|--------------------|--------------------|--------------------|
| curl     | the child's service | the child's service | the child's service |
| wget     | the child's service | the child's service | nothing            |
| git      | the child's service | the child's service | the child's service |
| urllib   | the child's service | the proxy          | nothing            |
| requests | the child's service | the child's service | nothing            |

urllib sends `[::1]` to the proxy. **wget, urllib and requests reach nothing by `localhost` there**,
and curl and git reach the service by that name. On macOS curl 8.7.1, wget 1.25.0, git 2.54.0
and urllib on Python 3.15.0 send `localhost` to the proxy, which refuses it as a loopback address
and writes a line naming it. requests is not installed in the macOS guest and is not measured there.

> `eachMeasuredClientReachesTheChildsOwnServiceOrTheProxyByEachLoopbackSpellingAsMeasured`,
> `everyMeasuredClientSendsTheLoopbackNamesToTheProxyWhichRefusesThem`,
> `pointsEveryProxyVariableAtTheProxyAndKeepsLoopbackOffItOnLinux`,
> `pointsEveryProxyVariableAtTheProxyAndSetsNoNoProxyNameOnMacOs`,
> `bracketsAnIpv6LoopbackInTheProxyUrl`,
> `dropsEveryInheritedProxySettingInAnyCase`,
> `letsTheCallersOwnVariableWinOverAnInheritedOne`,
> `givesTheChildExactlyWardensNoProxyWhateverItInheritsOrTheCallerPassesOnLinux`,
> `givesTheChildNoNoProxyWhateverItInheritsOrTheCallerPassesOnMacOs`,
> `theCanonicalConstructorRefusesProxySettingNamingTheVariable`,
> `refusesTheCallersNoProxyInAnyCaseWhenTheRequestIsBuiltNamingTheVariable`,
> `theLinuxLauncherReplacesTheInheritedEnvironmentRatherThanAddingToIt`,
> `pointsBothSpellingsOfTheProxyVariablesAtTheInSandboxBridge`,
> `pointsBothSpellingsOfTheProxyVariablesAtTheProxy`,
> `refusesTheCallersNoProxyAndGivesTheChildExactlyTheLoopbackNamesOnLinux`,
> `refusesTheCallersNoProxyAndGivesTheChildNoneOnMacOs`,
> `theLoopbackExceptionReachesTheChildsOwnServiceAndNoHostListener`

**What bites a caller:** curl reaches the proxy for `http` too, so a refused host answers 403 and curl
exits 0 unless it runs with `-f`. A script that reads a non-zero curl exit as "blocked" has to read
the status instead.

> `curlExitsZeroOnTheProxysRefusalUnlessRunWithFail`

A launch with no network rules is refused on each leg on its own. A request that follows the proxy
variables gets the proxy's 403 and leaves its `DENY` line. The same request with the proxy switched off,
aimed at a listener the test owns on a non-loopback address the test JVM reached first, fails to
connect, and the listener accepts nothing. On macOS the same holds over IPv6 loopback: the profile's
`localhost` allowance admits the proxy on `::1` and refuses another `::1` port. **The allowance names a
port, not an address, so the proxy holds its port on every loopback address present at launch**:
`(remote tcp "localhost:P")` admits every loopback address on port P, so a host listener on `[::1]:P` or
another lo0 alias would be reachable direct. The proxy picks a port free on its own loopback address,
the one its URL names, and on every other address of a loopback interface. It listens only on its own
address and binds P without listening on each other one, with `SO_REUSEADDR` and `SO_REUSEPORT` off, as
it does off loopback, so the listeners and threads a session holds do not grow with the aliases lo0
carries. A loopback address no socket can bind fails the launch with that address named. A host listener
at P on any held address, of either family and with either reuse option, then cannot bind, measured in
the macOS guest for `::1`, `fe80::1%lo0` and the addresses off loopback. A child aiming past the proxy
at P on a held loopback address meets a dropped SYN, not a refusal: its connect waits for its own
timeout, measured in the macOS guest as curl exiting 28 and a Java connect timing out. A client that
re-spells the proxy as `localhost` and tries `::1` first, one address at a time, therefore stalls for
its own connect timeout before it falls back to 127.0.0.1. A client that races the two families loses
about 0.2 seconds, which is not measured here. No payload is known to re-spell the proxy, whose URL is a
literal. The kernel test covers the addresses present when it runs, so a lo0 alias is covered only where
one was added before the launch. An alias added after the launch is not held.

**The same allowance admits every other local address of the machine at P, so the proxy also holds P
on each of them without listening.** `(remote tcp "localhost:P")` admits the machine's addresses off
loopback at P, measured in the macOS guest for en0's IPv4, a ULA and a link-local, where a child's
connection to a host listener there was accepted. A connection to the utun link-local address timed
out instead, so the guest shows neither that the profile admits it nor that it refuses it. Seatbelt
accepts only `*` or `localhost` as the host of that filter, so no profile can name loopback alone. The proxy
binds P on every address the JDK lists for every interface that is up, listening only on its own loopback
address and bound without listening elsewhere, so no socket of its own listens off loopback. **A launch is refused when the proxy cannot open and bind an IPv6
socket at `::1`**, with a reason naming `::1` and `java.net.preferIPv4Stack`, the usual cause. The
check asks the JVM, not the property: the JDK reads the property once, at its first network use, so
a JVM started with it `true` stays off IPv6 after the property is set `false` or cleared, lists no
IPv6 address and would hold P on none of them, and a JVM that already uses IPv6 keeps doing so after
the property is set `true`. A host listener at P on an
address off loopback then cannot bind, whatever its `SO_REUSEADDR` and `SO_REUSEPORT`, and the
child's attempt there fails. Binding the wildcard of each family instead lets a listener that reuses
the address bind and be reached, and listening on the wildcard would accept connections from off the
machine. **A port taken on any local address means trying another port**, and the launch is refused
only when no port is free on every address within twenty attempts, with the address last found
taken named. An address off loopback that no socket can bind at all is skipped, because no listener
can bind there either, and a loopback address the proxy cannot bind refuses the launch, as above. The held
loopback addresses stay bound until the proxy closes, after the payload's stop. A launch whose proxy cannot start serving, or cannot write its start line, releases every
port it held. **An address that appears after the launch is not held**: an alias, a renewed DHCP
address, a VPN interface, or a link-local address an interface replaces while the machine runs. A
lo0 alias added after the launch was measured: a listener bound there is reached. The release at
close is checked on the addresses still present then.
Whether the macOS application firewall shows a dialog for these bindings is unmeasured, because the
guest's firewall is off.

**The proxy also holds both wildcards at P on macOS, bound without listening and after every other
hold: `[::]:P` with `IPV6_V6ONLY` and `SO_REUSEADDR` on, and `0.0.0.0:P` with `SO_REUSEADDR` on, neither
with `SO_REUSEPORT`.** A held address drops the payload's SYN, and the specific holds alone left two ways
for a host process to answer that SYN itself and hold a TCP connection with the payload:
- a socket bound to `[::]:P`, or on a dual-stack socket to `::ffff:0.0.0.0:P`, with either reuse option,
  dials the payload's source port and the simultaneous open completes. The `[::]` case was measured
  from the sandboxed child in the macOS guest, the mapped one on the host.
- a socket that sets either reuse option and connects with no bind at all is handed P by the in-order
  allocator (`net.inet.tcp.randomize_ports` is 0), because with a reuse option the kernel checks only for
  an exact `[::]:P`, which no specific hold is. On the host it reached P after about 16,370 connects in
  under half a second, and the open completed.

Each option is there for a measured reason. Without `IPV6_V6ONLY` the `[::]` hold is dual-stack, and a
foreign dual-stack socket binds `::ffff:0.0.0.0:P` beside it with no option at all. Without
`SO_REUSEADDR` the second wildcard collides with the first and with the specific holds. With
`SO_REUSEPORT` any socket of the same uid that sets it shares the port.

**The wildcard holds are made through the foreign function API**, because the JDK has no
`IPV6_V6ONLY` option and opens every IPv6 socket dual-stack. The proxy calls `socket`, `setsockopt`,
`getsockopt`, `bind` and `close` itself and reads every option back, and a hold whose option reads back
otherwise refuses the launch. **So warden needs native access on macOS too**, checked before anything is
linked, and the proxy refuses to start without it, under `--illegal-native-access=allow` as well. A
wildcard already taken by another socket, bound or listening, means trying another port, as any taken
address does, so no launch runs with a foreign socket on its port. The two holds cost two descriptors
per launch, counted in the reservation before the proxy starts. Linux has no wildcard holds: the payload
has its own network namespace and reaches the proxy over a Unix socket, so no port P is shared.

**On Linux a host process of the launching uid can enter the payload's network namespace while a
session runs, and that is a residual.** The launching uid owns the payload's user namespace, so such a
process holds every capability in it and can join its user and network namespaces, through `nsenter
--target` or through a pidfd, and listen there where the payload connects. `nsenter` given the
namespace files under `/proc` as paths was refused with `EPERM` at the network namespace, while the
same command joined a namespace the system bwrap made. Why is not measured, and the route stays open
through the other two. A process that does so hands the payload a route that does not pass the proxy.
The payload cannot start this on its own. A host process of the same uid that cooperates with the
payload is outside the Linux threat model. No rule warden can write without root refuses it: AppArmor
skips a tracee's ptrace rules for an unconfined tracer, so a `deny ptrace (readby, tracedby)` in the
session's profiles refused a confined caller of the same uid and not an unconfined one. That is held by
no test. The root-level options, a root-owned network namespace, another owner uid or a BPF LSM
program, are not measured.

> `hostProcessOfTheLaunchingUidJoinsThePayloadsUserAndNetworkNamespacesThroughNsenterTarget`,
> `hostProcessOfTheLaunchingUidIsRefusedThePayloadsNetworkNamespaceThroughTheProcFilesThatJoinTheControlNamespace`,
> `hostProcessOfTheLaunchingUidJoinsThePayloadsUserAndNetworkNamespacesThroughaPidfd`, each with a
> namespace the row makes itself with the system bwrap as its live control

**What no hold stops:** a process that can write `/dev/bpf*` injects frames on lo0 and can answer the
payload's SYN from a user-space TCP. That takes root, or the `access_bpf` group that Wireshark's ChmodBPF
installs, and root can do the same with raw sockets or pf. Another uid can by XNU's code bind at most
what the same uid can. That is not measured.

> `holdsBothWildcardsBoundWithoutListeningBesideItsListenerItsCopyAndEveryOtherHold`,
> `refusesEveryForeignBindOnaWildcardAtItsPortWhileItHoldsIt`,
> `neverHandsItsPortToaSocketThatConnectsWithoutBinding`,
> `neverHandsTheProxysPortToaHostSocketThatDialsTheChildWithoutBinding`,
> `takesAnotherPortWhenaForeignSocketSitsOnaWildcardAtItFirst`,
> `leavesaPendingConnectToTheProxysHeldAddressUnansweredWhateverReuseTheSocketBesideItSets`,
> `setsIpv6OnlyAndReuseAddressOnAndReusePortOffReadingEachBackBeforeItBindsTheIpv6Wildcard`,
> `refusesToStartAndClosesTheSocketWhenAnOptionReadsBackOtherThanItWasSet`,
> `triesAnotherPortWhenaWildcardIsTakenAtTheFirstAndReleasesEverythingTheFirstAttemptHeld`,
> `readsBackEachOptionOffOnaNewSocketThenAsItWasSet`,
> `closesItsSocketSoTheWildcardItHeldBindsAgain`,
> `refusesToHoldTheWildcardsInaJvmThatGivesWardenNoNativeAccessBeforeAnythingIsLinked`

> `answersOnItsLoopbackAddressAndHoldsItsPortWithoutListeningOnEveryOtherAddress`,
> `namesTheAddressItCannotListenOnWhenTheGivenLoopbackCannotBeBound`,
> `theMacOsLauncherNamesTheLoopbackItWasGivenAndHoldsItsPortWithoutListeningOnEveryOther`,
> `listenerAtTheProxysPortOnAnyOtherLoopbackAddressReceivesNothingAndTheChildsAttemptThereDrops`,
> `holdsEveryOtherLoopbackAddressBoundWithoutListeningAndWithoutReuse`,
> `bindsNoListenerAtTheProxysPortOnAnyAddressWhileTheLaunchHoldsIt`,
> `receivesNothingAtTheProxysPortWhenTheHostConnectsToEveryAddressAfterTheStart`,
> `makesTheHoldTakeAnotherPortWhenItWasListeningAtThePortFirstAndReceivesNothing`,
> `receivesNothingAtTheProxysPortWhenaSandboxedChildConnectsToEveryAddress`,
> `meetsTheKernelsAnswerFromTheHostAtEveryAddressTheProxyHolds`,
> `meetsaDropFromaSandboxedChildAtEveryAddressTheProxyHolds`,
> `leavesTheChildsConnectToaHeldAddressUnansweredWhenaHostSocketDialsItsPort`,
> `listenerAtTheProxysPortOnAnyAddressOffLoopbackBindsNothingAndTheChildsAttemptThereFails`,
> `bindsThePortWithoutListeningOnEveryAddressOffLoopbackAndReleasesEachAtClose`,
> `triesAnotherPortWhenTheFirstIsTakenOnAnAddressOffLoopback`,
> `triesTwentyPortsAndNamesTheAddressLastTakenWhenNoneIsFreeEverywhere`,
> `releasesEveryBindingOfEveryAttemptWhenTheLastAddressOffLoopbackIsTakenOnEach`,
> `skipsAnAddressOffLoopbackThatNoSocketCanBindAtAll`,
> `refusesaLaunchWhoseJvmCannotOpenIpv6AtLoopbackAndHoldsIpv6LoopbackOtherwise`,
> `bindsNothingAndReleasesEveryPortWhenaCollaboratorItNeedsIsMissing`,
> `releasesEveryPortItHeldWhenItsServerCannotStartServing`,
> `releasesEveryPortItHeldWhenItsStartLineCannotBeWritten`

> `isolatesNetworkEgressThroughTheFullBwrapAppArmorChain`,
> `unsharesTheNetworkNamespaceThatLeavesTheProxyBridgeTheOnlyRouteOut`,
> `reachesTheProxyOnIpv6LoopbackAndNoOtherIpv6LoopbackPort`

## Two one-way bridges, bound by the host

Loopback TCP does not cross a network-namespace boundary, so on Linux both directions cross it over a
Unix domain socket bind-mounted into the sandbox. There are two because the directions are different
boundaries. Egress runs outward, through the proxy's one listener on Linux, its Unix socket. It has no
TCP listener there, because one on the host's loopback would let any host process send that session's
traffic and trigger its asks. The control plane runs inward, through a relay that accepts the caller's
own loopback TCP and pumps it to a socket exposing the payload's own port. One shared bridge would put
the caller's inbound traffic through the handlers that decide egress.

The host binds both sockets before the sandbox exists, and the sandbox reaches them through a
read-only mount, so it cannot unlink them. That it cannot replace one is unheld. A socket the sandbox
created on a writable mount could be swapped for a symbolic link that the unconfined side would then
follow.

Every program the bridge script runs, socat and sleep, is the file the embedder named by absolute
path in `LinuxHostTools`, or warden's copy of it when the embedder gave its sha256, bound read-only
after the caller's mounts at a fixed path the script names. Everything else the script calls is a
dash builtin, looked up through a PATH warden fixes. A payload PATH in the script would run a file the
payload wrote with the plumbing's rights, also in place of a builtin, because dash searches an entry
placed before `%builtin` ahead of its own `[` and `echo`. Nothing in the bridge script stops the
socats it backgrounds, because its exec replaces the shell that owns them: their lifetime is the pid
namespace, which the kernel tears down with its init.

On macOS there is no namespace and no bridge: the proxy's loopback port is reached directly, and the
control-plane port is watched by a guard, see [macos-seatbelt.md](macos-seatbelt.md).

> `theUnixSocketShapeListensOnNoTcpPortWhereTheLoopbackShapeDoes`,
> `theInSandboxBridgeCanReachTheProxySocketWardenBoundForIt`,
> `nothingInWardensOwnSessionTreeCanBeUnlinkedOrReplacedFromInside` for the unlinks alone, with no
> control, see [linux-apparmor.md](linux-apparmor.md),
> `namesSocatByAbsolutePathSoTheSandboxDoesNotResolveItFromPath`,
> `leavesNothingRunningWhenTheSessionAlsoBridgesItsControlPlane`

## What a payload's environment holds

On both systems a payload starts with the launching JVM's variables of the names a list holds, then
the caller's map, then warden's proxy variables, and a later one wins. On Linux bwrap sets `PWD`
last of all. The list is the sixteen names of
`SandboxLaunchRequest.DEFAULT_INHERITED_ENVIRONMENT_VARIABLES`: `PATH`, `HOME`, `USER`, `LOGNAME`,
`TERM`, `COLORTERM`, `TZ` and nine locale names, plus whatever
`SandboxLaunchRequestBuilder.inheritEnvironment` adds. Nothing
else of the JVM's environment reaches a process of the sandbox.

Why not the JVM's whole environment: an embedder's environment is where its secrets live. Cloud and
Kubernetes deployments load API keys, tokens and database URLs into it as the normal case, and a
payload given all of it holds every one. Why this form and not another:

- The default list cannot be replaced, only added to. A replaceable one loses `PATH` to the first
  caller who names one key, and an empty one drives callers to `environment(System.getenv())`.
- Names are exact, with no pattern. A pattern passes on the variable an operator adds next year.
- The request keeps names and no inherited value, so a value is in no request and no log of one,
  and its raw bytes and an empty value arrive. Names are public: a request's text shows every name.
- `TMPDIR` and `SHELL` are not inherited. The first names a host directory the sandbox may not hold,
  the second a shell it may not run.
- A name to inherit is refused when it is `PWD` or a proxy variable in any case. On macOS a name
  starting with `DYLD_` or `MallocStackLogging` is refused too, inherited or in the caller's map,
  because `sandbox-exec` runs before the profile holds: with SIP off it loads what a `DYLD_` name
  names, and `MallocStackLogging=full` with a directory makes it write its allocation log there. On
  Linux the same names pass. Other `Malloc*` names pass on macOS too, since no write was seen for them.
  `InheritedEnvironmentTest` and `SandboxLaunchRequestHostRefusalTest` hold the refusals. No test
  holds what `sandbox-exec` would load or write.
- The JVM's own `PWD` never arrives, since it can be stale or name the directory through one the
  rules deny. On Linux bwrap gives the payload the `PWD` of the directory it starts in. On macOS the
  payload has a `PWD` only when the caller's map names one, and then as given. warden does not find
  the start directory itself there, because outside the sandbox that can name an entry inside a tree
  the rules deny, which the payload's own `getcwd` cannot reach.

Names a caller usually adds: the CLI's own key, `JAVA_HOME` and the other toolchain homes, the
`XDG_*` homes, `TERMINFO` for a terminal whose `TERM` has no system entry, CA paths such as
`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` and `REQUESTS_CA_BUNDLE`, `SSH_AUTH_SOCK` when the payload
may use the agent, and on macOS `__CF_USER_TEXT_ENCODING`, without which CoreFoundation falls back
to MacRoman and cannot convert non-ASCII text where the JVM ran under UTF-8.

What bites:

- A caller whose rules grant its own temporary directory and who relied on the inherited `TMPDIR`
  gets mktemp, sort and cc refused on Linux, and mktemp, sort, node, Java and OpenCode on macOS.
  `inheritEnvironment("TMPDIR")` on the request's builder gives it back. Without it a Java payload
  on macOS falls to `/var/tmp`, refused unless a rule grants it. No test holds this cost.
- `NO_PROXY` is never inherited and a caller cannot pass it. On Linux warden sets `NO_PROXY` and
  `no_proxy` to `localhost,127.0.0.1,::1`, so a client that honours them reaches its own loopback
  server directly. On macOS the profile pins outbound traffic to the proxy, so such a request reaches
  nothing else either way.
- An absent variable is absent without a word, whether nobody named it or the JVM lacks it.
- `environment(System.getenv())` passes the JVM's variables through the caller's map, so their
  values are in the request. A blank value refuses the build, and on Linux the session's shell drops
  a name no shell can hold.
- A heap dump and an `hs_err` file of the JVM land in its working directory by default, a flight
  recording where it is told, and a core file where `core_pattern` on Linux or `kern.corefile` on
  macOS says. A running recording also keeps its chunks in a repository under `java.io.tmpdir`
  until the JVM exits. Each holds the JVM's environment or parts of it. Keep them out of every
  directory a payload may read.
- The JVM's hsperfdata file under its temporary directory holds its command line and properties. A
  caller that names `TMPDIR` and grants that directory hands the payload that file, so run the
  launcher with `-XX:-UsePerfData` there.

> `payloadHoldsTheListedVariablesOfTheJvmThenTheCallersThenTheProxySetAndNothingElse` in both
> `PayloadInheritanceEnforcementTest` and `SeatbeltPayloadInheritanceEnforcementTest`. Linux also:
> `noProcessOfTheSessionAndNoMemfdHoldsValueOfTheJvmOutsideTheListBeforeThePayloadAndWhileItRuns`,
> `processTheLauncherStartsIsHandedNoVariableOfTheJvmOutsideTheList`,
> `payloadThatMayReadProcNamesNoProcessOfTheEmbeddingJvm`,
> `libraryTheJvmsOwnLoaderVariablesNameLoadsNowhereInTheSession` and
> `jvmsPwdReachesNeitherBwrapNorThePayload`.
> `InheritedEnvironmentTest` for what a request refuses, `SandboxLaunchRequestEnvironmentTest` for
> its text. On macOS the row named first also holds that the JVM's `PWD` never arrives and that
> no `PWD` arrives when the caller names none and a working directory is set. Nothing holds a
> macOS caller's `PWD` arriving as given, the macOS `PWD` with no working directory, the `TMPDIR`
> cost, `NO_PROXY`, `__CF_USER_TEXT_ENCODING`, hsperfdata or the files the JVM writes.

## The payload's environment on Linux

warden's own Linux processes run with an environment built from nothing, because the JVM's and the
caller's would reach the outer bwrap, which runs on the host, and every plumbing process, so a
library those variables name would run there. Only `PWD` and `HOME` pass, untouched, and only as the
payload's environment holds them. The JVM's own `PWD` is not inherited, so `PWD` comes only from the
caller's map, and bwrap gives the payload that spelling of its working directory when it names that
directory.

The launcher therefore starts a static program with no libc, `tools/start`, with the environment the
payload is meant to get. It seals that environment in a memfd, replaces itself by the session's bwrap,
and the bridge's last exec, the loader at `payload-shell`, hands it to the payload. Why this and not
the alternatives:

- A process started by the JDK is the only place that has the JVM's view of the variables it passes
  on, removed and changed ones included, in raw bytes. A read of `/proc/self/environ` has the bytes
  the JVM started with, and `System.getenv` has decoded ones.
- A parse in dash runs into dash's own limits and lookups.
- A memfd needs no thread, no time limit and no process that has to be alive to read it, and it is
  sealed, so nothing can change it on the way.
- No libc, because its start-up acts on the environment it must not act on.
- socat, the reconnect loops and sleep start with the descriptor closed, so none of them holds the
  payload's environment. Before the payload runs, the outer and the init bwrap hold it, since they
  pass it on, and so do the bridge and each fork of the bridge until its `3<&-` applies. Once the
  payload runs, no process of the session holds it.

What bites:

- The program ships for amd64 and arm64. A launch compares it with bwrap's own ELF class, byte order
  and machine, because a kernel that cannot run it would let the JDK run it as a shell script on the host.
- A hard file size limit below the environment refuses the launch, naming it, since the limit applies
  to a memfd. A soft one is raised for the write and put back.
- The session's dash copy drops a name of the caller's map no shell can hold.
- A refusal by the program itself is always told in the launch's message, since it comes before
  bwrap exists. A refusal by the loader is in the launch's log file.
- The launcher hands its diagnostics lines, the started report among them, to the caller's consumer
  on the launching thread before it lets the payload go. A slow consumer delays the payload's start
  by its own time, and a consumer that waits for a sign of the payload never returns.
  `launchOfCapturedLiveInitDropsTheLaunchersReaderOnceCapturedAndLetsItsGateGoAfterTheStartedReportWritingNothingToItsInput`
  holds the order.

> `everyPlumbingProcessHoldsOnlyTheFixedEnvironmentAndTheBridgeScriptNoValue`,
> `callerNamesNoShellTakesAsVariablesRefuseNoLaunchAndReachNoPayload`,
> `commandsPlantedBeforeBuiltinsOnTheCallersPathRunOnlyInThePayload`,
> `valuesOfTheJvmAndOfTheCallerRestInNoFileNoCommandLineNoLogAndNoDiagnosticsLineWhileTheLoaderWaitsAndWhileThePayloadRuns`,
> `oneBridgeHoldsTheEnvironmentsDescriptorBeforeThePayloadBesideAtMostBwrapAndItsForksNeverSocatOrSleepAndNoProcessOnceItRuns`,
> `hardFileSizeLimitBelowTheEnvironmentRefusesTheLaunchNamingIt`,
> `payloadGetsTheDirectoryAndPwdBwrapPicksForTheCallersSpellingOfTheWorkingDirectory`,
> `launcherKilledWhileItsStartIsHeldRunsNoPayloadAndItsSandboxEnds`,
> `bwrapOfAnotherMachineIsRefusedBeforeAnyProcessStarts`,
> `PayloadLoaderBinaryTest` and `PayloadLoaderTest` for the program alone

## The relay pairs each caller with one bridged connection

The bridge runs `SandboxLimits.controlPlaneConnections` socat loops, 4 by default and 1 to 50, so the
session serves that many callers at once. Each connects to the relay's Unix socket, then to the payload's
port, retrying every 0.2 seconds until the payload listens, and connects again 0.2 seconds after its
connection ends, so the number of requests in a session is not limited. Each socat runs with `-t` at
the proxy's 300-second idle timeout, so a caller's half close reaches the payload and an answer that
comes after it still reaches the caller. A caller that closes is passed on as a half close too, so
its connection stays taken until the payload answers or closes, or those 300 seconds pass. They count
only once the payload listens. While it does not, the connection stays taken until it does.

The relay's pairing thread takes the waiting callers in the order their own threads queue them, which
for callers that arrive together need not be the order they connected in, and hands each the next
bridged connection that has not reached its end. It reads one byte ahead without waiting and discards
a connection already at its end, which is the one the payload closed while it sat idle. A byte read
ahead goes to the caller first. The search for a caller stops when its
`SandboxTimeouts.controlPlanePairingWait` passes, and the caller is closed with no byte. The payload
can open the relay's socket itself, so without that bound, connections it opens and closes would keep
the thread searching after the caller left. One diagnostics line per caller gives the least number of
connections discarded for it. It is written on that caller's own thread after its sockets are closed,
so a slow diagnostics consumer holds up no other caller. A failure on the pairing thread ends the
caller at hand and no other.

The relay itself holds the number. The pairing thread takes one of `SandboxLimits.controlPlaneConnections`
permits for a caller before it looks for a bridged connection, within that caller's own wait. The permit
goes with the connection and comes back once, when the payload has ended its side and the relay has handed
the caller what came before, or when the exchange ends early or fails. In the second case the relay closes
the bridged connection first, so no caller is paired past the number even for a moment. A connection the payload opens on the control socket itself counts like one of
the bridge. A payload that keeps such connections silent holds at most that many exchanges in the host,
however many callers give up on it, and serves no other caller until it lets one go.

When the payload's side ends, the relay passes the end to the caller at once. The caller's direction
stays open until the caller ends it, the relay has read nothing from it for 500 milliseconds or
`SandboxTimeouts.controlPlaneRelayDrain` passes. Then the relay half closes the bridged connection, which
is what the bridge's loop waits for before it connects again. The relay's permit does not wait for it and
is free at the payload's end. A caller whose first byte comes later than the payload keeps an idle connection open gets the
end of the stream and no byte. Pairing such a caller again was measured: it answers the late caller,
and it holds a caller of a payload that closes every connection at once until the pairing wait
passes, against 0.2 seconds without it, so the relay pairs each caller once.

A bridged connection waits for its caller in the queue of the relay's Unix listener. That queue holds 50
connections, and the most a consumer may ask for is the same constant, so when a session starts every
connection can wait there. A loop past the queue would block in its connect and hold no connection to the
payload. Later that can happen at 50 too: a connection whose loop has ended stays in the queue until a
caller comes, and the next caller discards all of those at once. The payload meets all its connections as
soon as it listens, open and idle, so a short accept queue delays the last of them and a worker for each
connection is taken before any caller. Each connection costs the
JVM two threads and two descriptors, the caller's socket and the bridged one, so at 50 the relay's
connections take 100 threads, against the 256 `SandboxLimits.proxyThreads` allows. Inside the sandbox
each costs two processes, the loop's shell and its socat or sleep, so 100 at 50. Warden sets no process
limit in the sandbox, so these count against the user's own, and a loop whose fork that limit refuses does
not come back in that session. Each is one line of the bridge script, which
the sandbox reads from a file, so no argument list grows with the setting.

> `answersEverySequentialControlPlaneRequestPastItsBridgedConnections`,
> `asManyCallersAsTheSessionIsGivenAreServedAtOnceAndTheNextOneWaitsAndGetsItsTurn`,
> `callersThatGaveUpOnSilentConnectionsOfThePayloadHoldNoMoreThanTheReservedShare`,
> `callersThatGaveUpOnSilentConnectionsOfThePayloadHoldNoMoreThanTheReservedShareUntilItLetsGo`,
> `servesItsNumberOfCallersAgainOnceThePayloadLetsGoOfItsSilentConnections`,
> `exchangesThatEndedGaveTheirConnectionBackOnce`,
> `callersThatKeepTheirSocketAfterThePayloadsEndTakeNoConnectionFromTheNext`,
> `callerWhoseWaitPassedBeforeAnyBridgedConnectionCameKeepsNone`,
> `callerWhoseWaitPassedWhileEveryConnectionWasTakenKeepsNone`,
> `callersWhoseStreamsFailGiveTheirConnectionBack`,
> `nextCallerIsServedOnlyOnceaFailedExchangeHasClosedItsBridgedConnection`,
> `callersThatHaveNotReadTheirAnswerKeepTheirConnectionFromTheNextUntilTheyHave`,
> `callerWhoseWaitEndsJustAfterItWasPairedKeepsThatConnectionAndTheNextOneWaitsForIt`,
> `callersWhoseThreadDoesNotStartTakeNoConnection`,
> `callersInterruptedAroundTheMomentOfTheirPairingKeepNoConnection`,
> `closeWhileCallersWaitForaConnectionLeavesNoThreadBehind`,
> `runsOneReconnectLoopForEveryControlPlaneConnectionItIsGivenAndNoneWithoutaControlPlane`,
> `theMostBridgedConnectionsLaunchMayAskForWaitInTheRelaysQueueBeforeAnyCallerArrives`,
> `everyCallerServedAtOnceHoldsTheThreadsAndDescriptorsLaunchReservesForIt`,
> `refusesaNumberOfControlPlaneConnectionsOutsideItsRangeNamingIt`,
> `everyBridgedConnectionHoldsAnOpenPayloadConnectionBeforeAnyCallerArrives`,
> `bridgedConnectionsThePayloadClosedWhileIdleAreDiscardedAndEverySequentialRequestIsAnswered`,
> `shortSequentialRequestsAgainstaPayloadThatClosesIdleConnectionsAreAllAnswered`,
> `keptAliveCallersHoldEveryBridgedConnectionOnlyUntilTheyClose`,
> `keptAliveCallerHoldsItsBridgedConnectionOnlyUntilThePayloadClosesItIdle`,
> `callerThatHalfClosesAfterItsRequestGetsAnAnswerThatComesLaterThanSocatsDefaultLinger`,
> `callersReadingToTheEndOfTheStreamGetTheEndAsSoonAsThePayloadCloses`,
> `callersThatGaveUpKeepTheirBridgedConnectionsUntilTheSilentPayloadAnswers`,
> `whatTheCallerSendsShortlyAfterThePayloadEndedItsSideReachesThePayload`,
> `whatTheCallerKeepsSendingAfterThePayloadEndedItsSideReachesThePayloadWhole`,
> `callerThatNeverStopsSendingHoldsItsBridgedConnectionNoLongerThanTheDrain`,
> `whatTheCallerSendsOneSecondAfterThePayloadEndedItsSideNeverReachesThePayload`,
> `payloadReachesTheControlSocketDirectly`,
> `sessionWithAnExceptionInThePrivateTmpAnswersItsCallersAndKeepsTheDirectoryAboveTheExceptionLocked`,
> `payloadThatOpensAndClosesTheControlSocketWithoutEndHoldsTheRelayNoLongerThanTheCaller`,
> `oneLineCountsEveryBridgedConnectionDiscardedForaCaller`,
> `consumerThatStallsOnaDiscardLineDelaysNoOtherCaller`,
> `unexpectedFailureFailsOnlyTheCallerAtHandAndTheNextOneIsPaired`,
> `callerThatPausesLongerThanThePayloadIdleBeforeItsFirstByteGetsNoByte`,
> `callersOfaPayloadThatClosesEveryConnectionAtOnceGetTheEndWithNoByteBeforeThePairingWait`,
> `payloadThatSpeaksFirstGreetsEveryCallerThatWaitsForTheGreeting`,
> `callerNoBridgedConnectionTakesIsClosedWithNoByteOnceThePairingWaitPassesAndIsReported`

## The decision path

One path answers both CONNECT and plain HTTP, so there are not two decisions to keep aligned. The
first rule whose host and port match decides. An unmatched host resolves to `ASK` rather than `DENY`,
because a proxy, unlike a syscall, can wait for an operator. With no ask handler, a handler that
fails, or an ask that times out, the answer is `DENY`, never `ALLOW`. A denial answers 403 rather than
407, because a client reads 407 as "retry with credentials" rather than "blocked by policy".

**The ask handler gets the host in its canonical spelling**, the one the decision was made on: a name
lower case, in its ASCII form and with no root dot, and an IPv6 address unbracketed and in full.

> `asksItsHandlerInTheCanonicalSpellingOfTheHost`

**An ask runs on a virtual thread of its own, never on a server thread.** A handler that blocks would
otherwise hold a server thread past the ask timeout, and enough blocked asks would leave an allowed
request unanswered. So the ask times out to `DENY` on time and the server keeps answering. **When a
decision ends, by its answer, its timeout or the close, the handler still inside its ask is
interrupted**, so a handler that blocks and answers the interrupt ends at the ask timeout, not at
close.

> `interruptsaHandlerThatBlocksInsideItsAskAtTheAskTimeoutNotAtClose`,
> `refusesDeniedPlainRequestWith403`, `refusesDeniedTunnelWith403`,
> `answersAnAllowedRequestWithinTheAskTimeoutWhileBlockingHandlersHoldTheirAsks`

**A lookup runs on a virtual thread of its own, never on a server thread, on either path.** A
lookup on a server thread would hold it as long as the resolver takes, so enough slow lookups of
allowed names would leave another allowed request unanswered. The tunnel's connect step is overridden for
it, so a tunnel is looked up through the same resolver as a forward request. The ask is answered
before any lookup, so an ask that is denied or times out looks nothing up, and the ask timeout
bounds the request whatever the resolver does. An allowed name is looked up once per request, and a
name that does not resolve gets 502 alike with or without an address rule.

> `answersAnAllowedRequestWhileOtherAllowedRequestsHoldSlowLookups`,
> `timesAnUnansweredAskOutOnTimeWithoutLookingItsHostUp`,
> `asksBeforeAnyLookupAndLooksNothingUpForaDeniedAsk`,
> `looksAnAllowedNameUpOncePerRequestWhileAnAddressRuleIsInForce`,
> `answersaNameThatDoesNotResolveAlikeWithOrWithoutAnAddressRule`

**A rule's host pattern has one grammar**: a host a request can name, `*.` and a name suffix for every
name strictly below it, or `*` for every host, with an optional port beside it. A hostname has no
directory boundary, so the filesystem glob language would add nothing a real allowlist entry needs.
**The rule keeps the pattern in the spelling a request is read into**, so the two meet in one
spelling: a name in its ASCII form, so a deny on `bücher.example` refuses the `xn--bcher-kva.example`
every client sends, and an address in its canonical form. A suffix is a name suffix, matched on
labels and never read as an address, so `*.1.2` covers `foo.1.2` and not `foo.1.0.0.2`, and it
covers no address literal, for a deny as for an allow, so a deny on `*.0.2` leaves `1.0.0.2` to the
rules behind it. **Anything else is refused when the rule is built, naming what it is**: a
port, a URL, a path, whitespace, a wildcard anywhere but a leading `*.`, or a host no request can
name, such as `*.`, `example..com` or a Punycode label that decodes to nothing, `xn--9.example`. A
rule the grammar accepts never fails a later decision. So `example.com:443`, `http://example.com`,
`.example.com` and `**`, each of which would match no request, are refused.

> `theAnyHostPatternMatchesEveryHost`, `theSubdomainPatternMatchesBelowItsSuffix`,
> `theSubdomainPatternMatchesNeitherApexNorSuffixImpostor`, `anExactPatternMatchesOnlyItself`,
> `matchingIgnoresCase`, `refusesPatternOutsideTheOneGrammarNamingWhatItIs`,
> `keepsEveryPatternOfTheGrammarInTheSpellingRequestsAreReadInto`,
> `leavesTheRulesBehindRuleThatMatchesNothingInForce`,
> `appliesSuffixDenyToNamesBelowItOnBothPathsWhateverItsLabelsLookLike`,
> `suffixRuleCoversTheNamesBelowItsLabels`, `denyRefusesNoSpellingOfAnotherName`,
> `suffixDenyLeavesEveryAddressLiteralToTheOtherRules`,
> `leavesEveryAddressLiteralBelowaSuffixDenyToTheOtherRulesOnBothPaths`,
> `decidesEveryRequestBehindaDenyTheGrammarAccepts`,
> `refusesTheAsciiSpellingClientsSendForDeniedInternationalisedHostThroughRealLaunch`

**A name is read as UTS 46 non-transitional processing spells it**, through ICU4J's implementation,
for a rule and a request alike. That is the spelling Node, curl, wget, git and Bun sent for every
name measured, a capital dotted I, a capital final sigma, fullwidth letters, a soft hyphen, the
ideographic full stop, ZWJ and ZWNJ among them, and the one Node's URL parser gives for the Hangul
and Khmer fillers. The JDK's `java.net.IDN` implements IDNA 2003, which spells `faß` as `fass`, and
a hand-written case mapping read `İ` as `i`, so a deny on `İstanbul.example` missed the
`xn--istanbul-o0e.example` every client sent. A host spelled in fullwidth digits is read as the
address it spells.

> `spellsaHostAsUts46NonTransitionalProcessingDoes`, `tellsAddressLiteralFromName`,
> `denyRefusesTheSpellingEachMeasuredClientSendsForItsName`

**Decided: an allow matches only the name it spells, and a deny covers every spelling a client may
send for that name.** Clients disagree on the deviation characters ß, ς, ZWJ and ZWNJ. Python's urllib,
3.14.4 and 3.15.0, sends `CONNECT fass.example`, the transitional spelling, for an `https` URL on
`faß.example`, and sends no request at all for an `http` URL whose host is outside ASCII. Python
requests lowercases each label on its own, so it sends `xn--pxavbm.example`, with a final ς, for
`ΟΔΟΣ.example`, where every other client sends `xn--pxavbq.example`. Python's standard library codec
`encodings.idna` spells a name by IDNA 2003, which maps U+1806 to nothing and reads five CJK
compatibility ideographs, U+2F868, U+2F874, U+2F91F, U+2F95F and U+2F9BF, by their Unicode 3.2
decomposition, which Unicode later changed. urllib itself, on Python 3.9.6, 3.14.4 and 3.15.0, raises
before sending anything through a proxy for `a᠆b` and for a U+2F868 label, so no client measured
sends those spellings, and the deny covers them because a child can produce them with the codec.
Widening an allow would grant a second registrable name the operator never wrote, and a deny that
missed one spelling would let that client past it.

**A deny compares one folded key per label.** The rule's name and the name a request carries are each
read label by label into its UTS 46 nontransitional form and folded: ß to `ss`, ς to σ, ZWJ, ZWNJ and
U+1806 dropped, and the Unicode 3.2 form of each of the five ideographs to its current form. A deny
refuses when every label's key equals the request's, so every way of typing the name, mixed forms
included, meets the same key. An allow is unchanged and matches only the name it spells. ICU4J 79.1
still carries the deprecated IDNA 2003 conversion the ideograph table is read from.

**The key makes a deny wider than its name**, in these classes and no other: ß and `ss`, ς and σ
anywhere in a label, a name with and without ZWJ or ZWNJ, a name with and without U+1806, so a deny
on `a᠆b.example` refuses `ab.example`, and each of the five ideographs' current and Unicode 3.2 forms.
Over every name `a?b.example` and `?.example` built from one code point, 338,765 names that make a
rule, the key joins more than one name in 15 cases, all in these classes. **A deny compares every label
of the name**, so `a.b.example` leaves `a.c.example`. 500 mixed names, each with the
spelling Python's IDNA 2003 codec gives it, are committed rows, and a deny on each refuses that
spelling.

> `denyOnaNameWithaDeviationCharacterRefusesItsTransitionalAndFinalSigmaSpellings`,
> `allowGrantsOnlyTheNameItSpells`, `denyRefusesNoSpellingOfAnotherName`,
> `denyRefusesTheSpellingEachMeasuredClientSendsForItsName`,
> `denyRefusesTheIdna2003SpellingOfEveryWayItsNameIsTyped`,
> `denyRefusesTheIdna2003SpellingOfEveryMixedNameaSweepOfPythonsCodecProduced`,
> `denyAlsoRefusesTheNamesItsFoldedKeyJoins`,
> `theFoldedKeyJoinsOnlyTheNamedClassesOverEveryNameOneCodePointMakes`, `denyComparesEveryLabelOfTheName`

## CONNECT and plain HTTP

The CONNECT hook is overridden rather than the general request handler, because the decision may be a
live ask, and the boolean destination check cannot answer "pending". Once the decision is `ALLOW`,
Jetty's own connect hook is re-entered rather than the success path rebuilt, because the tunnel setup
sits behind a private field, and the destination check is primed for that one re-entrant call.
**A CONNECT target must name a host and a port it can read**, and one that does not is refused with
400 and a line naming the target, with no port guessed. Jetty reads a target with no port as port 80,
and an unbracketed IPv6 literal with a port, `CONNECT 64:ff9b::a01:203:9722` as wget 1.25.0 sends
it, as an IPv6 literal with no port, so either reached port 80 of a host the client never named.
Jetty hands the handler the target with brackets added. The line names the target as the client
sent it, without brackets, and says `the target names an IPv6 address without brackets`, and an
asterisk is named `*` whatever `Host` came with it. Every line of a CONNECT names the target the
same way, and Jetty's re-entered hook parses the same string as the decision, so the decision and
the connection agree on the port. Each status Jetty generates names the
target in its line as the client sent it, kept or read by the raw host layer under Jetty's parser,
a CONNECT Jetty cannot parse among them, and names no target where the layer read none.

> `refusesaConnectTargetWithNoReadablePortWith400NamingTheTargetAsSent`,
> `namesaConnectTargetAndAnAsteriskAsTheClientSentThem`,
> `refusesTheUnbracketedConnectTargetWgetSendsWith400ThroughaRealLaunch`,
> `spellsaConnectTargetTheSameInItsDecisionAndItsRefusal`,
> `namesTheTargetInJettysOwnRefusalLineWhereJettyReadOne`,
> `keepsJettysOwnFixedReasonForaConnectTargetItCannotParse`

An allowed tunnel reaches its upstream. One whose target cannot be reached, a refused private
address among them, answers 502, or 504 when the connect times out, as the forward path does,
because Jetty's 500 reads as a fault in the proxy. Jetty's forward proxy answers 502 for a connect
timeout, so the forward path answers its own 504 there. A lookup that times out fails the way the
JDK's resolver fails every lookup it cannot finish, as an unknown name, so it answers 502 `name does
not resolve` on both paths, and the test fixture for it fails the same way. A tunnel whose connect throws closes
the socket it opened. **Once the tunnel is open it is opaque**: it carries the client's own bytes,
so an origin that fails after the connect writes nothing beyond the tunnel's decision. The 200 that opens a tunnel carries `Content-Length: 0`, which RFC 9110
forbids there: Jetty's response generator writes it for any response without a body, and no override
of the connect handler reaches the generator.

> `writesOnlyItsDecisionForaTunnelWhoseOriginFailsAfterTheConnect`,
> `tunnelsAnAllowedConnectToTheUpstreamItNames`,
> `answersAllowedTunnelWhoseTargetResolvesToLoopbackWith502`,
> `answersTunnelWhoseResolutionTimesOutWith504AsTheForwardPathDoes`,
> `answersTunnelWhoseConnectTimesOutWith504`, `closesTheChannelOfaTunnelWhoseConnectThrows`

Plain HTTP needs its own check, since the connect handler authorizes tunnels only. **An origin-form
request is decided and forwarded exactly as its absolute form.** Jetty fills its authority from
`Host`, so it names a target as clearly as the absolute form does. Telling the two apart needs the
request line, which Jetty keeps only in an internal class that `jetty-server` does not export, and
extending it broke warden on the module path. What a refusal guarded against is a request naming the
proxy itself, a host-side page that rebinds a name to loopback among them. So on the TCP listener a
request whose port is one of the proxy's own listener ports, or whose host is the connection's local
address, is refused
with 403 before any decision or ask, and its line says the target is the sandbox proxy itself. **Matching on the port alone is deliberate:** it is what stops
`Host: rebind.example:<proxy port>`, and it also refuses an allowed target that happens to use the
proxy's ephemeral port. Over the Unix-domain socket an origin-form request with no `Host` gets Jetty's
400, since no authority can be formed there. **Over the Unix-domain socket the proxy's address is the
session bridge's**, `127.0.0.1:18080`, the only address its clients reach it at, and it is matched by
host and port together, and `0.0.0.0` on that port names it too, since a connection to the
unspecified address inside the session reaches the bridge listening on loopback. A request or tunnel
naming exactly it is refused with the same 403 and words as on the TCP listener, never decided and
then refused as a private or local address. **The port
alone does not count there.** It is fixed, not ephemeral, so it would refuse an allowed
`host.example:18080` in every Linux session while macOS connects it, and a host-side page cannot
reach the socket. Such a target goes to the normal decision on both paths. A name resolving to
loopback on that port, and `127.0.0.1` on any other port, are decided and then refused as private or
local:
`refusesaTargetNamingTheAddressItsClientsReachItAtBeforeAnyDecisionOnEitherConnector`,
`connectsAnAllowedTargetOnTheBridgesPortOverTheUnixSocketOnBothPaths`,
`refusesaLoopbackTargetThatIsNotTheBridgeAfterItsDecisionOverTheUnixSocketOnBothPaths`,
`decidesaTargetOnTheBridgesPortLikeAnyOtherThroughaRealLaunch`. **A tunnel reads the proxy's own
address the same way as a request**, through the one reading both handlers share, so a CONNECT naming
it gets the same 403 and words before any decision, and on the TCP listener a CONNECT to any host on
one of its ports is refused as a request is:
`refusesaTunnelNamingTheAddressItsClientsReachItAtBeforeAnyDecisionOnEitherConnector`,
`refusesaTunnelAndaRequestToTheSessionsOwnProxyAddressWithOneReadingThroughaRealLaunch`.

> `decidesAndForwardsOriginFormRequestAsItsAbsoluteForm`, `decidesOriginFormRequestOnTheHostItNames`,
> `refusesOriginFormRequestWithNoHostBeforeAnyDecisionOrAsk`,
> `refusesRequestNamingTheProxyItselfBeforeAnyDecisionOrAsk`,
> `answersOriginFormRequestWithNoHostOverTheUnixSocketWith400BeforeAnyHandlerRuns`,
> `decidesEachPipelinedRequestOnItsOwnRequestTarget`, `answersRefusalWhenWardenRunsOnTheModulePath`

The forward path carries `http` alone and refuses every other scheme with 403 before a decision,
`https`, `ws` and `wss` included, and its line says so, `refused=403 the forward path carries http
alone`, rather than `decision=DENY`, because no rule decided it: every client measured sends `https` through CONNECT, curl, wget,
Python's urllib, git, Node's https module and fetch and Bun's fetch among them, and an absolute-form
`https` request would make the proxy open TLS to the origin itself. **WebSocket goes through CONNECT
only**: the forward path strips `Upgrade` and `Connection`, so curl's handshake for a `ws` URL reached
the origin as a plain GET and got 426. The port is computed once, 80 unless the
target names one, and the decision is made on it, so a port-scoped rule decides the connection it
names.

> `connectsOnlyToThePortTheDecisionWasMadeOn`,
> `appliesPortScopedDenyAheadOfHostWideAllowOnTheSchemesDefaultPort`,
> `refusesSchemeTheForwardPathCannotCarryBeforeAnyDecision`,
> `refusesTheWebSocketHandshakeCurlSendsForWsUrlBeforeAnyDecision`,
> `carriesEachSchemeTheForwardPathAcceptsToTheUpstream`

A target the upstream client cannot carry, a query java.net.URI refuses or a host it cannot parse,
such as `allowed.example!x`, `Host: *`, `OPTIONS *` or an absolute form with no host, is refused with
400 before the decision, and anything thrown after the decision answers 502, so no exchange is left
without an answer. An origin that writes its head and ends before anything reached the client gets the same 502 and
none of the origin's head, because Jetty copies that head onto the client's response, and a 502
written under the origin's `Content-Length` fails its write and Jetty answers 500.

> `answersTargetItsClientCannotCarryWith400BeforeAnyDecision`,
> `answersWith502WhenForwardingFailsAfterTheDecision`,
> `answersTheStatusItsLineNamesAndNothingOfTheOriginsHead`,
> `answersWith502WhenAnythingThrowsInsideTheStepAfterTheDecision`

The logged target leaves the query string out, because some providers pass API keys as query
parameters, and so does the raw layer's spelling of a head Jetty or the proxy refuses.

> `leavesTheQueryStringOutOfTheDiagnosticsLine`, `leavesTheQueryStringOutOfaHeadTheRawLayerNames`

**Nothing the proxy answers carries the request back.** Jetty's error page echoes the whole target,
query string included. The proxy's refusals carry a fixed policy text, and every status Jetty
generates carries the status and its reason alone, with caching forbidden as Jetty's page did. Each
status Jetty generates also writes a diagnostics line with the status and Jetty's own reason, so a
request Jetty refuses before any handler runs, an authority it cannot read or an IPv6 zone naming no
interface of the machine among them, still says why. So does the 502 or 504 the proxy answers when
the upstream exchange fails, a body Jetty cannot frame included, such as a chunk line with
whitespace before its CRLF or one ended by a bare LF, which Jetty answers with no error attribute
the error handler could read.

**A head Jetty cannot write, an origin's response head too large for it among them, is answered by
Jetty's own page, and the line names that page**: Jetty refuses the head before any byte of it
reaches the client and writes a 500 instead, so the line reads `refused=500 Response Header Fields
Too Large`, the reason the head was refused, and not that the client got no answer:
`namesThe500JettyWritesForAnOriginResponseHeadTooLargeForIt`,
`waitsForTheAnswerJettyWritesAfteraHeadItsGeneratorRefusedBeforeAnyByteReachedTheSocket`.

**A failed upstream exchange writes one line naming the type of what failed**,
`refused=<status> <reason>`, on both paths. **The words come from the failure's type alone, never from
text in the exchange**, so a host, a path or an origin's status line holding `reset` or `timeout`
changes nothing. The reason is one of connection refused, closed before a response, a response it
cannot read, no response within the idle timeout, connect timeout, name does not resolve, the
client's request ended early and the sandbox proxy closed, and after the response head closed before
the response ended or no more of the response within the idle timeout. Where no type fits, a status Jetty generates names
Jetty's own reason, a fixed one such as `Bad port`, `Blank port`, `Bad Authority` or `Bad IPv6 host`
where Jetty refused the target, a broken connection otherwise unnamed reads the connection failed,
or after the head the connection failed before the response ended, and anything else reads the
exchange failed, or after the head the response failed after its head. **No reason names a failure's
class**, and a reason never carries a failure's message apart from Jetty's own reasons, because
Jetty's messages dump the connection with both socket addresses. Jetty's response generator and its
cookie parser wrap any failure they meet as a status whose reason is that failure's message, so a
reason equal to the message of the failure it wraps is named by its status, `Server Error` or `Bad
Request`: `namesaFailureJettyWrapsByItsStatusAndNeverByTheMessageItWraps`. A reason is at most 120 characters:
`namesaFailureNoWordsFitByFixedWordsAndNeverByItsClassOrMessage`. **A reset is not named apart from a
close**: no failure type tells a reset from another broken connection, so a reset from the origin
writes closed before a response where Jetty reads it as the end of the stream, and the connection
failed where it does not. **The words name the side that failed, by where the failure was
reported, never by a type both sides raise.** A failure reading the client's request body names the
client's request, `the client's request ended early`, whether Jetty cannot frame the body or the
client left inside it. A client that left gets no answer, so its one line says
`failed-without-answer the client's request ended early`. Jetty's `EofException` comes from either
side, so on its own it reads as closed before a response, and an origin that resets while the body
is sent is named as the origin and answered with 502, on both listeners, whether the body was still
streaming or the proxy was waiting for more of it, and over the Unix-domain socket the whole 502
stays readable to a client still writing its body when the proxy ends the connection. **An origin
that answers and then resets the upload costs the client its answer**, a limit of Jetty's client:
it fails the whole exchange, its response included, when writing the upload to the origin fails on
a broken pipe or a reset, even after it parsed the origin's status, and with nothing yet written to
the client the proxy answers 502 where a direct connection reads the origin's status. Where the
origin's final answer head arrived whole the line says so,
`refused=502 the origin answered 413 and then the upload to it failed`. An interim `1xx` is no
answer, and a status line whose head did not end is no answer: both read as where nothing arrived,
closed before a response, or a response it cannot read where Jetty's client could not parse what
came. The price: on both kernels clients lose their answer this way in a share of runs, over the TCP
listener, through a session and over the Unix socket, where a direct connection loses none, and every
lost run reads 502. How large a share is in the last section. Node's fetch tunnels
through CONNECT and loses its answer to a reset of the tunnel instead. Keeping the answer would take
a change to Jetty's client, or answering the parsed status without the origin's body, and warden
makes neither: `namesTheStatusTheOriginAnsweredBeforeTheUploadToItFailed`,
`namesNoAnswerWhereNoFinalAnswerHeadArrivedBeforeTheUploadToItFailed`. **The upstream
client fails the client's request once, and never while it is being read**: Jetty's client fails
the request body from the thread that saw the origin's reset and again from its sender woken by
late client bytes, and two such failures at once made Jetty's server consume the body from two
threads, throw, and leave the exchange with no answer and no line. A later failure is kept and
served to every later read, and is never named as the client's request ending early. An origin that closes inside its
response head writes a response it cannot read, with Jetty's own assertions off as in production:
with them on, Jetty fails an assertion there instead, so every test JVM turns Jetty's assertions off.
**No line writes the user info a client sent.** Everything before the last `@` of a target's
authority is written `<user info>@`, whichever path names the target, the layer's spelling, its
reading of a refused head or a head the connection ended inside, so a reader sees that one was sent
while a password in a URL never reaches the log. Jetty refuses a target with user info before any
handler, so refusal lines and heads ended inside are where one shows up:
`writesNoUserInfoaClientSentAndMarksWhereItWas`, `writesNoUserInfoaTargetCarriesAndMarksWhereItWas`.
**Every part of a line's subject is bounded**: the method at 32 characters and the target at 200,
whether Jetty read it or the raw layer kept it, each cut with `...`. **Every part of a line is escaped by one escaper, the subject and the reason alike**, Jetty's own
reasons included, such as `Illegal character VCHAR='\\'`. It escapes every code point in the Unicode
general categories Cc, Cf, Cs, Co, Cn, Zl and Zp, every space separator but U+0020, and every
Default_Ignorable_Code_Point of Unicode 16.0, the JDK's own version, so the controls, the bidi
overrides and isolates, the zero-width characters, the byte order mark, the soft hyphen, the Hangul
fillers, the variation selectors and the interlinear annotation marks among them. Its table is
generated from the Unicode file and checked against it, and a test fails when the JDK reports
another Unicode version. Each escaped character is written `\xNN` below U+0080, `\uNNNN` in the
basic plane and `\UNNNNNNNN` above it. Every other character is written as itself, so a visible
lookalike, a Cyrillic `а`, fullwidth punctuation or a combining mark, reads as the character it is
and not as an escape. **The backslash is escaped too, as `\\`**, so every escape reads one way: text
the client sent as `\x0a` is written `\\x0a`. A byte that is no UTF-8 is written `\xNN`, always
above `\x7f`, where an escaped character above `\x7f` is written `\uNNNN`, so the two never read
alike. A line cut at its bound is cut between two escapes, never inside one. The proxy's own start
and stop lines spell a Unix socket's path through the same escaper, and every line the proxy writes
passes one place last, which writes any such character that reached it raw as its escape and leaves
an escape as it is: `writesItsOwnStartAndStopLinesWithItsSocketPathEscaped`,
`writesNoCharacteraReaderCannotSeeAsItselfWhateverLineItIsHanded`.

**A line names what the proxy wrote to the client's connection, a write the kernel accepted, never
an answer it only committed or queued.** Jetty commits a response before any byte of its head reaches
the socket, so the commit names nothing. Each exchange carries one record of its writes, kept by an
`HttpStream` wrapper the proxy adds the first time it sees the exchange, through Jetty's exported
`Request.addHttpStreamWrapper`, and by the raw layer's endpoint, which counts the bytes each write to
the client's socket took. A status is named once the write carrying the final head completed. An
interim `1xx` is no head, but a `101` an origin answers is the final head its client reads, so an
exchange answered with a `101` and nothing more is answered whole:
`countsTheOneOhOneItsClientReadAsItsAnswerRatherThanSayingNoAnswer`. A refusal, a `decision=DENY` with its 403 and every status Jetty generates
write their line then, and an answer whose head was not written writes
`failed-without-answer <reason>` instead. A failure after the head names the status written,
`failed-after-head <status> <reason>`, unless the whole message was written, its `Content-Length`
reached the kernel or its last chunk or the CONNECT `200` was written, and then it writes no
terminal line, the same as any exchange answered whole. A write to the client that fails is the client's side, named
`the client's connection ended`, never with the origin's words, and once the proxy is closing an
answer it could not write names `the sandbox proxy closed`. An exchange that ends with no line claimed
writes `failed-without-answer` at its end, or `failed-after-head` once its head was written, so each
exchange the proxy saw writes one terminal line unless it was answered whole, and none writes two. **Once the proxy closes, no exchange still waiting gets an answer, and its one line says so**,
`failed-without-answer the sandbox proxy closed`, on the forward path and the tunnel alike: an
exchange before its head, a tunnel still connecting, an ask still pending, a lookup still running
and an upload still in flight. Once the proxy is closing, a status Jetty generates is not
written either: the error handler writes no page, and the line says the sandbox proxy closed, unless
the proxy had ended that connection itself before the close began. After
the server stops, the close ends every exchange that still has no line the same way, and one whose
answer is still being written then writes its line once that write ends, so a tunnel's `200` the
client read writes no line:
`writesNoLineForaWholeAnswerWhoseHeadWasInFlightWhenTheCloseEndedItsExchange`,
`namesTheCloseForAnAnswerWhoseHeadInFlightTheCloseCut`. The close ends
the decisions and the lookups first, so every exchange still waiting ends with those words, and
stops the server after, so until then the proxy still accepts connections: a client that connects
in that window, one that reconnects for instance, gets no answer and one line,
`failed-without-answer the sandbox proxy closed`, whatever it asked:
`acceptsaConnectionWhileTheRealProxyIsClosingAndAnswersItNothingWithOneClosedLine`. None of them writes a decision line. An exchange whose head was written writes
`failed-after-head <status> the sandbox proxy closed` unless its message was whole, and an open
tunnel writes nothing more.

**What the proxy wrote is not what the client read**, measured on loopback with real sockets:

- A client's FIN and a half close look alike to the proxy, and the kernel accepts the first write
  after a FIN, so a client that closed before its answer is named with the status written.
- On Linux a client reaches the proxy through the session's socat bridge. socat's default ends a
  connection half a second after one direction ended, which cut off an answer a half-closed client
  was still reading. The bridge now runs with `-t` at the proxy's idle timeout, so a half close
  passes on in each direction and the connection ends once both directions ended, one side reset or
  the idle timeout passed: `passesaClientsHalfCloseOnAndKeepsItsAnswerComingAfterwards`, which runs
  where socat is installed, the Linux guest.
- The proxy does not read the client while it waits for the origin, because Jetty demands nothing
  more of a request it is handling. A client that leaves then is seen only at the proxy's next write
  to it, the origin's answer or the 504 at the upstream idle timeout, 30 seconds.
- A client that leaves while the proxy writes its upload to a slow origin is seen once the origin
  has read what the proxy already wrote toward it, or at the idle timeout.
- A reset that reaches the proxy before its write is seen at that write, so a client that resets
  before its answer is never named with a status. A reset sent right behind the request can arrive
  after the proxy already wrote its answer, and the line then names the status written.
- A connection that ends before it sent a byte has no exchange and writes no line. One that ends
  inside a head by a reset writes `failed-without-answer the client's connection ended`, naming the
  target once Jetty read the request line and `<no target>` before it:
  `writesOneLineForaConnectionEndedInsideaHeadAndNoneForOneThatSentNothing`. **A FIN inside a head
  gets either no answer or `400 Early EOF`, decided by which of Jetty's two threads runs first**,
  the one that shuts the connection's output or the one that writes the error page, and the line
  names which one the client read. warden does not choose the order, so a client has to handle
  both:
  `answersNothingToaHeadItsClientEndedInsideWhenJettyShutsItsOutputBeforeItsErrorPageRuns`,
  `answersEarlyEofToaHeadItsClientEndedInsideWhenJettysErrorPageIsWrittenBeforeItShutsItsOutput`,
  `forcesThePageFirstThroughItsOwnLatchNotThroughTheTimeout`.
- Jetty itself can end a connection before an answer it generates is written. With pipelined heads
  ahead of it, a parser refusal such as two `Host` fields or a port it cannot read hands its error
  page to another thread, while the connection's fill loop reads the next bytes, finds the parser
  terminated and closes the connection. The client then reads either the 400 or the end of the
  connection. Plain Jetty 12.1.12 without warden's layer ends the connection the same way before
  its own page: `plainJettyEndsTheConnectionBeforeItsOwnRefusalPageBehindPipelinedHeads`, with its
  error handler held until the client read the end. When the page was not written, the line says
  `failed-without-answer the sandbox proxy ended the connection`, at that moment, whether or not the
  client still reads, and when it was, `refused=400`:
  `namesTheProxysOwnEndForaRefusalJettyEndsTheConnectionBeforeWritingWhileTheClientStillReads`, and
  through a real launch on both kernels
  `namesTheProxysOwnEndOrTheRefusalWrittenBehindPipelinedHeadsAheadOfItThroughaRealLaunch`.
  The words name whichever came first, the proxy ending the connection or its close beginning, so a
  line that settles only once the close began still names the end that came before it:
  `namesTheProxysOwnEndForaRefusalJettyDroppedThoughItsErrorHandlerRunsOnlyOnceTheCloseBegan` and
  `namesTheProxysOwnEndForaRefusalWhoseConnectionTheProxyEndedBeforeTheCloseBegan`, and the converse
  `namesTheProxysCloseForaRefusalWhoseConnectionTheCloseEnded`.

> `namesOnlyWhatItWroteToTheClientWhenItClosesDuringAnExchange`,
> `namesOnlyaStatusItWroteForaClientThatLeaves`,
> `takesaClientThatClosedBeforeItsAnswerForAnsweredWhenTheKernelAcceptsTheAnswer`,
> `namesTheClientsSideForaClientThatLeavesWhileTheOriginStalls`,
> `namesTheClientsSideForaClientThatLeavesInsideaLargeUploadToaSlowOrigin`,
> `namesTheStatusesItWroteToaClientThatStaysAndNoneToaClientThatResetsBeforeItsAnswer`,
> `answersEachExchangeWithExactlyTheseBytes`, `namesaRefusalOnlyOnceTheWriteCarryingItsHeadCompleted`,
> `saysaRefusalWasNotWrittenWhenItsHeadWasCutAndNamesTheClientsSide`,
> `writesNoFailureForaMessageWhoseContentLengthReachedTheKernel`,
> `namesTheClientsSideForaFailureAfterTheHeadWhenaWriteToTheClientFailed`,
> `endsAnExchangeThatClaimedNoLineAndWroteNothingUnanswered`,
> `endsEveryExchangeNotYetSettledAtCloseAndNoOther`, `answersNothingForaHeadJettyRefusesOnceTheProxyIsClosingAndNamesItAsTheErrorHandlerReadsIt`,
> `writesaFailureAfterTheHeadWithItsStatusForaClientThatLeavesInsideItsUploadOnceItsHeadWasWritten`

After an answer with `Connection: close`, the proxy handles no later request on that connection.
When an answer completes while a read is registered on the socket, Jetty resets its parser and parses
on in the bytes it had already read. Once the output is shut, the endpoint therefore reports no
registered read to Jetty, whether warden's drain registered it or Jetty did for an upload that failed
since. Jetty then closes its parser and drops those bytes. The later head is neither decided nor
looked up and writes no line, over TCP and over the Unix socket, behind a body the layer could not
count, behind a counted one, and behind an upload that failed as its last byte and the next head
arrived together. The unread rest of a refused upload is never read as a head either. That holds
without this rule, because Jetty fails an exchange whose body it did not read to its end.

> `neverReportsTheDrainsFillInterestAsTheConnectionsOwn`,
> `reportsTheConnectionsOwnFillInterestBeforeAnyDrain`,
> `neverReportsTheConnectionsOwnFillInterestOnceTheOutputIsShutWithoutaDrain`,
> `neverReportsTheConnectionsOwnFillInterestOnceaDrainStarts`,
> `neverReportsTheDrainsFillInterestWhenTheDrainStartsBetweenItsTwoQuestions`,
> `neverReadsTheHeadAfteraClosingAnswerBehindAnUncountedBody`,
> `neverDecidesOrLooksUpAnAllowedHeadAfteraClosingAnswerBehindCountedBodies`,
> `neverHandlesTheHeadBufferedBehindAnUploadWhoseClosingAnswerStillHasItsOwnReadPending`,
> `regressionNeverReadsTheRestOfaRefusedUploadBeyondSixteenChunksAsaHead`,
> `refusesTheHeadAfteraBodyTheLayerCannotCountAndEndsTheConnection`

Through a real launch on both kernels a client inside the sandbox gets the same lines: a format
character curl sends in a target and a literal backslash beside a byte that is no UTF-8 are escaped,
a pipelined HTTP/1.0 head Jetty counts and refuses is named and the head after it never is, and an
HTTP/2 preface is named as sent, with the status the client read. The status and reason Jetty gives
for those last two differ between the TCP listener on macOS and the Unix-domain socket on Linux.

> `escapesaFormatCharacterTheClientsTargetCarriesThroughaRealLaunch`,
> `escapesaLiteralBackslashBesideaByteThatIsNoUtf8ThroughaRealLaunch`,
> `namesaPipelinedHeadJettyCountsAndRefusesAndNeverTheHeadAfterItThroughaRealLaunch`,
> `namesAnHttp2PrefaceAsTheClientSentItThroughaRealLaunch`

> `writesWhyAnUpstreamExchangeFailedInWordsAndNamesNoAddress`,
> `writesaFailureAfterTheHeadWithTheStatusItWroteToTheClient`,
> `writesThatItWroteNoAnswerForaForwardInFlightAndaTunnelStillConnectingAtClose`,
> `writesOneLinePerExchangeAtCloseNamingWhatItWroteToTheClient`,
> `namesEachFailureInWordsWhereverItSitsInTheChain`,
> `namesaFailureNoWordsFitByFixedWordsAndNeverByItsClassOrMessage`, `boundsJettysOwnReason`,
> `saysTheResponseEndedEarlyOnceItsHeadReachedTheClient`,
> `saysWhyJettyAnsweredaBodyItCannotFrameWith502`,
> `choosesItsWordsByWhatFailedWhateverTheNamePathOrPhraseInTheExchangeSays`,
> `neverChoosesItsWordsByTextaMessageCarries`, `namesaRequestBodyJettyCannotFrameAsTheClientsRequest`,
> `namesAnOriginThatResetsWhileTheBodyIsSentAsTheOriginAndNotTheClientsRequest`,
> `answersa502ForAnUploadWhoseOriginResetsWhileTheProxyWaitsForMoreOfItsBody`,
> `answersa502ForAnUploadWhoseBodyMoreArrivesAfterTheUpstreamFailedIt`,
> `failsTheClientsRequestOnceWhateverFailsAfter`,
> `servesItsFailureToEveryLaterReadAndDemandWithoutTouchingTheClientsRequest`,
> `neverReadsTheClientsRequestWhileItIsBeingFailed`, `neverFailsTheClientsRequestWhileaReadOfItIsUnderway`,
> `namesOnlyaFailureReadFromTheClientsRequestAsTheClients`,
> `leavesTheWhole502ReadableOverTheUnixSocketToaClientWhoseUploadWriteFailsFirst`,
> `writesOneLineSayingSoForaClientThatGoesAwayInsideItsUpload`,
> `keepsJettysOwnFixedReasonForaConnectTargetItCannotParse`, `boundsTheTargetEveryLineCarries`,
> `cutsaLongerTargetAtTheBoundAndSaysSo`, `escapesEveryControlCharacterSoaLineStaysOneLine`,
> `escapesEveryC1ControlAndEveryUnicodeLineOrParagraphSeparator`, `escapesEveryControlCharacterAndLineBreakaLineCarries`,
> `escapesEveryFormatCharacteraTargetOraMethodCarries`, `escapesEverySurrogatePrivateUseUnassignedAndSpaceButTheAsciiOne`,
> `escapesaCharacterOutsideTheBasicPlaneInEightDigits`, `escapesTheBackslashSoaLiteralEscapeNeverReadsAsOne`,
> `neverCutsAnEscapeAtTheBound`, `escapesEveryDefaultIgnorableCodePointOfTheUnicodeVersionItsTableCameFrom`,
> `holdsExactlyTheDefaultIgnorableCodePointsTheUnicodeFileLists`, `runsOnTheUnicodeVersionItsIgnorableTableCameFrom`,
> `writesaVisibleLookalikeAsItself`, `escapesaDefaultIgnorableCodePointInJettysReadingAndInTheRawLayersSpelling`,
> `escapesTheReasonJettyGivesForaCharacterItRefusesAsItEscapesTheTarget`,
> `boundsTheMethodEveryLineCarries`, `boundsaMethodAtItsOwnBoundAndSaysSo`, `boundsTheTargetItKeeps`,
> `boundsaMethodAtThirtyTwoCharactersAndaTargetAtTwoHundred`, `boundsTheMethodOfaHeadJettyRefusesAfteraBodyTheRawLayerCannotCount`,
> `boundsTheMethodOfaTargetTheForwardPathCannotCarry`, `namesNoTargetForaTunnelTargetJettyCannotReadWhereTheRawLayerKeptNoHead`,
> `answersPlainRefusalWithFixedBodyThatNamesNoPartOfTheRequest`,
> `answersTunnelRefusalWithTheSameFixedBody`, `answersJettysOwn400WithBodyNamingOnlyTheStatus`,
> `answersJettysOwn414WithBodyNamingOnlyTheStatus`, `answersJettysOwn431WithBodyNamingOnlyTheStatus`,
> `answersJettysOwn502WithBodyNamingOnlyTheStatus`, `answersJettysOwn504WithBodyNamingOnlyTheStatus`,
> `forbidsCachingTheRefusalAndJettysOwnErrors`, `saysWhyJettyRefusedaRequestBeforeAnyHandlerRan`

**A CONNECT that does not become a tunnel ends the connection**, whether warden's rules or an
address rule refused it or Jetty's own error did, and whatever its `Connection` header says: the
client reads the end of the answer, and the proxy ends the connection through the drain below, as
for any other answer after which it shut its output. A refused forward request keeps its connection
unless it asked to close or its body is one Jetty cannot read to its end (below). **A close of a
connection that answered a request goes the way RFC 9112 section 9.6 describes**, whether or not its
request ended: the proxy half-closes its side, so the client reads the whole answer and its end, and
keeps reading and discarding what the client still sends for at most 2 seconds and 4 MiB before it
closes, so a client or a relay still writing its upload is not cut off before it read the answer:
`letsaClientStillWritingItsUploadReadTheWholeAnswerWrittenBeforeItsBodyEnded`,
`stopsReadingTheRestOfAnUploadAfterItsByteBound`, `stopsReadingTheRestOfAnUploadAfterItsTimeBound`,
`endsAfterTwoSeconds`, `endsAfterItDiscardedMoreThanFourMebibytes`,
`keepsReadingaClientThatFallsSilentAfterItsAnswerUntilTheTimeBoundAndNoLonger`. A close while a
write to the client is still pending closes at once, and one after that write failed drains:
`closesAtOnceWhileaWriteIsPending`, `drainsOnceaWriteHasFailed`. A tunnel is never drained, it
carries the client's own bytes, also after its origin half closed, and closes at once when its
origin resets: `closesaTunnelWhoseOriginResetAtOnceWithoutDrainingIt`,
`carriesWhatTheClientSendsAfterItsOriginHalfClosedTheTunnel`,
`leavesaTunnelWhoseOutputIsShutToItsTunnel`. A client that ends its connection ends the drain at
once: `closesAsSoonAsaClientEndsTheUploadItWasStillWriting`. **The drain holds nothing once it
ends**, less than a kilobyte for an ended connection, as the proxy held before it drained:
`holdsNoMoreThanaKilobyteForaConnectionThatHasEnded`,
`keepsAnsweringInaBoundedHeapWhileConnectionsOpenAndEndAtFullSpeed`. A client that stays silent
holds less than 64 KiB for those 2 seconds and its own descriptor, so a client cannot make the proxy
hold more than its open connections times that:
`givesUpWhatItHoldsForaSilentClientAtTheTimeBoundThoughTheClientStays`. **Every answer after which
the proxy shut its output ends the connection through that drain**, armed when the exchange's stream
completes, on whichever thread Jetty completed it: a refusal on the thread that read its head, one
pipelined behind an answer completed on another thread, a refused CONNECT, and Jetty's own answers
before any handler ran, its 400 for a `Host` port it cannot read, 414, 431 and 505, alike. A
connection the proxy keeps after an answer that did not close is held by the idle timeout instead:
`endsaClientThatStaysSilentAfterAnAnswerThatShutTheOutputAtTheTimeBound`,
`endsaClientThatStaysSilentAfteraRefusalPipelinedBehindaDeniedKeepAliveAnswerAtTheTimeBound`,
`drainsaConnectionWhoseAnswerShutTheOutputAndCountsItEndedHere`,
`holdsAnIdleKeepAliveConnectionThatGotNoClosingAnswerForTwoExpiriesOfTheIdleTimeoutAndTheDrain`.
Past the time bound, before a client writes late, the proxy holds no connection for it:
`holdsNoConnectionPastTheTimeBoundBeforeaLateWrite`. Jetty answers a `Host` port it cannot read with
its own 400 before any handler runs, while warden's own 400 for a `Host` header that names another
host than the request target comes from its handler chain:
`answersaHostPortItCannotReadWithJettysOwn400BeforeAnyHandlerRuns`,
`answersaHostHeaderThatNamesAnotherHostWithItsOwn400AfterTheHandlerChainRan`. No test holds two
Linux facts here: that the drain ends only the proxy's side of the session's socat bridge, and that
socat then keeps its child while the payload keeps its socket open. An upload the origin answered
with `close` before its body ended still reaches the origin whole:
`keepsWhatTheOriginReceivesOfAnUploadItAnsweredWithCloseBeforeItsBodyEnded`.

> `closesTheConnectionAfterRefusingTunnelThatAskedForClose`,
> `closesTheConnectionAfterJettysOwnErrorOnTunnelThatAskedForClose`,
> `closesTheConnectionAfterRefusingTunnelThatDidNotAskForClose`,
> `closesTheConnectionAfterJettysOwnErrorOnTunnelThatDidNotAskForClose`,
> `closesTheConnectionAfterAnAddressRuleRefusesaTunnelThatDidNotAskForClose`,
> `keepsTheConnectionOpenAfterRefusingForwardRequestThatDidNotAskForClose`

**What bites a caller:** Node's http module keeps a process alive after any response whose body it
never reads while the server keeps the connection, the proxy's 403 included. That is Node's own
behaviour with any keep-alive server, so a script has to read or `resume()` the response.

**Every answer head says `Connection: close` unless the connection outlives it**, and one owner decides
that as the head is written, for every head but a 1xx and a CONNECT's: the head keeps the connection only where Jetty
still holds it persistent, the exchange forwards no upload or Jetty's client has reported the upload sent, and Jetty's
own `consumeAvailable()` reads the request to its end at that moment. Jetty runs that same read when the exchange
completes and ends the connection where it falls short, so the head and the end follow from one fact, not from what the
raw layer counted. A refusal warden writes itself asks Jetty for that read before its head, as Jetty's own error answers
do, so the decision never parses a body while the head's write is pending:
`readsTheRequestToWhereJettyCanBeforeTheRefusalsHeadIsWritten`. **Jetty stops reading an unread body after 16 reads**,
so a refused body of 16 one-byte chunks says `close` though it came whole with its head, where one of 15 keeps its
connection. A large refused body can close for the same reason or because it is still arriving, so whether it keeps
its connection depends on its size and the connector. A body whose framing Jetty refuses after the raw layer accepted it (chunk lines ending in a bare line feed, a chunk
extension with a space, a trailer line with no colon), a body still arriving, and a chunk size the layer cannot read
whose data comes later: `saysCloseOnaRefusalWhoseBodyJettyCannotReadToItsEndAndServesTheNextRequestAfterOneItCan`. A
larger read budget only moves that boundary, so it stays Jetty's default. **An upload not yet reported sent counts as
unfinished**, so the answer says `close`. Under a rule that kept such a head, what the next request met depended on
the race: in the natural read-whole race it found a connection the proxy could no longer answer on, while the held
chunked cells served it. The owner closes in every case, so the next request never depends on that race. Warden's
502 to a host whose name does not resolve, an origin's answer committed after an upload the proxy read whole had
failed, and warden's own 502 to an origin that resets after the request head without answering all take that
`close`, and their rows hold it. The upload is bound to its exchange where it is wrapped, so no exchange can read as
having no upload while one is forwarded:
`saysCloseAndEndsTheConnectionOnEveryAnswerWrittenBeforeTheClientsBodyEndedAndServesTheNextRequestAfterAnyOther`,
`saysCloseAndEndsTheConnectionOnTheOriginsAnswerCommittedAfterTheUploadReadWholeFailed`,
`saysCloseAndEndsTheConnectionOnItsOwn502WrittenBeforeTheUploadIsReportedSent`,
`saysCloseAndEndsTheConnectionOnIts502ToaHostWhoseNameDoesNotResolve`. **An answer Jetty itself
ends the connection after says `close` too**, a request line Jetty refuses, the early refusal of a TLS record's first
byte, and a head sent as HTTP/1.0 with no keep-alive, or with keep-alive and a body Jetty does not read to its end, so a
client that reads the `HTTP/1.1` status line Jetty writes does not send again on a connection about to end:
`saysCloseOnEveryAnswerJettyEndsTheConnectionAfter`. **The price is reuse**: an upload written in full whose answer
head comes before Jetty reports it sent, warden's 502 while the upload was not reported sent, and a refused body Jetty
cannot read to its end each say `close`, and the client opens a new connection although no answer is lost. An answer
without `close` serves the next request on its connection, and the connection ends otherwise only when the client ends
it, the idle timeout passes, the proxy closes, or a head pipelined after it is one Jetty refuses as a bad message:
`servesTheNextRequestOnaConnectionWhoseAnswerCameAfterTheClientsWholeBody`. An origin that resets inside its answer
after the upload was sent leaves that answer short of its length, and the connection ends, so the client sees the
answer cut, not a whole answer followed by a dead connection.

A `Host` header that disagrees with the request-target authority gets 400 before any decision, on
both connectors. That refusal is what keeps a request from being decided on one host and arriving at
the origin naming another, because the forward path copies the client's `Host` upstream. **Warden
makes that check itself, not Jetty.** Node's fetch sends `CONNECT host:443` with `Host: host`, which
Jetty's check refused, so fetch reached no https host, an allowed one included. Jetty's compliance
mode relaxes that one check, and a handler ahead of the chain makes it with one exception: a CONNECT
whose `Host` has no port and names the target's host, ignoring case. A CONNECT's `Host` goes
nowhere, the tunnel carries the client's own bytes, so the exception cannot split a decision from
its connection. **A second exception holds for Python's clients.** urllib and requests send
`CONNECT [2001:db8::8]:9871` with `Host: 2001:db8::8:9871`, and the check, not Jetty, refused it, so
they reached no IPv6 literal through the proxy. A CONNECT passes when its `Host` is byte for byte the
target as sent with its brackets removed, for the same reason as the first exception. Where that
spelling is no address, as `2001:db8:::81` is for `[2001:db8::]:81`, Jetty refuses the `Host` first
with `Bad IPv6 host`: `leavesToJettyaHostThatIsNoAddressOnceItsBracketsAreGone`. A different
address, port or case in that form still answers 400, and so does the same `Host` on a forward
request, whose `Host` travels upstream. Every other disagreement still answers 400, a trailing-dot
spelling of the target's host included. Each such 400 writes a diagnostics line saying the `Host`
header names another host than the target.

> `answersHostHeaderDisagreeingWithTheTargetWith400BeforeAnyDecision`,
> `theStartedProxyAnswersHostHeaderDisagreeingWithTheTargetWith400`,
> `tunnelsTheConnectNodesFetchSendsWithItsDefaultPortLeftOutOfHost`,
> `tunnelsTheConnectPythonsClientsSendWithTheBracketsLeftOutOfHost`,
> `readsaHostAsTheTunnelTargetOnlyWhenItIsThatTargetWithItsBracketsRemovedByteForByte`,
> `decidesTheTunnelPythonsUrllibSendsWithTheBracketsLeftOutOfHostThroughaRealLaunch`,
> `answersEveryOtherHostHeaderDisagreeingWithTheTargetWith400BeforeAnyDecision`,
> `relaxesNoCompliancePointOfJettysButTheAuthorityCheckWardenMakesItself`

**Decided: a host sent as raw UTF-8 is read into the spelling its rule is kept in and decided like
any other request**, on the forward path and CONNECT. Apple's curl and git on macOS send the request
target and `Host` that way, `faß.example` as its UTF-8 bytes, and Jetty refuses such an authority
before any handler runs, so an allow on a name outside ASCII was out of their reach and the 400 they
got named no reason. A layer under Jetty's parser reads every request head on a connection, kept
alive and pipelined ones included, and rewrites a raw host in the request target and in `Host` to
its ASCII spelling. A host whose bytes outside ASCII are percent escaped is read the same way,
because wget escapes the host in the request target and sends `Host` raw once its own IDN read
refuses a name, and only escapes of bytes outside ASCII are read, so `a%2eb.example` stays refused.
It counts each body by its `Content-Length` or its chunks, so no body byte is read as a head, and
after a CONNECT head, a head whose body it cannot count or one longer than Jetty's header limit it
reads nothing more on that connection. **A head Jetty still accepts after a body the layer could not count is refused
with 400 before any decision and ends the connection**, since no reading of what the client sent
exists to decide it on, and its line names no target. Only a chunk size of exactly 16 digits, in
any chunk, or a `Content-Length` of 19 digits or more reaches this, both of them far past what a body
can hold unless they are spelled with leading zeros. The layer reads a `Transfer-Encoding` list with
Jetty's own list reader, so `chunked,` and `gzip, chunked,` are counted as Jetty counts them. That
reader throws on an unclosed quote, a quote inside a token or whitespace inside a parameter, and Jetty
refuses such a head with 400, so the layer loses that count instead of letting the throw end its
read, which Jetty would take as the end of the input and answer nothing:
`refusesTheHeadAfteraBodyTheLayerCannotCountAndEndsTheConnection`,
`losesTheCountOfaBodyJettyCountsOnlyOnaChunkSizeOfSixteenDigitsOraContentLengthOfNineteenOrMore`,
`losesTheCountOfNoGeneratedFramingButaChunkSizeOfSixteenDigitsOraContentLengthOfNineteenOrMore`,
`losesTheCountOfaGeneratedFramingJettyCountsExactlyWhenItHoldsaChunkSizeOfSixteenDigitsOraContentLengthOfNineteenOrMore`,
`decidesTheHeadAfteraChunkedBodyWhoseCodingsHoldEmptyMembersAsJettyCountsThatBody`,
`answersaHeadWhoseCodingsJettysListReaderRefusesWithOne400AndOneLineAndClosesOnceItsClientCloses`.
**Any other failure of the layer's own reading of a head refuses that head with 400** and reads
nothing more on the connection: the layer hands the head on unchanged and keeps it as one it could
not read, so it is refused whether Jetty accepts it or not, with the line
`HTTP <no target> refused=400 a head the proxy could not read`. A failure that left the layer's read
would reach Jetty as the end of the input, which answers nothing and holds the connection for the
idle timeout:
`endsaConnectionWhoseHeadItFailsToReadWithOne400AndOneLineAndClosesOnceItsClientCloses`,
`releasesaHeadItFailsToReadUnchangedAndSightsNoTargetForItOrAnyLaterHead`,
`handsBackaHeadEndedInsideThatItFailsToReadAndSightsNoTargetForIt`.
**A head Jetty's parser refuses is handed to Jetty before it ends.** A client that speaks something
else to the proxy, a TLS ClientHello from `https://` sent straight to it, an SSH banner, or a request
line with a control byte, never ends a head, and a layer that waits for the end leaves it without an
answer until its own timeout. While a head is held across reads, the layer runs Jetty's parser,
under the connection's compliance, over the bytes Jetty would receive for it: each whole line as the
layer reads it, and of the line still arriving only the bytes the layer's reading cannot change,
which is all of it but a target's authority after `scheme://` or `CONNECT ` until it ends, the rest
of a target whose authority the layer rewrites until that target ends, and a `Host` field's value.
An authority the layer reads unchanged, plain ASCII with no escaped byte outside it, reaches the
parser as soon as it ends, so a control byte after it is refused at once, user info in it included.
**A control byte in a `Host` value, or in a target after a raw UTF-8 or escaped host and before that
target's space, is answered only once its line ends**, since until then the bytes Jetty receives
before it are not known: the layer rewrites the host only where the request line goes on past the
target. Each byte reaches that parser once. When it refuses, the layer hands Jetty what the parser
read and the rest of the head unread, Jetty refuses it at the same byte and writes one line, and the
layer reads nothing more on that connection. Where the layer had read the head's request line whole,
the line names the head as the same head arriving whole would. A head that arrives whole carries the
layer's own reason only from the lines Jetty's parser reads before it refuses, so a control byte in
a field before an unreadable `Host` gives Jetty's reason however the head arrives. Where the request line was still
arriving, the line names no target. Bytes whose first byte Jetty's parser refuses, a TLS ClientHello
for one, name no method and no target however they arrive, even where their random bytes hold a
space and a line feed. Every head that starts with the held
bytes reaches Jetty with what the parser read as its start, so Jetty refuses it at the same byte
whatever follows, and over every split point of the framing rows no head is handed on early that
Jetty does not refuse for the same reason when it receives the head whole. A `Host` in UTF-8 split
across reads is not refused, since Jetty receives its ASCII form:
`answersBytesThatCanStartNoHeadWithOne400AndOneLineAtOnceAndClosesOnceItsClientCloses`,
`answersaHeadThatArrivesInPartsAsItAnswersItWhole`,
`releasesAndSightsaHeadSplitAtAnyPointAsItDoesTheWholeHead`,
`handsOnaHeadJettysParserRefusesBeforeItEndsAndReadsNothingAfterIt`,
`handsOnaLaterHeadJettysParserRefusesBeforeItEndsAfteraHeadThatArrivedInParts`,
`handsOnaHeadWhoseHostTheLayerCannotReadOnceJettyRefusesTheBytesItWouldReceive`,
`handsJettyTheHeadAsTheLayerReadsItWhenJettysParserRefusesItBeforeItEnds`,
`handsOnaRequestLineThatJettyReceivesLongerThanTheLimitOnceItEnds`,
`keepsaHeadHandedOnEarlyAsTheWholeHeadOnceItsRequestLineEndedAndNoneBefore`,
`namesaHeadHandedOnEarlyAsItsWholeArrivalOnceItsRequestLineEndedAndNoTargetBefore`,
`handsOnEarlyOnlyaHeadJettyRefusesWhenItReceivesTheWholeHead`,
`handsOnEarlyWhatTheConnectionsComplianceRefusesAndNothingItAccepts`,
`keepsNoMethodOrTargetForBytesWhoseFirstByteJettyRefusesHoweverTheyArrive`,
`handsOnaControlByteAfteraTargetsAuthorityOnceTheLayersReadingOfThatAuthorityIsKnown`. Only a host whose
bytes are no valid UTF-8, or that names no host, gets 400. **That refusal writes one line naming what the client sent**: the layer keeps the
method, the target as the client spelled it, with a byte that is no UTF-8 written as `\xNN`, and a
fixed reason, and the one line the refusal writes uses them, so a port in non-ASCII digits never shows
as a target the client did not spell. **A port outside 1 to 65535, or one that does not parse, is
refused with 400 before any decision or lookup**, in an absolute target, a `Host` field or a CONNECT
authority, with Jetty's fixed `Bad port`, `Bad Port` or `Bad authority`, and with `Bad port` by the
proxy itself where Jetty lets one through:
`refusesaPortOutsideTheRangeAsaMalformedRequestBeforeAnyDecisionOrLookupWithFixedWords`. **The proxy
reads a port from the digits the client wrote**, never from Jetty's number, because Jetty's reading
of an absolute target wraps a port too large for an int, so `:4294967377` reads 81. That holds
with no host before the colon too, where the port is read before the empty host is refused, so
`http://:4294967377/x` is refused for its port and its line names the port as written:
`namesaPortTooLargeForAnIntAsTheClientWroteItWhenNoHostComesBeforeIt`. A port of more
than five digits, such as `065535`, or one with a sign, such as `+9871`, is refused the same way in
a `Host` field and a CONNECT target too, so all three forms read a port by one rule. A port of at
most five digits is decided on the number it names, `00080` as 80. **An empty port is refused everywhere**: `Host: a.example:` and
`CONNECT a.example:` read Jetty's `Blank port`, which only a change to Jetty's compliance could
relax, so `http://a.example:/x` is refused too, not decided on 80. **An unbracketed IPv6 `Host` has no port, whatever its last group
spells**, because that is how Jetty reads it, so `2001:db8::8:0` is an address, not port 0 of one:
`refusesNoPortWhereJettyReadsNone`, `decidesaHostFieldThatIsAnAddressWithNoPortWhateverItsLastGroupSpells`. An absolute target with a port outside the range and a `Host` with
none is refused for the mismatch, `the Host header names another host than the request target`,
before its port is read:
`refusesaPortTheClientWroteOutsideTheRangeOrLongerThanaPortBeforeAnyDecisionOrLookup`,
`decidesaPortOfAtMostFiveDigitsTheClientWroteOnTheNumberTheyName`. **A refusal
names the head that was refused, or says it names no target.** The layer numbers every head it reads, one longer than Jetty's limit included, and keeps
the 64 most recent by number. The proxy numbers each exchange on the connection the first time it
sees it, in the handler every request Jetty dispatches reaches first or in the error handler for a
request Jetty refuses before any handler, keyed by the request Jetty made for it. A line uses the
layer's spelling of a head only when the head's number is the exchange's. **No refusal line names
Jetty's reading of a head**, since that reading wraps a port, `:4294967377` as 81: a head older than
the 64 kept, or one the layer kept with no target, is named by the request line the layer read from
its bytes, whether Jetty refuses it or the forward handler refuses it for its port, method and
target as written up to any query or fragment, and names no target where the layer read none or
read one that is not plain ASCII. So a head led by a stray carriage return, which the layer's
own parser refuses while Jetty's reads past it, names no target, and an origin-form target is named
without the `Host` Jetty would fill in:
`namesaRefusedHeadOlderThanTheKeptHeadsByWhatItsClientWroteNeverByJettysReading`,
`namesaHeadTheForwardHandlerRefusesForItsPortByWhatItsClientWroteWhenItIsOlderThanTheKeptHeads`,
`writesNoFragmentInTheLineOfaRefusedHeadKeptOrOlderThanTheKeptHeads`,
`namesTheRefusedRequestOrNoTargetButNeverAnotherOnTheSameConnection`. An HTTP/2
preface reads `HTTP PRI *`, the head as the client sent it. **A head after a body the
layer cannot count names no target, whether Jetty refuses it or not**, since the layer never read it
and Jetty's reading wraps a port, `http://u@[2001:db8::8]:4294967377/x` as port 81:
`namesNoTargetForaHeadJettyRefusesAfteraBodyTheLayerCannotCount`,
`namesNoTargetAndLooksNothingUpForAnyHeadAfteraBodyTheLayerCannotCount`. A head the connection ends
inside is named by the target the layer read whole from it, `:4294967377` as written, or names no
target when its request line did not end:
`writesOneLineForaConnectionEndedInsideaHeadAndNoneForOneThatSentNothing`.
Jetty fills a scheme and the proxy's own address into a head that sent no authority and no `Host`,
and a `/` path into an absolute target that sent none. **The layer reads each head's request line
with Jetty's own parser, configured as the connection's**, never with a grammar of its own, so it
takes the target from the line exactly where Jetty does, whatever run of spaces Jetty skips around
it. It keeps that target until the proxy first sees the exchange, and Jetty's own reading of it
before any filling tells what the client sent, so a line drops only what Jetty filled in and the
query, for a head older than the 64 kept as well. A target with no authority and no `Host` is named
as sent, `/x`, `*`, `http:/x` or `//x/y` alike, an absolute target keeps the authority the client
sent, its own address included, an origin-form target with a `Host` is named by the `Host` and its
path where the proxy decides it and by its path alone where Jetty refuses it, and the same holds over
IPv4 and IPv6. The request line Jetty reads also tells the layer
where a body follows, so a head after one with two spaces before its version is read and named as
sent. A target the forward path cannot carry is named by Jetty's reading, `http://` as sent.
A 414 names the target as the client sent it, cut at the bound.

> `answersaRawHostThatNamesNoHostWith400InOneLineNamingWhatTheClientSent`,
> `namesTheRefusedRequestOrNoTargetButNeverAnotherOnTheSameConnection`,
> `namesaHeadJettyCountedAndRefusedBeforeAnyHandlerWithTheStatusItWroteAndNeverTheHeadAfterIt`,
> `keepsTheSixtyFourMostRecentHeadsItReadAndNoOlder`,
> `namesaHeadWithNoHostByTheTargetItSentAndNeverByAnAddressJettyFilledIn`,
> `namesaHeadWithNoHostJettyRefusesByItsPathWhetherOrNotItIsStillKept`,
> `keepsaClientsOwnSpellingOfTheProxysAddressInaHeadOlderThanTheKeptHeads`,
> `readsTheTargetJettysOwnParserReadsWhateverSpacesItAcceptsAroundIt`,
> `dropsFromTheTargetOnlyWhatJettyFilledInAndItsQuery`,
> `namesEveryRequestLineJettyAcceptsByTheTargetItSentWhateverItsSpacing`,
> `namesaPipelinedHeadAfterOneWithTwoSpacesBeforeItsVersionByWhatItSent`,
> `namesaHeadWithaHostJettyRefusesBeforeFillingItsAuthorityByWhatItSent`,
> `namesaHostEscapedInTheTargetByTheSpellingItIsDecidedOn`,
> `namesOnlyTheRefusedHeadOrNoTargetWhateverHeadsCameBeforeOrAfterIt`,
> `namesTheHeadWhoseRefusalTheLineCarriesNearJettysHeaderLimit`,
> `namesNoOtherHeadWhenJettyDropsWhatFollowsAnUploadThatExpecteda100`,
> `answersJettysOwn414WithBodyNamingOnlyTheStatus`,

> `decidesaRawUtf8HostOnTheSpellingItsRuleIsReadInto`, `decidesaHostEscapedInTheTargetAndRawInHostAsWgetSendsIt`,
> `grantsaRawUtf8SpellingOfTheHostItsAllowNames`,
> `readsEveryRawUtf8RequestOnaKeptAliveConnectionAndLeavesBodiesAlone`,
> `releasesaHeadOnlyOnceItEndsWhateverBytesArriveAtaTime`, `readsTheHeadAfterEachBodyItsFramingCounts`,
> `passesEverythingAfteraHeadWhoseBodyItCannotCountThroughUnread`,
> `passesaHeadLongerThanTheLimitThroughUnread`, `readsaRawHostWhereveraHeadCarriesItAndNothingElse`,
> `passesEverythingAfteraChunkLineLongerThanTheLimitThroughUnread`,
> `handsOutaReadHeadAcrossFillsTooSmallForIt`, `callsaReaderBackAtOnceWhileReadBytesAreStillWaiting`,
> `keepsItsInputOpenWhileBytesHeldPastTheClientsEndAreStillWaiting`,
> `handsOutaHeadTheClientEndedInsideBeforeTheEnd`, `readsTheHeadAfterEveryTrailerLine`,
> `countsaChunkLineAgainstItsOwnLimitAndNotTheHeadLimit`,
> `answersaTryForFillInterestAtOnceWhileReadBytesAreStillWaiting`,
> `answersaFillWithNothingWhenNothingHasArrived`

**The proxy adds no header of its own in either direction.** Upstream, Jetty's forward proxy adds
`Via`, which names the machine it runs on, and `Forwarded`, whose `by=` is the proxy's own address, on
Linux the host-side socket path, whose `for=` is the client's address over TCP and empty over the
Unix-domain socket, and which repeats the client's `Host`. Its client adds `User-Agent:
Jetty/<version>` ahead of the client's own, and `Content-Type: application/octet-stream` to a body
that had none, on the `Expect: 100-continue` branch too. The proxy turns all of these off. The origin
gets the client's headers and the `Content-Length` its body requires, normalised three ways: every
request goes upstream as HTTP/1.1, an HTTP/1.0 one included, a request with a `Content-Type` and no
body gets `Content-Length: 0`, and `Host` is the client's own, verbatim, once it agrees with the
target the decision was made on, or its ASCII spelling when the client sent it as raw UTF-8, or the
target's when the client sent none. Toward the child, Jetty
puts `Server: Jetty(<version>)` and a `Date` on every response, and the proxy's connectors send
neither.

> `forwardsAnAllowedRequestWithoutAddingHeadersOfItsOwn`, `forwardsBodyWithoutAddingContentType`,
> `forwardsHttp10RequestAsHttp11WithTheHostOfTheTargetItDecided`,
> `forwardsTheHostTheClientSentWhenItAgreesWithTheTargetInAnotherSpelling`,
> `forwardsGetWithContentTypeAndNoBodyWithContentLengthZero`,
> `forwardsExpectContinueBodyWithoutAddingContentType`,
> `passesTheClientsOwnUserAgentViaAndForwardedUnchanged`,
> `leavesTheViaHostUnresolvedBecauseNoViaHeaderIsSent`,
> `answersRefusalsAndErrorsWithNoServerOrDateHeader`,
> `answersProxiedResponseWithNoServerOrDateTheUpstreamDidNotSend`,
> `answersTheChildsRefusalWithNoServerOrDateHeader`, `grantsaRawUtf8SpellingOfTheHostItsAllowNames`

**A download that breaks off looks broken to an HTTP/1.1 client.** warden names `Transfer-Encoding: chunked` on every
forwarded answer that can have a body and has no `Content-Length`, also where the connection closes behind it. Without
the field Jetty lets such a body end with its connection, and a break reads like the end. An answer with a length keeps
it. A HEAD, a 204, a 304 and the answer to a CONNECT name no such field. What stays open is in
[limits.md](limits.md#answers-whose-end-reads-like-a-break).

> `wholeDownloadDiffersFromaBrokenOneForaClientThatCloses`, `realClientReadsaWholeDownloadAndFailsOnaBrokenOne`,
> `downloadWithaLengthKeepsItsLength`, `upstreamsOwnChunksAndTrailersAreFramedOnce`,
> `answerWithoutaBodyNamesNoTransferEncoding`, `answerToaTunnelNamesNoTransferEncoding`

## Resolve once, validate, then connect

Both paths resolve a host once, refuse it if **any** resolved address is loopback, private,
link-local, wildcard or multicast, and connect to the address that was validated rather than to the
name. Resolving again at connect time would reopen DNS rebinding, where an authoritative server
answers with a public address for the check and a private one for the connection. Rejecting on any
address means a host with mixed records is not decided by which record a call happened to use. The
JDK's predicates miss carrier-grade NAT, the benchmarking range and IPv6 unique local addresses,
which are tested by their own prefixes. They also read no IPv4 address inside an IPv6 one, so an
IPv4-compatible address, `::a.b.c.d`, one under the NAT64 prefix `64:ff9b::/96`, a 6to4 address
under `2002::/16` and a Teredo address under `2001:0::/32` are tested by the IPv4 address they
embed, the Teredo server's and its client's, whose bits Teredo inverts. An IPv4-mapped address is
tested by its IPv4 address too, also when a resolver hands it over as an IPv6 address object. The
forward path needs its own resolver on the client the proxy handler configures, because the tunnel's
hook does not reach it. A test that needs a connection to succeed has to reach an origin on
loopback, which that resolver refuses, so both paths take one resolver as a package-private seam, on
the chain and on the started server. That seam is what could leave a launch unprotected, so the
refusal is held through the chain's default and through the started server over both connectors.
**Each such refusal writes a diagnostics line naming the address and the reason**, on both paths,
`refused=private-or-local-address` and the address, the local-use NAT64 prefix included.

> `writesaLineNamingThePrivateOrLocalAddressaRequestIsRefusedForOnBothPaths`,
> `writesaLineNamingThePrivateOrLocalAddressaRealLaunchIsRefusedForOnBothPaths`,
> `theProductionChainRefusesAnAllowedHostThatResolvesToLoopback`,
> `theStartedProxyRefusesAnAllowedHostThatResolvesToLoopback`,
> `refusesIpv6AddressThatEmbedsPrivateOrLocalIpv4Address`,
> `resolvesAnIpv6AddressThatEmbedsNoPrivateOrLocalIpv4Address`,
> `refusesAnIpv6AddressObjectThatMapsaPrivateOrLocalIpv4Address`,
> `refusesaNameWhenAnyAddressaLookupReturnsIsPrivate`

**A target this machine holds, or delivers locally, is refused too**, after the class check and on
both paths, and so is a target inside a global prefix this machine holds. The class check says
nothing about a public address the machine itself carries, and a host service listening on the
wildcard answers there: with every host allowed, a payload reached such a service through an address
on `lo`. Each resolved address is checked, the whole name is refused when one fails, and a rule
naming the address does not lift the refusal, as for loopback. Every check reads the machine's state
again on each resolution, the interface list once for all the addresses of that resolution, nothing
is cached.

- **Interface addresses, both systems.** An address any interface lists, up or down, in any spelling
  the class check reads, is refused as `refused=own-address`. A list that cannot be read, or that
  names no loopback address, refuses every target.
- **The kernel's route, Linux.** A netlink `RTM_GETROUTE` for the address, the protocol TCP and the
  target port, asked in the proxy's own network namespace and with its uid, passes only a `UNICAST`
  answer. `LOCAL` is refused as `own-address`, which catches AnyIP routes no interface lists, IPv4
  and IPv6, and a local route a policy rule sends the address to. The kernel answers a reject route
  or a missing one with an error, not with a route type: `EINVAL` for a blackhole route, `EACCES`
  for a prohibit route, `EHOSTUNREACH` for an unreachable route and `ENETUNREACH` for a throw route
  or no route. Each of the four drops the address, see below, with the reason `route-einval`,
  `route-eacces`, `route-ehostunreach` or `route-enetunreach`. A malformed request gets `EINVAL`
  too, and the check at the proxy's start below refuses the launch then. Any route type in an answer
  other than `UNICAST` and `LOCAL` is refused with its own reason, and so is every other failure of
  the lookup: the socket refused, no answer within two seconds, a short or foreign reply, another
  error from the kernel, no native access. An address that embeds an IPv4 address, in a form the
  class check reads, has that IPv4 address looked up as well: `LOCAL` there refuses it as
  `own-address`, an errno other than the four above refuses the whole name, and any other answer
  leaves the address to its own lookup.
- **The source the kernel picks, macOS.** A UDP channel is connected to the address, which sends
  nothing, and an address that comes back as its own source is refused as `own-address`. A connect
  the JDK fails with `NoRouteToHostException`, or with "Network is unreachable", drops the address.
  Any other failure refuses the target.
- **On-link prefixes, both systems.** An address inside the prefix of any global address this
  machine holds, up or down, is refused as `refused=on-link-address`.

**An address with no route is dropped, not used to refuse the name.** A host with no IPv6 route still
gets AAAA records, and refusing the name for them would leave every dual-stack name without egress.
A dropped address is never connected, and the proxy writes `resolved <name> dropped <address>
<reason>` for it. When no address is left the name is refused as `refused=route-unreachable`. An
own, local or on-link address, any other route type and every failure of the check itself still
refuse the whole name. Address rules judge every address the class check passed before any is
dropped, so a `DENY` rule on an address the proxy would drop still refuses the name as
`refused=address-rule`.

> `OwnAddressDualStackTest`, among them
> `refusesForItsAddressRuleaNameWhoseDeniedAddressIsDroppedForWantOfaRoute`,
> `OwnAddressCheckTest.dropsaCandidateTheKernelAnswersaRejectRouteOrNoRouteErrorForAndRefusesOnAnyOtherErrorOnLinux`,
> `NetlinkRouteLookupTest.readsTheErrorsTheKernelAnswersForaRejectRouteOrNoRouteAsaRefusalNamingTheErrno`,
> and the Lima leg
> `OwnAddressRefusalEnforcementTest.connectsaDualStackNameThroughItsRoutedAddressAndDropsOneWithNoRouteOrUnderaRejectRoute`,
> where a name answers through its routed address while the other one has no route or sits under a
> blackhole, prohibit, unreachable or throw route, an AAAA beside a routed A and an A beside a
> routed AAAA.

At the proxy's start the interface list must name a loopback address and give every global address a
usable prefix length, and on Linux the route lookup for `127.0.0.1` must answer `LOCAL`, or the
launch is refused with the reason, an `EINVAL` from a malformed request included. When the list names
`::1`, the lookup for `::1` must answer `LOCAL` too. Without it, a lookup that fails for IPv6 alone
would drop every AAAA as unroutable, and an IPv6-only host would refuse every name with no reason
naming the lookup. A lookup that answered `LOCAL` for everything would refuse every target, which is
loud.

> `OwnAddressCheckTest`, among them
> `refusesaCandidateWhoseEmbeddedIpv4TheKernelDeliversLocallyOrAnswersAnotherErrnoAndPassesItOtherwiseOnLinux`,
> `selfTestsTheIpv6LoopbackWhenThisMachineListsItAndRefusesUnlessItAnswersLocalOnLinux`
> and `readsTheInterfaceListOnceForaNameWithSeveralCandidates`, `NetlinkRouteLookupTest`,
> `OwnAddressProxyRefusalTest`, `OwnAddressSourcesGuardTest` (production builds the real lookup,
> list and probe), `OwnAddressRealSourcesTest`, and `OwnAddressRefusalEnforcementTest` in Lima with
> its address setup: an alias on `lo` in both families, an AnyIP route in both, an address on a down
> dummy, an on-link neighbour in a second network namespace, a routed address beyond it that still
> answers in both families, blackhole, prohibit, unreachable and throw routes in both families, a
> NAT64 address in the namespace whose embedded IPv4 address the AnyIP route delivers locally
> (`refusesaNat64FormWhoseEmbeddedIpv4TheKernelDeliversLocally`), and a local route in table 100
> that passes without a rule and is refused once a rule sends the address there.

The refusal under that rule is the conservative side. The lookup answers `local` there, while the
kernel does not deliver the machine's own connect to that address and answers it with `ENETUNREACH`,
so nothing on the machine would have been reached:
`OwnAddressRefusalEnforcementTest.refusesaTargetaRuleSendsToaLocalRouteInAnotherTable` asserts that
direct connect's outcome. A local route outside the local table that a rule
reaches is refused all the same, because the lookup cannot tell it from one that delivers.

**Decided: targets inside this machine's own global prefixes are refused.** Devices on the same home
IPv6 LAN or public IPv4 subnet pass the class check, and they are refused like the machine itself.
The cost is accepted: on a cloud VM with a public subnet, the other hosts in that subnet are not
reachable through the proxy. The prefixes come from the interface addresses, not from routes without
a gateway, because a full-tunnel `default dev wg0` would then make every target on-link.

What the check does not see, each held by no test:

- hairpin and 1:1 NAT, where a public address outside the machine leads back to it
- netfilter OUTPUT DNAT, pf `rdr` and `route-to`, which send a checked address elsewhere
- mark-based policy routing and cgroup BPF connect rewrites, because the lookup carries no mark
- public tunnels back to the host and userspace network stacks behind `utun`
- other network namespaces with global addresses on the same host, and a relay on another machine
- warden itself inside a container, whose host is another machine to it
- a DHCPv6 /128 address whose /64 is known only from router advertisements, and point-to-point
  peers, which the JDK names no prefix for
- on macOS, a route on `lo0` for a prefix the machine does not hold, which is not known to be
  delivered locally, and macOS has no route lookup here

**Decided: every address under the local-use NAT64 prefix `64:ff9b:1::/48` is refused like a
private one.** RFC 6052 lets a local-use prefix be 48, 56, 64 or 96 bits long, and the address does
not say which, so the IPv4 address it embeds cannot be read. Reading one placement would miss a
private address at another, and reading them all read zero padding as `0.0.0.0` and refused public
addresses anyway, so refusing the whole prefix is the one reading that says what it does. Only the
well-known prefix `64:ff9b::/96` is read for the address it embeds.

> `refusesEveryAddressUnderTheLocalUseNat64Prefix`,
> `resolvesAnIpv6AddressThatEmbedsNoPrivateOrLocalIpv4Address`

**An address rule applies to every address the resolver returns**, on both paths, after resolution
and before any connection, and the resolver hands on every address its lookup returned, so a rule
checks each of them and the connection goes to the first: a connection to an address a rule denies
gets 403, whatever name led there and whatever rule allowed the name. A deny on `93.184.215.14` was
skipped by any name that resolves to it, and by `5867362062`, which macOS's resolver reads as that
address. **An address deny wins over an earlier name allow.** Among the address rules that name the
resolved address in its own family and spelling, the first matching the address and port decides.
Only when none does is a rule matched across families: an IPv6 address embedding an IPv4 address a
rule names, or an IPv4 address a rule names in an embedding IPv6 spelling, IPv4-compatible, NAT64,
6to4 or Teredo, read as the private check reads them. So an earlier allow on one spelling never
decides over a later deny on the exact address. Only a deny refuses.

> `refusesConnectionToAnAddressAnAddressRuleDeniesWhateverNameResolvedToIt`,
> `leavesAnAddressAnAddressRuleDoesNotDenyToTheNameDecision`,
> `handsOnEveryAddressaLookupReturnsSoAnAddressRuleChecksEachOfThem`,
> `tunnelsToTheFirstAddressTheResolverHandsOn`,
> `refusesaResolvedAddressInAnotherSpellingOfaDeniedAddress`,
> `refusesaResolvedAddressaLaterExactDenyNamesOverAnEarlierAllowOfAnotherSpelling`,
> `leavesAnAddressToTheNameDecisionWhenAnEarlierExactRuleOrAnotherPortDecidesIt`,
> `readsTheIpv4AddressAnIpv6AddressEmbedsAsTheSameAddressBothWays`,
> `readsNoOtherPairAsTheSameIpv4Address`

**A rule and a target meet on one canonical spelling of the host**: lower case, brackets and the
root's trailing dot dropped, a name in its ASCII form with labels of letters, digits, hyphens and
underscores, and an address literal rewritten by `InetAddress.ofLiteral`. Without it a deny on
`93.184.215.14` missed `1572394766`, and a deny on a name missed its trailing-dot spelling, while the
allow behind it let them through. **A spelling that is all numbers is accepted only in a form glibc
reads as the same address**: one with a hexadecimal or zero-padded label, a root dot, or no address
`InetAddress.ofLiteral` reads, such as `5867362062`, `0x5db8d70e` or `93.184.215.014`, gets 400, since
a native resolver reads it as an address warden does not, octal `014` as 12 among them.

> `acceptsNumericSpellingOnlyWhereGlibcReadsTheSameAddress`,
> `refusesSpellingThatNamesNoHostItCanRead`, `readsItsOwnSpellingsAsTheSameHost`,
> `tellsAddressLiteralFromName`

**A request's host is read once, into a `CanonicalHost`, and every later step takes that type**: the
decision, the carried target, the tunnel's connect and the DNS check. The resolver seam refuses a
spelling that is not already canonical rather than reading it again. Reading it at each step once
decided `denied.example..` as `denied.example.` and resolved it as `denied.example`, past a deny on
that host, on both paths and through a real launch. A spelling the read refuses gets 400 before any
decision: an empty label other than the root's, because the JDK and glibc resolvers refuse every such
spelling measured, so no client reaches a host by it, and a zone id, which a proxy target never needs.

> `matchesEverySpellingThatNamesTheSameHost`, `matchesNoSpellingOfAnotherHost`,
> `appliesHostDenyToEverySpellingOfThatHost`, `resolvesTheCanonicalSpellingTheDecisionWasMadeOn`,
> `readsNumericSpellingAsTheAddressTheCanonicalSpellingNames`, `readsItsOwnSpellingsAsTheSameHost`,
> `spellsEveryFormOfOneHostTheSameWay`, `refusesSpellingThatNamesNoHostItCanRead`,
> `answersSpellingThatNamesNoHostWith400BeforeAnyDecisionOrResolution`,
> `decidesAndResolvesTheSpellingOfOneHostItReadOnce`,
> `refusesSpellingThatIsNotTheCanonicalOneRatherThanReadingItAgain`,
> `refusesHostSpelledWithEmptyLabelBeforeAnyDecisionThroughRealLaunch`

## A session's proxy holds a bounded share of the host

**A session serves at most `SandboxLimits.proxyConnections` connections at once, 256 by default.** The
count is taken at accept over the session's one listener, on macOS its loopback address and on Linux
its Unix connector, and a channel keeps its slot until it closes, so a
tunnel keeps it past its upgrade and an exchange keeps it while its client is gone and its ask is
pending. The next 64 connections each read `HTTP/1.1 503 Service Unavailable` at once, before any head
is parsed, and have their input drained for up to 2 seconds or 4 MiB, whichever comes first, before the
close, so a client that already sent its head reads the 503 and not a reset. Each writes one line,
`refused=connection-cap served=<n> refusing=<k>`. A channel refused at accept is not an exchange, so no
decision or exchange line follows. Past those 64, a connection is closed at accept and counted, and the
count is written as `closed-at-accept=<k>` from the session's pool, and once more when the proxy closes.
It waits for the pool like any line, so a slow line consumer delays it by as long as the lines ahead of it
take. No line is written from an acceptor thread.

> `refusesTheConnectionPastTheBoundAtOnceWhateverTheServedOnesHold`,
> `boundsTheSessionOnItsOneListenerAndServesNoAddressItOnlyHolds`, `deliversTheRefusalToaClientThatSentItsHead`,
> `spendsAtMostTheMarginOnRefusals`, `writesOneCapLineForEachRefusalAndNoExchangeLine`,
> `asksNothingForaConnectionPastTheBound`, `keepsTheSlotOfaClientThatLeftDuringaPendingAsk`,
> `flushesTheClosedAtAcceptCountOnaPoolThread`, `flushesTheClosedAtAcceptCountWhenTheProxyCloses`,
> `writesTheClosedAtAcceptCountOnceaSlowLineConsumerLeavesThePool`,
> `answersTheConnectionPastTheBoundWithaWholeRefusalThatClosesIt`,
> `stopsReadingaRefusedConnectionAfterItsByteBound`,
> `writesNoLineFromAnAcceptorThread`, `boundsEachSessionOnItsOwn`

**An idle keep-alive connection holds its slot for about 602 seconds**: the second expiry of the
300-second idle timeout ends it through the drain, which ends 2 seconds later:
`holdsAnIdleKeepAliveConnectionThatGotNoClosingAnswerForTwoExpiriesOfTheIdleTimeoutAndTheDrain`.
Under an idle timeout shorter than the drain's 2 seconds an idle expiry ends the drain instead:
`endsTheDrainOfanIdleKeepAliveConnectionAtAnIdleTimeoutShorterThanTheTimeBound`. The production idle
timeout is fixed at 300 seconds, the value the idle keep-alive row reads from the connector, so only
that test's seam, which lowers it on the connector, reaches this case:
`holdsAnIdleKeepAliveConnectionThatGotNoClosingAnswerForTwoExpiriesOfTheIdleTimeoutAndTheDrain`. A
client with an idle keep-alive pool can therefore be refused while it holds no exchange. Evicting an
idle connection at the bound is not done. A connection whose answer shut the proxy's output is not
idle in that sense, the drain ends it 2 seconds later.

**Each session runs on one pool of `SandboxLimits.proxyThreads` threads, 32 by default and 16 to 256,
shared by its forward client.** A slow line consumer or a burst of connections waits for the pool
instead of growing the session's threads, and the forward client has no pool of its own. Warden pins
what the pool holds for itself: 1 acceptor and 2 selectors on the session's listener, 4 reserved
threads, and 1 selector each for the forward client and the CONNECT handler, 9 threads in all, so 7 are
left for exchanges at 16. These counts are warden's own, whatever the CPU count,
`JETTY_AVAILABLE_PROCESSORS` or the pool size, and they are not configuration, because the fixed share
below is derived from them. Behind a slow line consumer a smaller pool answers a burst of refusals more
slowly. The ceiling holds 247 threads free for handler
tasks, which do not block: a tunnel pumps in selector callbacks and lookups and asks run on virtual
threads, so a larger pool would buy no exchange. On Linux, where the JVM-wide thread budget is not
enforced, the ceiling bounds each session, not their sum.

> `runsTheSessionOnaBoundedPoolWhenItsLineConsumerIsSlow`,
> `forwardsOnTheSessionPoolWithNoClientPoolOfItsOwn`,
> `leasesAndHoldsWhatItsPinsSayWhateverTheProcessorCount`,
> `answersEveryRefusalBehindaSlowLineConsumerAtThePoolItIsGiven`,
> `refusesaPoolSizeOutsideItsRangeNamingIt`,
> `answersEveryForwardRequestPromptlyUnderLoadWithUploadsHeld`

**A forward upstream connection carries one exchange and is not reused.** Each plain-http request
makes its own connection to its origin, and since the proxy closes it first, it leaves one proxy-side
`TIME_WAIT`. On the macOS host the ephemeral range holds 16,384 ports and `TIME_WAIT` lasts 30
seconds, so a sustained rate above about 546 plain-http requests a second runs the range out. A
connection made for an exchange that left before it was ready is closed at once rather than left idle.
A destination idle for 60 seconds is dropped. A queued upload whose client leaves is still sent: its
body is not read while it waits, so the leave is not seen.

> `holdsNoMoreUpstreamsThanExchangesInFlight`, `closesaConnectionMadeForAnExchangeThatLeft`,
> `closesEveryConnectionLeftByExchangesThatLeftInOneSweep`, `neverClosesaConnectionAnotherExchangeTook`,
> `stillAnswersFromaSlowOrigin`, `dropsaDestinationIdleForSixtySeconds`

**One budget per class loader bounds every session of the JVM.** A launch reserves 2N + 64 + F + H
descriptors and P + 6 threads on macOS (P + 5 + 2C on Linux), where N is `SandboxLimits.proxyConnections`,
P is `SandboxLimits.proxyThreads`, C is `SandboxLimits.controlPlaneConnections` and H is the number of
addresses the proxy holds its port on without listening, the other loopback addresses and every bindable address off loopback, counted before the
proxy starts. On macOS F is 26: the client side's two selectors (6), the one listener (7), one
connection accepted and not yet counted (1), the payload's two descriptors as the launcher starts it (2)
and the bind guard's five pipes at its `lsof` start (10). The bind guard's own open cells, a second
query while a violation is handled, survivors of a timed-out `lsof` and their pipes, sit outside F. Once
the proxy listens, the reservation is trued up to what the hold really bound. Half of the host's
ceilings is kept for sessions: on macOS the smaller of the JVM's descriptor limit and
`kern.maxfilesperproc`, and `kern.num_taskthreads`. A launch whose reservation or true-up would pass
that half is refused with a `SandboxEstablishmentException` naming what it needs, what remains and how
to lower `SandboxLimits.proxyConnections`, `SandboxLimits.proxyThreads` or, on Linux,
`SandboxLimits.controlPlaneConnections`, and a launch whose count
before the start passes it is refused before any child starts. The reservation is returned once, when
the process closes and when the launch fails after reserving, an `Error` from the Linux session store
included. On macOS a close whose end stays unconfirmed keeps the reservation with the proxy's holds while
the consumer's JVM lives, and so does a launch that fails after its process started when its end stays
unconfirmed, so the budget never counts as free what is still held. A close whose proxy fails to stop
with the end confirmed releases the holds, keeps the reservation and throws
`SandboxCleanupIncompleteException` naming `PROXY`. A stop that throws while the end is confirmed is a
diagnostics line, and that close returns the reservation. The
proxy's threads are daemon threads, so what is kept does not keep that JVM alive. On
Linux every refusal after the reservation returns it: at the capture,
at the `payloadStart` and `setupCeiling` bounds, at the byte that lets the payload go and its exit wait,
and on every other throw out of the launch. The proxy's pool has stopped by then, but its last threads can
end a moment later: Jetty waits only for the threads its pool still lists, a worker leaves that list
before it ends, and Jetty waits no longer than the pool's stop timeout. Its Unix socket accepts nothing
then either, which the session directory's removal alone also gives. That a refusal at the capture's own
exit wait returns it is held by no test. A Linux launch
takes its reservation after the install check and before it opens its session. It holds it until the
launch refuses, or, once the launch returns a process, until that process closes, so it spans bwrap's
whole setup, which `SandboxTimeouts.setupCeiling` bounds at 1554 seconds by default, and a launch
waiting on a long setup counts against the budget for that whole time. That the reservation is held
while the capture waits is held by the payloadStart row below. That it is held up to the ceiling is held
by no test. On Linux F is 64 + 2C, so the fixed share is 72 descriptors and 13 threads at the default of 4
and 164 and 105 at 50, and the thread ceiling is not enforced. The 5 threads beside the connections are the
two schedulers, the payload's process reaper and the relay's accept and pairing threads. A launch without a
control plane reserves the same. macOS runs no relay and reserves nothing for C. Four things of the relay
sit outside the reservation. A caller that waits for a free connection holds one thread and one descriptor
for up to `SandboxTimeouts.controlPlanePairingWait`. An exchange whose payload has ended no longer counts
against C and can hold two threads and two descriptors for up to `SandboxTimeouts.controlPlaneRelayDrain`,
so their number is the callers of one drain period. That happens with a caller that keeps its socket open,
and with a payload that ends its side without reading what its caller sent. When a session closes, the up to
C exchanges still running and those lingering beside them hold theirs for up to the same drain after the
reservation was returned. A caller's thread that writes its diagnostics line stays for as long as the
consumer takes, one thread for each such caller and no descriptor, and the relay sets no limit to that. The
JVM's first-use threads, the virtual-thread carriers and pollers,
start once per JVM and sit outside every session, and their number follows the CPU count.

> `refusesaLaunchWhoseReservationPassesTheHalfKeptForSessions`,
> `refusesaLaunchWhoseHoldGrewPastTheHalfAfterItWasCounted`,
> `refusesBeforeTheProxyStartsaLaunchWhoseLoopbackHoldsPassTheHalf`,
> `reservesTheThreadsOfThePoolItIsGivenOnMacOs`, `reservesTheThreadsOfThePoolItIsGivenOnLinux`,
> `addsUpTheMacOsDescriptorShareFromItsParts`, `addsUpTheLinuxThreadShareFromItsParts`,
> `holdsTwoDescriptorsForaPayloadTheLauncherStarts`,
> `growsTheLinuxShareByTwoDescriptorsAndTwoThreadsForEveryControlPlaneConnection`,
> `everyCallerServedAtOnceHoldsTheThreadsAndDescriptorsLaunchReservesForIt`,
> `launchReservesForAsManyControlPlaneConnectionsAsItsBridgeOpensAndItsRelayServes`,
> `refusesOnLinuxTheControlPlaneConnectionsThatPassTheHalfTheDefaultFits`,
> `reservesNothingForControlPlaneConnectionsOnMacOs`,
> `growsTheRelaysShareOutsideTheReservationByTheCallersThatWaitForaConnection`,
> `releasesTheReservationOfaLaunchThatFailedAfterReserving`,
> `releasesTheReservationOfaLaunchWhoseSessionOpenThrew`,
> `releasesTheReservationOfaLaunchThatFailedAfterLoadingItsPolicy`,
> `holdsEachLinuxSessionWithinItsFixedShare`,
> `holdsEachLinuxSessionThatServesTheMostControlPlaneCallersWithinItsFixedShare`,
> `refusalAfterTheReservationReturnsItStopsTheProxysListenerAndItsThreads`,
> `launchRefusedAtThePayloadStartBoundReturnsItsReservationAndLeavesNoListenerAndNoProxyThread`,
> `launchRefusedAtTheByteReturnsItsReservationAndLeavesNoListenerAndNoProxyThread`,
> `releasesTheReservationOnceWhenTheProcessClosesTwice`, `keepsTheReservationWhenTheProxyFailsToStop`,
> `holdsNoMoreDescriptorsThanItReservedAtItsPeak`

**Warden loads every one of its classes when the proxy starts.** A class first loaded while the
process has no descriptor left fails, and the JVM keeps that failure, so a lazily loaded class would
leave every later connection on its path unanswered after one descriptor-limit episode. Each module
ships an index of its classes, the start loads them all and fails loudly when an index is missing or a
class does not load, and the next start retries. After an episode at the limit every path still
answers with its line. Reaching the limit is still the host's to prevent.

> `answersEveryConnectionPathWithItsLineAfterTheProxyRanOutOfDescriptors`,
> `loadsNoWardenClassFromItsFileOnceTheProxyStarted`,
> `refusesToStartTheProxyWhenItsClassIndexIsMissingOrUnreadable`,
> `retriesTheFailedPreloadAndServesOnceEveryClassLoaded`

**These paths that throw end their exchange with its one terminal line.** A host lookup that throws, an
`Error` included, answers 502 with `refused=502 the exchange failed`. An ask handler that throws, an
`Error` included, is answered 403 at once with `decision=DENY`, not at the ask timeout. A CONNECT whose
completion throws is answered by Jetty with its line. A virtual machine error from a lookup or an ask
handler is thrown on to its thread after that line. Other paths that throw have no row of this kind.
When a client connection closes while its handler has not completed, the handler's callback is failed
and the exchange writes `failed-without-answer the client's connection ended`.

> `endsAnExchangeWhoseLookupThrewAnErrorWithOneLine`,
> `endsaTunnelWhoseConnectThrewAnErrorWithOneLine`,
> `leavesaTunnelWhoseConnectThrewNothingForTheCloseToEndAgain`,
> `endsaPendingExchangeWhoseConnectionClosedWithTheClientLeaveLine`,
> `letsaVirtualMachineErrorInaLookupReachItsThreadAfterOneLine`,
> `deniesaRequestWhoseAskHandlerThrewAnErrorAtOnceWithOneLine`,
> `letsaVirtualMachineErrorInAnAskHandlerReachItsThreadAfterItsDenial`,
> `keepsTheDocumentedLinesOfClientsThatLeaveOrResetAfterTheirHead`

## Timeouts and teardown

**A line consumer that throws changes no answer.** The proxy writes each request's lines through a
wrapper that hands whatever the consumer throws, an `Error` or an undeclared checked exception
included, to the writing thread's uncaught exception handler and goes on, so every request is
answered as it is for a consumer that never throws, and each failure reaches that handler once.
Before, a checked exception thrown on an allowed request's decision line left the client with no
answer:
`answersEveryRequestAsItDoesForaQuietConsumerWhateverTheLineConsumerThrows`,
`handsTheLineConsumersFailureForaDeniedRequestToTheThreadsHandlerOnce`. The start line goes to the
consumer directly, so a consumer that throws on it fails the start, and the proxy stops listening on
either connector before that failure comes out, whatever was thrown:
`releasesTheListenerWhenTheStartLineFailsWhateverTheConsumerThrows`.

The proxy's idle timeout, on the connectors and on the tunnel endpoint, is five minutes, well above
Jetty's 30-second default, because a slow upstream, such as a model completion that does not stream,
can sit quiet longer than that before its first byte. The client the forward path uses upstream is
not given it and keeps Jetty's 30 seconds, so plain HTTP through the proxy still drops an upstream
that quiet. The ask timeout is a JVM system property with an environment-variable fallback, with no
file and no settings surface, because it is a property of this mechanism rather than of a
deployment. A value that is not a whole number of seconds throws when an ask is due, before the
`DENY` fallback, so that request fails without a decision.

Closing a launch closes everything it established: on Linux the process, the relay, the proxy and the
session's policy and directories, on macOS the bind guard, the process, the proxy and the profile
file. The process interface does not expose the raw `Process`, because its own `destroy` would skip
that teardown. It does expose the pid, so a caller who kills by pid leaks the proxy and the profile.
A proxy whose start fails stops the threads it started before the launch reports the failure.
The relay's close closes both listeners and every caller still waiting for a bridged connection, and
waits only for its accept thread, up to `SandboxTimeouts.controlPlaneRelayDrain`. The exchanges still
running are not cut at that point. The pairing thread waits for them after the close, for the same
timeout, then closes both sockets of each one left and ends. A caller that was not handed the whole
answer by then gets a reset, one that was gets the normal end, and which of the two an exchange has
is decided once. The payload's end stops its side of an exchange but not a pump blocked writing to a
caller that stopped reading, which is what the cut at the timeout ends. So after a session closes,
its relay can hold threads, sockets and what a caller has not read for up to that timeout, 5 seconds
by default, while the session's share of the budget is already returned.

> `answerStillBeingWrittenWhenTheRelayClosesArrivesWhole`,
> `answerHandedOverBeforeTheDrainArrivesWholeAndEndsNormallyForaCallerThatReadsAfterIt`,
> `callerCutAtTheDrainReadsaResetAndNotTheEndOfItsAnswer`,
> `answerThatEndedBeforeTheDrainPassedStaysWholeThoughTheDrainPassesBeforeItsEndIsSent`,
> `answerThatEndsOnceTheDrainCutItsCallerIsStillResetAndNeverEndedNormally`,
> `callerThatStoppedReadingIsCutAtTheDrainAndTheCloseDoesNotWaitForIt`,
> `lastAnswerOfaPayloadThatExitedReachesaSlowCallerWholeWhenTheHostClosesAtOnce`,
> `lastAnswerThroughTheBridgeReachesaSlowCallerWholeWhenTheHostClosesAtOnce`,
> `closeEndsPairsWhoseCallersStoppedReadingAndLeavesNoThreadOrDescriptorOfThem`,
> `callersAcceptedWhileTheRelayClosesLeaveNoThreadBehind`,
> `sessionsClosedWhileTheirCallersDoNotReadLeaveNoRelayThreadOrDescriptorBehind`

> `leavesNoThreadOfItsOwnRunningWhenItsListenerCannotBind`

**Closing the proxy answers every ask still pending with `DENY` and cancels every future an ask
handler handed back**, on the forward path and CONNECT, before the server stops. A decision asked
once closing has begun answers `DENY` without asking. A handler that throws, hands back nothing or
hands back a failed future is answered `DENY` too, as is an ask that times out. **An ask that times
out ends at its timeout**: the future its handler handed back is cancelled then, not at close, and a
handler still blocked inside its ask is interrupted then. So an answered decision, a timed-out one
among them, leaves nothing behind for the close to end.

> `endsEveryTimedOutAskAtItsTimeoutCancellingTheFutureItsHandlerReturned`,
> `closingAnswersaPendingAskWithDenyAndEndsTheFutureItsHandlerReturned`,
> `closingTheProxyEndsTheFutureaHandlerReturnedForaPendingAskOnEitherPath`,
> `answersaDecisionAskedAfterClosingWithDenyWithoutAsking`, `answersAnAskWhoseHandlerFailsWithDeny`,
> `cancelsTheFutureaHandlerHandsBackOnceClosingHasBegun`, `keepsNoDecisionPendingOnceItIsAnswered`,
> `timesAnUnansweredAskOutOnTimeWithoutLookingItsHostUp`

**Closing the proxy ends every lookup under way, and no connection to an origin opens after it.**
Lookups run on threads the proxy owns, close interrupts them and waits for them, and a lookup that
answers once closing has begun fails instead of connecting. Close waits at most five seconds for the
lookups. Whether a lookup in the JDK's own resolver ends on the interrupt is not measured, so one
that does not can outlive the close, and it still opens nothing.

> `closingTheProxyDuringLookupsEndsThemAndOpensNoConnectionToAnOrigin`

**No test lookup leaves the machine.** Every test JVM of warden-core loads a resolver that answers
`localhost` through the JDK's own and refuses every other name with `UnknownHostException`, so a
name a test allows, `k-other.example` through a real launch included, gets name does not resolve
from inside the JVM and no query reaches a name server. A test that needs a name to resolve gives the
proxy its own lookup.

> `answersEveryNameaTestLooksUpInsideTheTestJvm`, `stillResolvesLoopbackAndLiterals`

## A brokered upstream

A `BrokeredUpstream` binds a sentinel host under `.invalid` to a hook outside the sandbox. The payload
holds a placeholder credential and sends plain http to `http://<sentinel>` through the proxy, and the
hook adds the real credential and answers. warden writes no credential into the sandbox. What the hook
returns reaches the payload, so keeping a credential, and anything derived from one, out of the answer is
the consumer's responsibility.

`SandboxLaunchRequestBuilder.brokeredUpstream` adds an upstream to a launch, one call for each. The list is
empty by default, and a sentinel named twice in any spelling is refused when the request is built, before
anything of the launch exists. Both launchers hand the list to the session's proxy, where the dispatcher sits
between the authority check and the CONNECT handler, so the authority check's 400s come first. A binding
belongs to its session: a second launch without it gets the refusal of an unbound name while the first one
still runs, and the session's close cancels the hook's open answer. warden adds no network rule for the host
the hook talks to. The caller puts `denyNetwork` for it ahead of every rule that would allow it. The proxy asks
no client who it is, so a program outside the sandbox that reaches it uses the credential without seeing it, see
[limits.md](limits.md#who-can-reach-a-brokered-upstream). The remedy is the hook's: make a random placeholder for
each launch, give it to the payload as its key, and compare it before anything else, a renewal included, in
constant time as `MessageDigest.isEqual` does. A request that does not carry it gets 403. The request's
text names each sentinel and its routes and nothing of the hook, and no line holds a request field or a query.

> `twoUpstreamsOfOneSentinelAreRefusedAtBuildInAnySpelling`, `bindingAddsNoNetworkRuleOfItsOwn`,
> `textOfRequestNamesTheSentinelAndItsRoutesAndNothingOfTheHook`,
> `proxyOfEachLauncherBrokersTheSentinelTheRequestBinds`,
> `proxyOfaRequestWithoutTheBindingRefusesTheSentinelAnotherSessionBinds`,
> `closeOfTheProxyCancelsTheOpenAnswerAndInterruptsaHookThatOutlivedItsTimeout`, and through a real launch on both
> kernels `payloadGetsTheAnswerAndNeitherItsEnvironmentItsDirectoriesItsArgumentsNorItsHeadHoldTheHooksCredential`,
> `bothSearchesFindTheCredentialWhereaKeptResponseFieldHandsItToThePayload`,
> `payloadIsRefusedAnUnboundReservedNameAndaRouteTheBindingLeavesOut`,
> `secondLaunchWithoutTheBindingDoesNotReachTheHookOfTheFirstOneStillRunning`

**A name under `.invalid` never reaches a decision, an ask or a lookup.** RFC 6761 keeps the name out
of every resolver, so warden reserves it: a bound sentinel is claimed by the dispatcher, an unbound
name on the forward path gets 403 `a reserved name no brokered upstream binds`, and a CONNECT to any
name under it gets 403 `a reserved name is brokered over plain http only` and its connection closed.
Both checks run before the proxy's own-address check, so the line is the same on the proxy's own
port. A `NetworkRule` naming such a host is refused when it is built.

> `refusesAnUnboundInvalidHostOnTheForwardPathBeforeAnyDecisionAskOrLookup`,
> `refusesaTunnelToaBoundAndAnUnboundInvalidHostAndKeepsAnAllowedTunnel`,
> `refusesAnInvalidHostOnTheProxysOwnPortWithTheReservedLineOnBothPaths`,
> `refusesEveryPatternUnderTheReservedInvalidNameWhichTheProxyDecidesBeforeAnyRule`

**The dispatcher claims a request by its host alone and then checks it in a fixed order**, absolute
and origin form alike, each refusal writing `<subject> refused=<status> <words>` before the hook is
called: the request line against Jetty's parse (400), the scheme (403), the port (403), the path
grammar (403), the routes (403), an upgrade (501), a field value no JDK client sends (400), a declared
body above the limit (413) and the live call limit (503). The path and route refusals answer
`path not brokered by sandbox network policy`. The method, path and query the hook gets are the
strings that were matched, taken from the request line as sent.

> `brokersAnAbsoluteFormPostWithTheMatchedStringsAndNoLookupOrAsk`,
> `brokersAnOriginFormRequestNamingTheSentinelInItsHostField`,
> `refusesEachRequestaCheckRefusesWithThatChecksLineAndNoHookCall`,
> `refusesAnUpgradeWith501AndNoHookCall`, `refusesaDeclaredBodyAboveTheLimitAndCutsaChunkedOneAtTheLimit`

**A route matches the raw path byte for byte, and a path a reader could map elsewhere is refused.**
The grammar is the plain path bytes, `%HH` escapes that decode to a visible ASCII byte other than
`% . / ; ? # \` or to well-formed UTF-8 at U+0080 and above, and no empty segment. Each decoded
segment is refused when its NFKC form holds a separator, `%`, a control or a Unicode
Default_Ignorable_Code_Point such as U+00AD, U+200B, U+034F or U+FE0F, or is only dots and Unicode
White_Space. The rule reads Unicode properties, not a list. So an admitted spelling of a path stays
the same segments under a reader that decodes any number of times, normalises to NFKC, drops
ignorable characters or trims trailing dots and white space, and can only fail to match a route. ZWJ
and ZWNJ are default ignorable, so a path segment holding either is refused under any route. `+`
stays admitted, so a reader that reads `+` as a space is outside the guarantee. warden sets no URI compliance of its own and relies on
none of Jetty's 400s.

> `refusesEverySpellingOutsideTheGrammar`, `refusesEverySpellingThroughTheProxyInBothForms`,
> `refusesWithItsOwnLineWhatJettyAdmitsUnderUnsafeCompliance`,
> `refusesaDotSegmentJettyPassesOnRawUnderDefaultCompliance`,
> `refusesaSegmentOfDotsAndUnicodeWhiteSpaceInBothForms`,
> `refusesaSegmentHoldingaDefaultIgnorableCodePointInBothForms`,
> `refusesEveryEscapeWhoseNfkcFormHoldsaSeparatorOrDotsInBothForms`

**The hook sees end-to-end fields only, and the payload never sees four response fields.** A hook
forwards an allowlist of the fields its upstream needs rather than every field, because a method,
path or scope override such as `X-HTTP-Method-Override` or `X-Original-URL` would carry the credential
past the route, and sets its credential with `setHeader`, never `header`, so the placeholder does not
travel beside it. A signed URL in a redirect or a body, and an error body that quotes part of the key,
reach the payload like any other answer. Hop-by-hop,
framing and `Proxy-*` request fields are dropped, and names that differ only in case are merged under
the first spelling, because a JDK `HttpHeaders` refuses both. warden writes no hop-by-hop or framing
response field, adds no `Via` or `Forwarded`, and strips `Set-Cookie`, `Set-Cookie2`,
`Authentication-Info` and `Proxy-Authentication-Info` in every case unless the upstream keeps one.

> `dropsHopByHopAndFramingRequestFieldsAndMergesNamesThatDifferInCase`,
> `handsTheHookOnlyValuesaJdkRequestBuilderAccepts`,
> `stripsEachCredentialBearingResponseFieldInEverySpellingUnlessKept`,
> `dropsHopByHopAndFramingResponseFieldsAndAddsNoViaOrForwarded`

**A brokered request's body belongs to the broker until it ends.** The proxy reads nothing of it
when the hook's head is written, so a hook that answers before the upload ends still gets every
byte while its answer is open. Once the answer has ended, the hook's body subscriber gets `onError`
and reads nothing more, and a head written before the body ended carries `Connection: close`, so nothing pipelined
behind an unread body is read.

So a hook that answers at once costs its client a new connection for each request. One that reads the upload
before it answers keeps the connection.

> `handsTheHookEveryUploadByteAfterItsAnswerHeadWentOutBeforeTheUploadEnded`,
> `closesTheConnectionOnTheHeadOfaHookThatLeftaMebibyteUnread`,
> `keepsTheConnectionForTheNextRequestAfteraHookThatReadItsBody`

**Hook code runs on two virtual threads of the exchange, and one outcome decides the response.** The
exchange thread calls the hook, its future, its body's subscription and each batch, and the upload
thread reads the request and calls the hook's body subscriber. A `BrokeredWriter` runs on a third thread, which the
exchange thread interrupts and waits for when the exchange ends. The discard of an answer that arrives
after its exchange ended, a cancel whose subscription arrives on a thread warden does not own, a
second body subscriber's refusal, and an upload subscribed after the exchange ended each run on a
short-lived virtual thread that counts against the live call limit until it ends. A cancel whose
subscription arrives on a brokered thread runs there, which can be a thread of another exchange of
the same handler. The live count can therefore exceed the limit by an exchange's own counted threads,
which only what the hook does in that exchange bounds, while new admissions stop at the limit, so a
hook that blocks cannot pile up threads past what its exchanges hold. Every outcome change goes
through one transition, which wakes both threads, and the exchange thread then cancels or discards
whatever answer, body or subscription it holds, bodiless answers included, with its interrupt flag
cleared. Every decision takes the lock that claims the head and issues its write, so the head is out
once claimed, and an upload-side 413 or 408 decided before the claim is answered with its own status.
The answer of a decision and its line are written once that lock is released, and a timeout's on a thread
of its own, so a diagnostics consumer that blocks on a line holds up neither the close nor the timeout of
another exchange. A decision that ends an exchange otherwise than by the hook's answer interrupts the
exchange thread and the upload thread, except the one that decided, so a hook that blocks is not left
behind by a 413, a 408, a client that is gone or a subscriber that failed.
Jetty threads, the timers and the close only decide the outcome and wake those two threads. The first
decision wins, and only the winner writes and completes the request. A hook's throwable reaches no line, response or output stream. A
response the hook gives after it lost is subscribed and cancelled, which ends its upstream exchange.

> `interruptsaHookThatBlocksInHandleWhenItsUploadEndsTheExchange`,
> `handsTheUploadsSubscriberItsErrorOnaThreadItsOwnDecisionDidNotInterrupt`,
> `handsTheUploadsSubscriberItsErrorUninterruptedThoughTheCloseInterruptedItsThread`,
> `closeReturnsWhileTheConsumerHoldsTheLineOfAnExchangeItsGapTimeoutCut`,
> `answerTimeoutOfOneExchangePassesWhileTheConsumerHoldsTheLineOfAnother`,
> `releasesTheLiveCallOfaHookThatKeepsItsUploadSubscriptionWithoutDemand`,
> `cancelsTheBodyOfaBodilessAnswerWhenTheProxyClosesAtItsHead`,
> `answers413ToAnUploadPastTheLimitThatDecidesWhileTheHeadWaitsForTheLock`,
> `countsaCancelThatArrivesOnAnotherThreadAndBlocksInHookCodeAgainstTheLiveCallLimit`,
> `countsaSecondUploadSubscribersRefusalThatBlocksInHookCodeAgainstTheLiveCallLimit`,
> `countsAnUploadSubscribedAfterItsExchangeEndedThatBlocksInHookCodeAgainstTheLiveCallLimit`,
> `cancelsEveryLosingBodyWhosePublisherSleepsInSubscribeEvenWhenTheExchangeThreadWasInterrupted`,
> `answers413ToaChunkedBodyPastTheLimitWhoseDecisionLandsBeforeTheHeadIsWritten`,
> `countsaDiscardThreadStuckInHookCodeAgainstTheLiveCallLimit`,
> `decidesOneOutcomeWhenTheHookAnswersAtTheAnswerTimersInstantAndCancelsEveryLosingBody`,
> `answersWholeWhenTheAnswerTimerFiresBehindTheHead`,
> `runsEveryHookCallbackOnTheAnswerPathOnaBrokeredVirtualThread`,
> `runsTheCancelOfaHookFutureSubclassOnaBrokeredThreadOnTheCloseAndDeparturePaths`,
> `answersEveryHookFailureBeforeTheHeadWith502AndKeepsItsTextOutOfEveryLine`,
> `cutsTheAnswerWhenTheHookFailsAfterItsHead`,
> `decidesOneOutcomeWhileAnUploadDemandIsPending`, `subscribesToaLateAnswersBodyAndCancelsIt`,
> `cancelsTheSentFutureThroughAnsweringAfterTheAnswerTimeout`

**warden subscribes to the body of each answer exactly once.** That holds for each answer that a hook's future completed
with, also when nobody takes the answer any more. The first of completion, error and cancel ends the subscription. A
cancel can still follow an error or a completion and means nothing then, so whoever releases something at the end does it
once. This holds for a late answer, after the close, for a HEAD, a 204 and a 304, and when warden itself fails on the way.
The exchange then ends like one whose hook failed, with 502 before the head and a cut after it. A throw between the
decision of the head and its write, or while a refusal is written, ends the connection without an answer. A second
subscription that the publisher gives is cancelled.

Three things lie outside of it. An answer for a future that warden or the hook has cancelled never reaches warden.
`BrokeredResponse.answering` cancels its body, and a hook that completes a future of its own looks at what `complete`
returned. A publisher that gives no subscription has nothing to end. The end of a late answer, and a cancel whose
subscription comes on a thread that is not warden's, need a thread of their own, so a JVM that can start none leaves them
out.

> `throwBeforeTheHeadAnswers502AndCancelsTheBodyInHandOnce`,
> `throwBehindTheHeadsDecisionCutsTheAnswerAndSubscribesToTheBodyOnce`,
> `throwAtTheWriteOfaTimeoutsAnswerEndsTheConnectionAndGivesTheLiveCallBack`,
> `timerWhoseCancelThrowsKeepsNoBodyInHand`, `callbackThatThrowsGivesTheLiveCallBack`,
> `answerThatComesAfterTheCloseHasItsBodySubscribedAndCancelledOnce`,
> `secondSubscriptionThataPublisherGivesIsCancelledAndTheFirstOneStillAnswers`,
> `subscribesToaLateAnswersBodyAndCancelsIt`, `writesNoBodyForHeadOr204Or304AndCancelsTheBodysSubscription`,
> `discardsTheBodyOfAnAnswerThatArrivesWhileTheCancelIsOnItsWayToTheSentFuture`

**The answer timeout bounds the hook up to its head, the gap timeout bounds its silence after it,
and the connector idle timeout bounds the client.** A pending write to a client that stops reading,
and a pending read from one that stops sending, fail at the fixed connector idle timeout whatever the
upstream's timeouts are, so a slow reader is cut and a silent upload answered 408. The dispatcher
keeps the idle timeout from ending an exchange that waits with nothing pending.

`BrokeredResponse.of` with a byte array answers in the hook's own words, for a refusal for example.

> `ownWordsGoOutAsTheyWereGivenToEverySubscriber`, `answersInTheHooksOwnWords`

A body that fails after the head ends the connection without the last chunk, so the client can tell the answer is
incomplete. warden frames every body it brokers over HTTP/1.1 in chunks, also where the connection closes behind the
answer, because a body that only ends with its connection looks whole when it broke. HTTP/1.0 has no chunks, see
[limits.md](limits.md#who-can-reach-a-brokered-upstream).

> `wholeAnswerDiffersFromaBrokenOneThoughTheConnectionClosesBehindBoth`,
> `realClientReadsTheWholeAnswerAndFailsOnTheBrokenOne`, `answerWithoutaBodyNamesNoTransferEncoding`,
> `refusalOfWardensOwnNamesItsLength`

> `endsTheConnectionWithoutTheLastChunkWhenTheBodyFailsBehindItsFirstBatch`,
> `endsTheConnectionWithoutTheLastChunkWhenTheBodyFailsWhileItsFirstBatchIsStillWritten`,
> `passesEachBatchOfaSlowAnswerOnAtOnceOverLongerThanTheGapTimeout`,
> `givesTheLiveCallBackWhenItsClientLeftBeforeTheHead`,
> `cancelsTheBodyAndGivesTheLiveCallBackWhenItsClientLeftBetweenTwoBatches`

A client that goes away before the head, once its request was read, is noticed only when the answer
timeout passes. Until then the hook's call runs on and holds its live call.

> `answers504WithinTheAnswerTimeoutCancelsTheFutureAndInterruptsaBlockedHook`,
> `cutsaHookSilentAfterItsHeadWithinTheGapTimeout`,
> `gapThatPassedAsItsBatchCameCutsNeitherTheNextWaitNorTheDrainingBody`,
> `delivers200ToaWaitingClientPastTheConnectorIdleTimeout`,
> `cutsaClientThatStopsReadingAtTheConnectorIdleTimeoutWithTheLineOfTheEndedConnection`,
> `answers408ToaSilentUploadAndFailsTheHooksSubscriber`

**A cancel reaches the request the hook sent, and not a renewal before it.** `BrokeredResponse.answering`
passes a cancel on to the future of the JDK client. `BrokeredResponse.answeringAfter` takes what the request
waits for, such as a renewed credential, and the send as two steps. Its cancel reaches the sent request, and one
that comes before the send leaves the renewal running and sends nothing. An answer that arrives when nobody can
take it any more, or that warden cannot frame, has its body cancelled, which ends the upstream exchange.

> `answeringCompletesWithTheSentResponseAndCancelsTheSentFutureWhenCancelled`,
> `cancelReachesTheRequestSentAfterTheRenewal`, `cancelReachesTheRequestWhoseSendWasRunningWhenItCame`,
> `requestWhoseAnswerEndedOtherwiseWhileItsSendRanIsCancelled`,
> `cancelBeforeTheSendLeavesTheRenewalRunningAndSendsNothingAfterIt`,
> `discardsTheBodyOfAnAnswerThatArrivesWhileTheCancelIsOnItsWayToTheSentFuture`,
> `discardsTheBodyOfAnAnswerWardenCannotFrame`, `cancelsTheSendThatFollowedaRenewalAfterTheAnswerTimeout`

**A hook can write its body in plain blocking code.** `BrokeredResponse.writing` sends the head at once and runs a
`BrokeredWriter` on a virtual thread, from the first batch warden asks for. So the writer of an answer nobody takes,
of a HEAD, a 204 or a 304 never runs. A write copies its bytes and waits until the batch before it was written to the
connection. A return ends the body, a throw ends the connection without the last chunk and can lose the last write.
When the exchange ends first, warden interrupts the writer and holds the live call until it returned. That wait has no
bound of its own, as for every other code of a hook, and the close does not wait for it.

An interrupted `HttpClient.send` cancels its request, and an interrupted read closes the body. One case is left. An
answer that arrives between the interrupt and the JDK's own cancel is lost with its body open. Over HTTP/1.1 that is one
connection. Over HTTP/2 it is one stream whose unread bytes count against the window of the shared connection, and
`HttpClient.close()` waits for it. The live call limit does not bound the number. A hook that wants it closed uses
`sendAsync`, waits with `get()`, and on an interrupt cancels the future and, if that came too late, closes the body.

> `writerStartsAtTheFirstRequestAndNeverAfteraCancelBeforeIt`, `writeWaitsForDemandAndCopiesItsBytes`,
> `closeFlushAndAnEmptyWriteAreNoBatchAndNoEnd`, `throwOfTheWriterEndsTheBodyAsaFailure`,
> `refusedDemandInterruptsTheWriterAndIsToldBehindTheBatchUnderWay`, `cancelInterruptsTheWriterAndWaitsForItsReturn`, `cancelledWriteThrowsAndSoDoesEveryLaterOne`,
> `eachWriteReachesTheClientBeforeTheNextAndTheReturnIsTheNormalEnd`,
> `throwAfteraWriteEndsTheConnectionWithoutTheLastChunkAndWithoutItsText`,
> `writerOfAnAnswerWithoutaBodyNeverRuns`, `writerOfAnAnswerThatComesTooLateNeverRuns`,
> `writerThatSwallowsTheInterruptOfTheCloseKeepsItsLiveCallUntilItReturnsAndTheCloseDoesNotWait`

**warden can write a line while the hook is silent.** `withLineInSilence` gives an answer one whole line that the
exchange thread writes between two whole lines of the body, for example a comment in an event stream while the hook
waits for its upstream. It goes out only where the last byte written was a line feed, or before the first byte. After a
carriage return none goes out, because a line feed may follow. A batch that comes while the line is written waits
behind it. Where a body stays in the middle of a line, none goes out.

The gap timeout runs from the moment the last batch was written. A line neither stops nor restarts it, so a hook that
is stuck still ends. Once the hook has given a batch, the gap timeout is off until that batch was written, so a client that
reads late still gets the whole answer, and one that never reads is cut by the connector idle timeout. When the hook is
silent too, the gap timeout may come first.
The line is refused for a body with a `Content-Encoding`, where a line feed can stand anywhere. An upstream's stream
that starts with a byte order mark loses its first line behind any earlier byte, because the mark counts only at the
very start.

> `answerCarriesNoLineUnlessItWasGivenOneAndThenTheVeryLineAndSilence`, `refusesTextThatIsNotOneWholeLine`,
> `refusesaSilenceOutsideItsRange`, `refusesTheLineForaCodedBody`,
> `writesTheLineBeforeTheFirstBatchAndBetweenTwoLinesOfTheBody`, `writesTheLineOnlyBehindaBatchThatEndsWithaLineFeed`,
> `batchWithoutBytesLeavesTheBodyBetweenTwoLines`, `batchAndEndThatComeWhileTheLineIsWrittenFollowItWhole`,
> `endThatComesWhileTheLineIsWrittenFollowsItAndNoLineFollowsTheEnd`,
> `silenceThatPassedAsaBatchCameGivesNoLineBeforeTheNextOne`, `linesDoNotKeepaStuckHookPastTheGapTimeout`, `batchHeldBehindAnUnreadLineKeepsTheGapTimeoutOutOfIt`,
> `failureOfTheHookWhileTheLineIsWrittenCutsTheAnswer`, `clientThatLeavesInaSilenceEndsTheWriter`,
> `payloadThatLeavesInaSilenceEndsTheWriter` on both kernels,
> `closeReturnsWhileaLineIsWrittenAndTheLiveCallComesBackOnceTheWriterReturned`

**A hook that does not end keeps its live call.** A call is live from the hook call until its exchange
has ended and neither its two threads nor its writer is in hook code, so a hook that swallows interrupts holds its count past
its 504 and past the close, and new admissions stop while it does. Close ends every
exchange in flight with `the sandbox proxy closed` and interrupts both threads. An exchange that opens once
the close has begun ends the same way and never calls its hook. The close first ends every open exchange and
then writes their answers and lines, so a consumer that blocks on one line keeps no other exchange from
being ended.

A hook, or the send of `answeringAfter`, that had passed the last look when the close or the timeout came may
still begin. The future either returns is cancelled, and the hook is interrupted. The send runs on a thread
warden does not own, so it is not interrupted. A future whose cancel blocks, or an
upload subscriber whose `onError` blocks, holds its live call until it returns. The outcome says that the
hook's answer was complete, not that the client took the last byte.

> `holdsTheLiveCallCountWhileaHookSwallowsInterruptsPastIts504AndPastClose`,
> `neverCallsTheHookOfAnExchangeThatOpensOnceTheProxyClosed`,
> `closeEndsEveryExchangeWhileTheConsumerHoldsTheLineOfTheFirst`,
> `interruptsAnUploadThreadTheClosePassedBeforeItWasKnown`,
> `endsEveryInFlightExchangeWithTheClosedWordsAndLeavesOnlyHookStuckThreads`,
> `answersAnOrdinaryRequestWhileEveryLiveCallOfaSixteenThreadProxyIsBlocked`

## Claims with no test behind them

`SandboxProxyHandlerChainTest` drives the handler chain over an in-memory connector, for the refusals,
the forwarded headers, the scheme and port and the chain's loopback refusal. `SandboxProxyServerTest`
drives the started server over its TCP and its Unix-domain connector, for everything else in the two
sections above. The decision path's ask arms and address resolution beyond the loopback case have no
test of their own, and the relay is driven end to end by the control-plane rows above. Each claim below is
in the code with nothing failing when it stops being true.

- **That no other place of the machine holds a hook's credential for the payload.** The row above searches the
  payload's environment, the test's own root with the session's log, the arguments of every process the host
  lists, and, from inside, the workspace, the temporary directories and warden's own directories of the session.
  warden is never handed the credential apart from the hook's answer, so there is no other place it could write
  it to. A test would search everything the payload may read.
- **What a hook holds counts against no budget.** The reservation of a session covers its proxy. The
  connections, threads and buffers a hook uses to reach its upstream are the consumer's, up to the live call
  limit and the request body limit of each upstream. A test would compare a launch's reservation with and
  without a bound upstream.
- **That the SBPL clause refuses a host off this machine and a lookup through the system resolver on
  macOS.** Another loopback port and an address of this machine off loopback are held above. A test
  would need an origin off the machine, or a name server the guest's resolver sends a domain to, and
  the guests are provisioned with neither, see [macos-seatbelt.md](macos-seatbelt.md).
- **Other ways to name a proxy.** git's `http.proxy` through `GIT_CONFIG_*`, `npm_config_registry` and
  `PIP_INDEX_URL` name a proxy or another destination without a `_proxy` variable, so warden does not
  remove them. npm's and pip's own proxy settings, `npm_config_proxy`, `npm_config_https_proxy` and
  `PIP_PROXY`, end in `_proxy` and are removed with the rest. Each can only steer a client into a
  connection the kernel route refuses. `CURL_HOME`, whose `.curlrc` can name a proxy, and `WGETRC` do
  the same for curl and wget. On both kernels a test holds that a `.curlrc` naming a remote proxy or
  another loopback port gets a refused connection, with a host listener that records nothing, and on
  Linux another holds the same for `WGETRC`:
  `leavesCurlSteeredByCurlHomeOnlyTheRouteTheKernelRefusesWhetherItNamesRemoteOrLoopback`,
  `leavesCurlAndWgetSteeredByTheirOwnConfigurationOnlyTheRouteTheKernelRefuses`,
  `dropsEveryInheritedProxySettingInAnyCase`, `refusesTheDirectAttemptOfaClientItsOwnConfigurationSteersOffTheProxy`.
  The other variables are not held.
- **The clients named above, through a real launch.** Node 24's fetch and https module and Bun 1.4's
  fetch reach an allowed https and http host through the proxy and get its refusal for a denied one,
  and Node's https module exits after a refused tunnel. Each was measured once in the Linux guest
  with a downloaded Node and Bun. The guests provision neither, so no gate runs them.
- **What the clients send for a name outside ASCII, through a real launch.** Measured in both guests
  with a deny and an allow on each spelling: Apple's curl and git on macOS send the host raw, and git
  sends several requests on one kept-alive connection, each decided. curl and git on Linux, through
  libidn2, send no request at all for a name with a Hangul or Khmer filler, and wget sends it escaped
  in the target and raw in `Host`. No test in the repository launches these clients.
- **That a blocked lookup costs no more than its descriptor and a carrier thread.** Lookups run on
  virtual threads, so a lookup blocked in the JDK's resolver pins one of the JVM's carriers, of which
  there are at most 256, and its descriptor is not in the session's budget. Nothing bounds how many
  lookups the sessions of one JVM run at once.
- **The 600-second idle lifetime.** Measured once on the macOS host with a probe, not held by a test.
- **`ASK` on an unmatched host rather than `DENY`.** With no handler wired both fold to the same
  answer, so nothing distinguishes them.
- **DNS rebinding protection beyond loopback through the production lookup**: connecting to the
  validated address, and each of the three ranges the JDK predicates miss as an address of its own.
  The lookup seam holds resolving once and rejecting on any returned address. A test would resolve
  a fixture name to each range and assert the refusal, with a public address as the control.
- **Code no test tells apart from its alternative.** Each of these rests on reading the code. The
  ASCII boundary of a host spelling sits at 0x80, and
  U+0080 is refused on either side of it. The deny spellings skip ICU for a label that is no
  Punycode, and the raw host layer skips a head that is all ASCII, two shortcuts that answer as the
  full path does. A tunnel's socket sets `TCP_NODELAY` as Jetty's own connect step does. The raw host
  endpoint calls a reader back at once when the client has ended. Closing the proxy closes its
  lookups before it stops the server, and no test tells that order from the other one, because the
  lookups still end when they are closed either way. A tunnel still connecting at close writes its `failed-without-answer` line from the
  close, and the client gets no answer. A connect failure Jetty reported after that would find the
  tunnel already ended by the close and write nothing, so the tunnel keeps one line. Jetty reported
  no such failure in any run, so that guard goes unseen. The close ends every exchange still waiting
  by failing it after writing its line, and the client gets no answer whether or not it is failed,
  because the stop closes the connection, so leaving a tunnel's or a forward's exchange unfailed goes unseen, its line already written. The deny key reads the Unicode 3.2 form of five ideographs, all assigned in 3.2 and none
  ASCII, so no IDNA 2003 flag, unassigned code points or the STD3 rules, changes it. The raw layer
  reads no more of a method or a target than the bound can show, and reading the whole of either
  writes the same line. An exchange that reached neither the first handler nor the error handler
  would leave the exchange numbers behind the layer's head numbers. Jetty sent every head it parsed to
  one of the two in every run, so no test shows what a line would then name. Jetty refuses a CONNECT whose target has no authority before it builds a request,
  so no reading of Jetty's pairs CONNECT with a path, and the guard that names such a reading no target
  goes unseen. A client that went away is seen by its input being shut, which a closed endpoint also
  reports, so the separate check for a closed endpoint goes unseen unless the raw layer still holds
  bytes the client sent. A chunk line longer than the raw layer's limit is refused by Jetty before any
  later head, so whether the layer would count it as a head goes unseen. An interface that is down
  holds no address the tests could bind, on loopback or off it. A host whose mapped form carries `%` or a
  bracket is refused by the ASCII reading after the mapped check as surely as by that check. An ask the closing proxy cannot
  start is decided `DENY` at once, and its exchange then ends unanswered as every exchange does once
  the proxy closes, because closing marks the decisions closed before it stops the ask threads. The raw host layer counts a body whose transfer codings end in another coding than
  `chunked`, whose `Content-Length` carries a sign, or whose chunk line carries junk after its size,
  and Jetty forwards nothing pipelined behind such a request, which
  `forwardsNothingPipelinedBehindaRequestWhoseFramingJettyRefuses` holds, so the layer's reading of
  what follows never reaches a handler. A raw host the layer rewrites is never an IPv6 literal,
  because a mapped colon is refused, so its bracketed and plain spellings agree. Closing the proxy
  marks its lookups closed under a lock, so a lookup that checked before the mark connects before
  close goes on. No test opens that window on demand, so dropping the lock goes unseen. On macOS a second
  binding of an address the proxy holds is refused whether or not either reuses the address, and the
  proxy's own reuse options on its specific holds are read back and held off by
  `holdsEveryOtherLoopbackAddressBoundWithoutListeningAndWithoutReuse`.
- **A client that leaves while the proxy waits for the origin's 100 Continue.** The proxy forwards
  `Expect: 100-continue` and does not answer 100 itself, so as not to change how the protocol is
  forwarded, and reads none of the client's body until the origin answers. With no body read pending,
  nothing reads the client's connection, so its leaving is not seen. Its one line then comes only
  once the origin answers, at the idle timeout or at the close, which writes
  `failed-without-answer the sandbox proxy closed`. curl sends that header for a large upload.
  `writesOneLineByTheCloseForaClientThatLeavesWhileTheProxyWaitsForTheOrigins100` holds the line by
  the close. The idle timeout is five minutes, past what a test waits.
- **The statuses Jetty generates beyond the five driven above.** The error handler answers every
  status alike.
- **The idle timeouts, upstream included, and the ask timeout's property, fallback, lower bound and
  malformed-value failure.**
- **How often an upload reset costs the client its answer.** In the Linux and macOS 26 guests, 200
  runs per client of a 413 and a 256 KiB upload, Linux lost 21 to 42 over the TCP listener for curl,
  curl with `Expect`, a raw client, http.client, requests, perl and wget, 19 to 41 through a session
  and 39 to 47 over the Unix socket for curl and a raw client. macOS lost 7 to 17 over the TCP
  listener for the same clients but requests, 0 to 4 through a session and 4 to 16 over the Unix
  socket. Node's fetch lost 7 over the TCP listener and 2 through a session. A direct connection lost
  none. A test would compare the loss through the proxy with a direct connection over many runs.
