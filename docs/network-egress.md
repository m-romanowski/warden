# Network egress

Egress leaves a sandbox through one local forward proxy and nothing else. The proxy decides per host
from the caller's own rule list, and a kernel boundary is what makes it the only route: bwrap's
`--unshare-net` on Linux, an SBPL profile pinning outbound traffic to the proxy's port on macOS, see
[linux-apparmor.md](linux-apparmor.md) and [macos-seatbelt.md](macos-seatbelt.md).

This is the most thinly held stack in the repository. Most of what this page says has no test, and
the last section says which.

## The proxy is the boundary, the environment variables are not

`HTTP_PROXY` and `HTTPS_PROXY` are a convention a subprocess can ignore, through a raw socket, a
`--noproxy` flag or a runtime that never reads them. Only the upper-case names are set, and curl, for
one, does not read `HTTP_PROXY` for a plain `http` URL, so such a request goes direct. What enforces
is that no other route exists: inside the network namespace only loopback exists, and the only way
off it is the bridge into the proxy. On Linux the variables point at the in-sandbox bridge port rather
than at the proxy's own host-side port.

A launch with no network rules fails to reach `http://example.com` with curl. Since curl goes direct
there, that holds the half that no direct route exists, not the proxy's decision, and with no positive
control a payload that failed for any other reason would pass it too.

> `isolatesNetworkEgressThroughTheFullBwrapAppArmorChain`

## Two one-way bridges, bound by the host

Loopback TCP does not cross a network-namespace boundary, so on Linux both directions cross it over
a Unix domain socket bind-mounted into the sandbox. There are two because the directions are
different boundaries. Egress runs outward, through a second connector on the same proxy server and
so through the same decisions. The control plane runs inward, through a relay that accepts the
caller's own loopback TCP and pumps it to a socket exposing the payload's own port. One shared bridge
would put the caller's inbound traffic through the handlers that decide egress.

The host binds both sockets before the sandbox exists, and the sandbox reaches them through a
read-only mount, so it cannot unlink them. That it cannot replace one is unheld. A socket the sandbox
created on a writable mount could be swapped for a symbolic link that the unconfined side would then
follow.

Every program the bridge script runs, socat and sleep, is named by the absolute path warden resolved
on its own PATH and bound read-only after the caller's mounts. Everything else the script calls is a
dash builtin, looked up through a PATH warden fixes. A payload PATH in the script would run a file the
payload wrote with the plumbing's rights, also in place of a builtin, because dash searches an entry
placed before `%builtin` ahead of its own `[` and `echo`. Nothing in the bridge script stops the
socats it backgrounds, because its exec replaces the shell that owns them: their lifetime is the pid
namespace, which the kernel tears down with its init.

On macOS there is no namespace and no bridge: the proxy's loopback port is reached directly, and the
control-plane port is watched by a guard, see [macos-seatbelt.md](macos-seatbelt.md).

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
`TERM`, `COLORTERM`, `TZ` and nine locale names, plus whatever `inheritEnvironment` adds. Nothing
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
- `NO_PROXY` is never inherited. On Linux a payload whose client honours `HTTP_PROXY` then sends a
  request for its own loopback server to warden's proxy, which refuses it with 403, and
  `environment("NO_PROXY", "127.0.0.1,localhost")` lets it go direct. On macOS the profile pins
  outbound traffic to the proxy, so such a request reaches nothing else either way.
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
  `launchOfCapturedLiveInitWritesOneByteToItsSandboxAfterTheStartedReport` holds the order.

> `everyPlumbingProcessHoldsOnlyTheFixedEnvironmentAndTheBridgeScriptNoValue`,
> `callerNamesNoShellTakesAsVariablesRefuseNoLaunchAndReachNoPayload`,
> `commandsPlantedBeforeBuiltinsOnTheCallersPathRunOnlyInThePayload`,
> `valuesOfTheJvmAndOfTheCallerRestInNoFileNoCommandLineNoLogAndNoDiagnosticsLineWhileTheLoaderWaitsAndWhileThePayloadRuns`,
> `outerAndInitBwrapAndOneBridgeWithItsForksHoldTheEnvironmentsDescriptorBeforeThePayloadNeverSocatOrSleepAndNoProcessOnceItRuns`,
> `hardFileSizeLimitBelowTheEnvironmentRefusesTheLaunchNamingIt`,
> `payloadGetsTheDirectoryAndPwdBwrapPicksForTheCallersSpellingOfTheWorkingDirectory`,
> `launcherKilledWhileItsStartIsHeldRunsNoPayloadAndItsSandboxEnds`,
> `bwrapOfAnotherMachineIsRefusedBeforeAnyProcessStarts`,
> `PayloadLoaderBinaryTest` and `PayloadLoaderTest` for the program alone

## A session answers a bounded number of control-plane requests

The bridge opens a fixed number of connections and the relay pairs one of them per request, so a
session answers exactly that many control-plane requests, and the ones after it block until their own
timeout. Each bridged connection runs in a reconnect loop, which does not lift the ceiling, and the
cause is open. The test drives
the real relay end to end and fails if the ceiling moves in either direction.

> `answersAsManyControlPlaneRequestsAsItHasBridgedConnectionsAndThenStops`

## The decision path

One path answers both CONNECT and plain HTTP, so there are not two decisions to keep aligned. The
first rule whose host and port match decides. An unmatched host resolves to `ASK` rather than `DENY`,
because a proxy, unlike a syscall, can wait for an operator. With no ask handler, a handler that
fails, or an ask that times out, the answer is `DENY`, never `ALLOW`. A denial answers 403 rather than
407, because a client reads 407 as "retry with credentials" rather than "blocked by policy".

A rule names an exact host, a `*.suffix` that matches strictly below the suffix, or `*`, with case
folded and an optional port. A hostname has no directory boundary, so the filesystem glob language
would add nothing a real allowlist entry needs.

> `theAnyHostPatternMatchesEveryHost`, `theSubdomainPatternMatchesBelowItsSuffix`,
> `theSubdomainPatternMatchesNeitherApexNorSuffixImpostor`, `anExactPatternMatchesOnlyItself`,
> `matchingIgnoresCase`

## CONNECT and plain HTTP

The CONNECT hook is overridden rather than the general request handler, because the decision may be a
live ask, and the boolean destination check cannot answer "pending". Once the decision is `ALLOW`,
Jetty's own connect hook is re-entered rather than the success path rebuilt, because the tunnel setup
sits behind a private field, and the destination check is primed for that one re-entrant call. The
connect target is parsed with port 80 as the default and the decision is made on that pair. Jetty's
re-entered hook parses the same string again and the primed check answers yes whatever it is handed,
so the decision and the connection agree only while both parses default to the same port.

Plain HTTP needs its own check, since the connect handler authorizes tunnels only. A request whose URI
carries no host is denied outright. The logged target leaves the query string out, because some
providers pass API keys as query parameters.

## Resolve once, validate, then connect

Both paths resolve a host once, refuse it if **any** resolved address is loopback, private, link-local,
wildcard or multicast, and connect to the address that was validated rather than to the name.
Resolving again at connect time would reopen DNS rebinding, where an authoritative server answers with
a public address for the check and a private one for the connection. Rejecting on any address means a
host with mixed records is not decided by which record a call happened to use. The JDK's predicates
miss carrier-grade NAT, the benchmarking range and IPv6 unique local addresses, which are tested by
their own prefixes. The forward path needs its own resolver on the client the proxy handler
configures, because the tunnel's hook does not reach it.

## Timeouts and teardown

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
The relay does not track in-flight connections: they are short request and response cycles, and
closing the listener and the sandboxed process breaks the socket side of each, which ends both pumps.

## Claims with no test behind them

No test class covers the proxy server, either proxy handler, the decision path, the rule resolver or
address resolution. The host matcher is the one tested class in this stack, the relay is driven end to
end by the ceiling test above, and the end-to-end launches reach the rest only through their
default-deny behaviour. Each claim below is in the code with nothing failing when it stops being true.

- **That the SBPL clause is the only route out on macOS.** That the proxy's port is reachable is
  held, by a TLS handshake started against a listener on it. That nothing else is reachable is not,
  see [macos-seatbelt.md](macos-seatbelt.md).
- **The fail-closed fallback, arm by arm.** A launch with no handler wired is reached end to end. A
  handler that throws and a handler that never answers within the ask timeout are not. A test would
  wire each and assert `DENY`, which is also the only way to pin that a timeout never falls back to
  `ALLOW`.
- **`ASK` on an unmatched host rather than `DENY`.** With no handler wired both fold to the same
  answer, so nothing distinguishes them.
- **DNS rebinding protection**: resolving once, connecting to the validated address, rejecting on any
  resolved address, and each of the three ranges the JDK predicates miss. A test would resolve a
  fixture name to each range and assert the refusal, with a public address as the control.
- **That the forward path has rebinding protection at all.** Removing its resolver override would be
  silent.
- **403 rather than 407 on a denial, and the query string left out of the log.**
- **That the decision and the connection agree on the port.** It rests on two parses defaulting
  alike. A test would CONNECT to a host with no port under a rule naming port 80 and another naming
  443, and assert which one decides.
- **The idle timeouts, upstream included, and the ask timeout's property, fallback, lower bound and
  malformed-value failure.**
- **Teardown without in-flight tracking.** A test would close a launch with a relayed request in
  flight and assert both pumps end.
