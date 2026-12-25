# Upcoming major release: terminal compatibility

Version numbers are assigned by CI. These notes do not change the project version.

`ALLOW_EXCEPTION` now also locks the directories above its path. The payload can no longer rename,
remove, replace or create them, on Linux nor change their mode or owner, whatever else the rules grant
there, and on macOS `clonefile` of one is refused. A missing one in the caller's content has to be
created outside the session. On Linux those in a filesystem the launch creates already exist, with mode
0755, those of a linked sandbox root's resolved name included. The launch reports what is missing, and
an exception whose path is above another one. What stays open is in
[limits.md](limits.md#the-directories-above-an-exception). A rule list without an exception behaves as
before.

**New in this release:** a deny pattern that spells a directory, such as `**/locked/inner/**`, puts a lock on
every directory named `locked`, at any depth, while an exact path puts one only on the directories above it.
No directory of that name can be renamed or removed, and on Linux none can be created either, so
`mkdir node_modules/x/locked` fails there and works on macOS. In 4.0.0 one `mv` of that directory took a
covered file out of the rule. What such a lock is for is in
[rule-model.md](rule-model.md#what-a-deny-or-exception-costs-above-its-target).

With a common directory name that lock refuses ordinary work, `git clone` on Linux included. A deny that names
`WRITE` alone can give it up with `FilesystemRule.lettingItsDirectoriesMove()`. Name the places that matter by
their exact paths beside it, see [rule-model.md](rule-model.md#a-write-deny-whose-directories-may-move).
`FilesystemRule` has a fifth component for that, `patternDirectories`. The constructor with four arguments
stays and holds the directories. A record pattern over the rule needs the fifth component, and a stored rule read
back through the constructor with five arguments needs a value for it, since `null` is refused.

`SandboxRuleRejectedException` says with `reason()` why a rule, a mount or the root was refused. Its constructor needs
that reason as a third argument, and the one with two arguments is gone. What to do about each reason stands at
`SandboxRuleRejectedReason`. `PATH_UNRESOLVABLE` is never answered by leaving a deny out, and
`PATH_RESOLVES_ELSEWHERE` never by passing on the resolved name unseen.

> `directoryThePatternSpellsCannotBeMovedAwayFromItsDeny`,
> `unrelatedDirectoryOfThatNameStaysWhereItIsAndOnLinuxCannotBeMade`,
> `gitCloneBringsDirectoryOfThePinnedNameWhereItCanBeMade`

On Linux a session loads four AppArmor profiles, and a payload's label has a fourth member,
`warden-denies-<id>`. A launcher in an AppArmor profile of its own needs its `signal` rule for that label
too. The policy helper has contract 7, so the install step has to run again before the first launch. A long
deny list compiles in under three seconds where it took half a minute, and each open of a file costs a third of
a microsecond more, see
[decisions.md](decisions.md#the-denies-compile-in-a-profile-of-their-own).

`SandboxLaunchRequest` adds explicit terminal mode, an embedded-terminal starter and the
`SandboxLaunchRequest.ownPtyReadingUsersTerminalsAllowed` record component. Callers constructing the record directly
must supply the new components. Builders default to NONE and a disabled own-PTY option.

NONE keeps pipe stdin and a required output log, detaches from the launcher session, and no
longer grants `/dev/tty`, named terminal devices or PTY allocation. An application that previously
opened `/dev/tty` under NONE breaks. Use INHERIT or the public EMBEDDED backend when the application
needs the supplied terminal. INHERIT does not require a log and currently refuses on Linux because
its shared foreground group could signal the launcher JVM.

Creating additional PTYs requires `allowOwnPtyReadingUsersTerminals(true)` separately from terminal
attachment. macOS currently refuses this option before allocating launch resources, in every mode:
no safe terminal-isolation model has been measured. The experimental implementation let writes and
control affect outside sessions. Its unchanged code and tests remain on the non-release ref
`experiment/macos-own-pty` at `5ba6f7c`. The option's accepted price includes reading and consuming
other terminals' input, including later terminals. Removing the refusal needs kernel evidence,
independent reviews and an operator release decision. The default NONE compatibility break above
is unaffected by the refusal.

The generated macOS profile appends a character-device ceiling after caller filesystem clauses,
including exceptions, while leaving bootstrap device permissions subject to caller restrictions.
Only the selected terminal permissions are appended afterwards.
The intended restriction on arbitrary character-device grants is an additional compatibility
cost that needs review before release. The offline review adds an explicit `/dev/zero` write-grant matrix and a
caller read-deny preservation matrix through the public launcher. The first run found all six
read denies undone by late bootstrap restoration. That restoration has been removed. The corrected
ceiling passed all six read-deny rows and retained all twelve write refusals on `02c89f5`.
Generated clause order alone does not establish precedence for other device operations. The compatibility cost remains
subject to review. Preserving caller device refusals does not accept that cost.

On Linux the disabled option masks private PTY allocation endpoints. Enabling it retains bwrap's
private devpts. This change requires the Linux kernel verification in
[the handoff](macos-terminal-verification.md). The option never binds the host's devpts into the
sandbox.

The [kernel verification handoff](macos-terminal-verification.md) is a release checklist, not a
claim that the outstanding cases have passed.

`SandboxedProcess.embeddedTerminalControl()` adds an optional stop-state/group-resume capability.
Only EMBEDDED exposes it. It does not suspend the external JVM job. Close invalidates resume and
continues a verified stopped group before TERM. The direct and inner-shell rows pass in guests on
both platforms. The identified fast-fg
INHERIT race is corrected by distinguishing the existing resumer's CONT from a kernel-reported
external sender while checking foreground ownership. Every macOS session gets `same-sandbox`
signalling through package-private
settings. Terminal mode does not change it and there is no public signal-grant option.
Linux EMBEDDED launch now verifies group-pidfd capability before public handover;
its stop/continue contract requires arm64/x64, kernel 6.9+ and JDK FFM
native access for warden-core (classpath flag `--enable-native-access=ALL-UNNAMED`). There is no
new helper process or JNI dependency. See [the control contract](embedded-terminal-control.md).

In Linux EMBEDDED warden's payload loader establishes a non-orphaned foreground job group once
the launch lets the payload go, then execs `LinuxHostTools.shell`, which execs the requested
command directly. There is no additional persistent wrapper and no particular shell is required.
This enables default SIGTSTP for direct applications such as OpenCode while preserving the public
state/resume contract.

An interrupt of the thread that calls `launch` before the payload is handed over now refuses the
launch with `SandboxLaunchInterruptedException` and releases what it built. On macOS a payload
that already started under its profile, which it can once the session's monitor enrolled its
root, is stopped. warden 4 let such a launch go on to its outcome and kept the flag. An embedder
that cancels a launch task closes what that task's launch returned.

On Linux an EMBEDDED session ends with the JVM only when the process that forks the command ends
with it, since bwrap's `--die-with-parent` follows the forking thread. `EmbeddedTerminalStarter`
says what that asks of the backend.

`SandboxTimeouts` has a thirteenth component, `SandboxTimeouts.macOsProfileCheck`, the bound on the macOS profile
check that runs before the payload starts, 10 s by default. Callers constructing the record
directly must supply it. `SandboxTimeouts.defaults()` and `SandboxTimeouts.withMacOsProfileCheck` supply and change it.

A macOS payload gets `WARDEN_SOCKET_DIR`, its session's own socket directory, and its profile
lets it bind Unix sockets only inside that directory. A payload that bound a Unix socket anywhere
else, under its working directory or the temporary directory for example, breaks and has to bind
under `WARDEN_SOCKET_DIR` instead. See [the session socket directory](macos-seatbelt.md).

macOS launches in every terminal mode now require native access for warden-core (classpath:
`--enable-native-access=ALL-UNNAMED`). The JVM uses private libproc/libsandbox APIs for process
identity, signature inspection and audit-token signalling. Unsupported capability refuses before
payload exec. No production helper is added. Close and force termination now include matching
unobserved detached processes. A new launch reclaims abandoned records under the same verified P.
This changes the previous no-automatic-sweep behavior and reserves `m-owner-v1`, `m-control/` and
random `m-<32 hex>` ownership entries in the socket directory. See
[the ownership contract, probability bound and measured ABI](macos-session-ownership.md).

That cleanup sends each member only KILL, to the token of a fresh read, and never STOP or CONT.
Pre-release builds of this major stopped each member first. Their refusals "macOS session stop of
pid=N was not acknowledged before its cleanup deadline", "macOS session signature changed under the
stopped process identity" and "before stop acknowledgement", and the STOP, CONT and KILL variants of
"macOS verified process ... refused errno=N", are gone. The pid that the stop refusal named is now
named by the deadline refusal, "macOS session cleanup did not reach an empty session before its
deadline", which lists by pid every member its last scan signalled ("signalled [pid=N]") or found
with a stale token ("found a stale token for [pid=N]"), then the processes it could not decide.
A member seen under another effective uid, a member whose signature changed under a verified
process identity and a member whose KILL the kernel refused no longer end the scan at once. Each is
a sighting: the scan finishes, later scans still kill the other members, and once only sighted
members are left the refusal starts with "macOS verified session process " and names every sighting
by pid and unique ID, separated by commas, as "changed its effective uid from A to B", "changed its
signature under a verified process identity" or "refused its KILL with errno=N". The deadline
refusal and any inspection refusal during cleanup carry the sightings recorded before them. The
cleanup diagnostics line no longer carries `stop-retries=`.

On macOS a session monitor that refuses a stop pass-through on its own, such as a resumer fork that
gets `EAGAIN` at the process limit, reports the reason as a diagnostics line starting with
`macOS session monitor:`. `close()` reports only the outcome of the close, so it no longer throws
that refusal. A close that really fails, such as a monitor error or a missing cleanup
acknowledgement, still throws.

On macOS a session monitor that ends on a hangup of the user's terminal now acknowledges its
cleanup. A launcher that ignores or handles SIGHUP therefore closes such a session without an
exception, and its proxy stops. For INHERIT the monitor first reports the hangup as a diagnostics
line starting with `macOS session monitor: Terminal hung up`. A hangup is the usual way the
terminal goes away, as when its window is closed.

On macOS an INHERIT session whose terminal is revoked before the launcher closes it ends the way a
hangup does, and `close()` returns. The monitor reports the revocation as a diagnostics line starting
with `macOS session monitor: Terminal revoked`. Both lines name the payload's state when the monitor
saw the end: after it ended, while it was stopped and handed to the shell, while it was stopped
outside a pass-through, or while it ran. A session reports at most one of the two. Pre-release
builds of this major refused instead, with "Terminal revoked during stop pass-through" and later
"Terminal revoked before the launcher closed the session", and `close()` threw it. That refusal is
gone, and a caller that matched it on the close's exception reads the diagnostics line instead. One
window remains: a revocation that lands between the monitor's successful read of the terminal and
its next `terminal()` or mode read takes the error path, with the same cleanup and CLOSED, and
`close()` throws. If the payload had just ended there, its exit status is lost as well.

The sandbox proxy's threads, Jetty's pool and its two schedulers, are now daemon threads. A launch
that is never closed therefore no longer keeps the consumer's JVM alive: once its main thread
returns and no thread of its own holds it, the JVM ends, and the session ends as on any JVM exit. A
consumer that relied on an open launch to keep the JVM running keeps a thread of its own or waits on
the process before it returns. On macOS what a close whose end stays unconfirmed keeps, the proxy and
its holds and the budget reservation, likewise lasts while the JVM lives and no longer holds it.

`SandboxTimeouts` has a fourteenth component, `SandboxTimeouts.controlPlanePortWait`, empty by default. Callers
constructing the record directly must supply it. `SandboxTimeouts.withControlPlanePortWait` sets it. No launch reads
it at this version, on either platform.

**Coming from 4.0.0 on Ubuntu, look at the directories of your own tools first.** `bwrap`, `socat`, `sleep` and the shell may
lie in a tree of the user with their sha256, and neither the file nor a directory on the whole way may have group or world
write. Ubuntu gives a user with a group of his own the umask 0002, which makes each new directory with group write, so the
first launch is refused. Take that write away with `chmod go-w` on the path that `SandboxHostNotReadyException.path()`
names, one after the other, or make them with a umask of 0022.

A launch on a host that is not set up now throws `SandboxHostNotReadyException`, which extends
`SandboxEstablishmentException`, so an existing catch goes on working. Its `reason()` is a `SandboxHostNotReadyReason`:
`NOT_INSTALLED`, `INSTALLED_FOR_ANOTHER_USER`, `OTHER_CONTRACT` with `installedContract()` and `requiredContract()`,
`INSTALLATION_ALTERED`, `SUDO_GRANT_MISSING`, `HOST_TOOL_MISSING`, `HOST_TOOL_CHANGED` or `HOST_TOOL_REFUSED`. macOS throws
the last three only. `HOST_TOOL_REFUSED` says that the way to a program is open to others, and `chmod go-w` can be the answer.
`HOST_TOOL_CHANGED` says that the program is not the one that was meant, and neither chmod nor its new sha256 is the answer: a
program of an earlier session may have written it.
A missing policy helper now names the install step, where it was reported as a host tool that does not exist. The refusal of
a copied tool with another sha256 no longer prints the one it found.

The API adds four types. `SandboxCleanupIncompleteException` names, as a set of `SandboxResource`, what a close whose
end is confirmed could not release. `SandboxControlPlanePortHeldException` and `SandboxShuttingDownException` extend
`SandboxEstablishmentException`. A hinted macOS launch throws `SandboxControlPlanePortHeldException` (below), and a
macOS launch throws `SandboxShuttingDownException` when it reaches its payload start once warden's shutdown hook has
started closing sessions, or when the JVM refuses warden's shutdown hook (below). `SandboxEndUnconfirmedReason` adds
`MEMBERS_NOT_ENDED`, which a macOS close reports, so an exhaustive switch over it no longer compiles.
`SandboxEndUnconfirmedException`'s message names the "session root pid" where it named the "pid-namespace init", and
ends with the pids left, at most sixteen of them. Its new `pids()` returns every one. Its serialized form changed, so a
stream written by an earlier version is refused when it is read.

A macOS close now throws both exceptions. It throws `SandboxEndUnconfirmedException` with `MEMBERS_NOT_ENDED` when its
last scan left processes it could not show ended, and then keeps the proxy, its port holds, the session directory and
the session's lock until a later close confirms the end. It throws `SandboxCleanupIncompleteException` when the end is
confirmed and a release failed. A macOS stop that threw, with the end confirmed, is a diagnostics line. On macOS
`destroyForcibly` throws `SandboxEndUnconfirmedException` when it cannot confirm the end, where the reaper's own
exception escaped before. A macOS close that ends unfinished keeps the session's delivery thread, a virtual thread,
until a later close releases the session, and that thread delivers the later close's lines. A macOS close
called from inside the same close on the same thread throws `IllegalStateException`, a close on another
thread waits for it, and a close called from the delivery of its lines repeats its verdict.

On Linux a close whose end is confirmed and whose release left a resource behind now throws
`SandboxCleanupIncompleteException`, naming the resources, in place of the raw release failure, which it carries as
suppressed. A close whose end is not confirmed remembers the resources and the first confirmed close names them, once.
A later close kills and looks again while the end is not confirmed. Of the release it retries only the proxy, and only
while its stop fails. A stop of the payload that threw an exception and whose end was confirmed is now a
diagnostics line, not a throw. A close called from inside the same close, on the same thread, throws `IllegalStateException`. A close called from the delivery of that close's diagnostics repeats its
verdict. The closing thread delivers its own lines after the close, and when closes overlap, the last of them to end
delivers the lines they share.

`SandboxTimeouts` has a fifteenth component, `SandboxTimeouts.diagnosticsStall`, 10 s by default and between
`MINIMUM_DIAGNOSTICS_STALL` (1 s) and `MAXIMUM_DIAGNOSTICS_STALL` (10 min). Callers constructing the record directly
must supply it. `SandboxTimeouts.withDiagnosticsStall` sets it. On macOS it bounds how long one call of the diagnostics
consumer may run before another thread that waits to deliver a line takes over, so a stalled consumer call holds back
no other call's lines. It counts only time inside consumer calls. Linux does not read it.

`SandboxTimeouts` has three more components, `portKeeperRelease` (2 s by default, between 50 ms and 10 min),
`portKeeperReleasePoll` (50 ms, between 5 ms and 500 ms) and `portKeeperStart` (10 s, between 1 s and 10 min), each
with its `with` method and its `DEFAULT_`, `MINIMUM_` and `MAXIMUM_` constants. Callers constructing the record directly
must supply them. On macOS `portKeeperRelease` is counted into the derived `controlPlanePortWait`.

`SandboxTimeouts` has a nineteenth component, `shutdownWait` (10 s by default, between 1 s and 2 min), with
`withShutdownWait` and its `DEFAULT_`, `MINIMUM_` and `MAXIMUM_` constants. Callers constructing the record directly
must supply it. On macOS warden's shutdown hook returns within the largest `shutdownWait` among the sessions open when
it starts closing them, so it holds a JVM exit with an open session for at most that long. What is still running then
ends with the JVM, and the next launch on the same session root reclaims it. A launch that reaches its payload start
once warden's shutdown hook has started closing sessions, or whose JVM refuses warden's shutdown hook, throws
`SandboxShuttingDownException` and starts no payload, with the cleanup failures of the refused launch suppressed onto
it. `shutdownWait` also feeds the derived `controlPlanePortWait`. Linux does not read it.

`SandboxTimeouts` has a twenty-first component, `controlPlanePairingWait` (10 s by default, between 1 s and 10 min),
with `withControlPlanePairingWait` and its `DEFAULT_`, `MINIMUM_` and `MAXIMUM_` constants. Callers constructing the
record directly must supply it. On Linux a control-plane caller waits that long for one of the bridge's
connections and is closed with no byte when none frees. Before, such a caller waited without a limit. macOS
does not read it.

`SandboxLimits` is a new type, set with `SandboxLaunchRequestBuilder.limits`. It bounds what one session may hold of
the host: `proxyConnections` (256 by default, between 1 and 8192) client connections of the proxy at once,
`proxyThreads` (32, between 16 and 256) threads of the proxy, and `controlPlaneConnections` (4, between 1 and 50)
control-plane callers a Linux session serves at once. Each has its `with` method and its constants. macOS does not
read the last one. A launch reserves descriptors and threads for its limits, and one whose reservation passes the half
of the host's ceilings kept for sessions is refused with a `SandboxEstablishmentException` that names the limits to
lower.

On Linux the number of control-plane callers served at once was fixed at four for the bridge, and a payload that
connected to the control socket itself was served past it. The relay now holds the number itself, also at the default
of 4, so a payload can no longer be paired past the setting. The bridge's own connections come first and count too, so
a payload that connects to the control socket itself must also listen on its hinted port and end the connections it
gets there. Raising `controlPlaneConnections` does not help a payload that does not listen, because the bridge opens as
many connections more.

On Linux a bridged control-plane connection is used again after its caller ends, where a session stopped answering
after four requests to a payload that did not close the connections itself. Closing the session gives the
control-plane exchanges still running up to `SandboxTimeouts.controlPlaneRelayDrain` to finish, without waiting for
them itself, and then closes them, with a reset for a caller that was not handed the whole answer. Before, a caller
that did not read kept its connection without a limit. The relay writes a diagnostics line for a caller it discarded
ended bridged connections for, with the least number of them.

Every macOS launch now starts a port keeper, a `/usr/bin/perl` process outside the sandbox that holds the proxy's port
and, for a hinted launch, the control-plane port, after the JVM dies, until the next launch's sweep of the same session
root releases it. A hinted launch holds the control-plane port on fe80::1 on lo0 for the session's life. It refuses with
`SandboxControlPlanePortHeldException`, naming the holder it found, when that port is in use on fe80::1 on lo0, on
127.0.0.1 or on ::1, a TIME_WAIT excepted. It refuses with `SandboxEstablishmentException` when the port cannot be bound
on fe80::1 on lo0 for any other reason, on a host without that address and for port 9, where macOS answered EACCES.

On macOS the diagnostics consumer is called only from the host's own calls on the session (launch, `close`,
`destroyForcibly`, `destroy`), or from one delivery thread per session while no such call runs. The launch delivers
during its work, after each swept session record and again before the payload is started, then once more after the
hand-over. `close` delivers after its work. `destroyForcibly` and `destroy` deliver after their work. They wait while
the thread delivering before them is between two of its lines, and up to `diagnosticsStall` for a line of their own
that another thread took over when their consumer call stalled. When the next line waits on a consumer call, on another
call still at its work or on a launch's unfilled started line, they leave the rest, in order, to that call or the
delivery thread. A consumer call still running on an earlier line now holds a `close` that has lines to deliver, for up
to `diagnosticsStall`, where 4.0.0 called the consumer from several threads at once. A consumer that never returns holds
`close` for good, as it did in 4.0.0, so a consumer hands its lines on and returns.
That delivery thread is a virtual thread, so an open session holds no platform thread for it. A consumer call that
pins its carrier, for example by blocking inside a native frame, holds one carrier thread while it runs.
No warden worker thread calls it. A consumer failure on a line of a call is thrown by that call, with two exceptions.
One is a line `destroyForcibly` or `destroy` left behind in that way. The other is a line of any call that another
thread took over when the call's own consumer call stalled, and whose consumer call on that thread then runs for
`diagnosticsStall` too. The call gives that line up and returns. Such a failure goes to the JVM's default uncaught
exception handler, which prints it to standard error when none is set, from the session's delivery thread when that
thread delivers the line, or from a new warden thread when another call does. Only when the call that delivers it ends
with a `SandboxEndUnconfirmedException`, which on macOS only the consumer's own diagnostics `Consumer` can throw, is
the failure suppressed onto that exception instead. A failure on a line of the launch before the
payload starts refuses the launch. A failure on a line after the hand-over closes the new session and is thrown by the
launch.

warden no longer calls `isAlive`, `destroy`, `destroyForcibly`, `waitFor` or `exitValue` on the starter's `Process`
from its own release work, on either platform, and that includes a failed or abandoned launch. It reads the backend's end itself, through a pidfd on Linux and the kernel's process table on
macOS, and counts an exited, unreaped backend as ended. The consumer's own `isAlive`, `exitCode` and `waitFor` still
reach that `Process`, and reaping stays with the consumer. A failed Linux launch names the bwrap exit status only when
it is known without reaping. An EMBEDDED macOS monitor that refuses before exec reports "status unread" in place of its
exit code.

A failed EMBEDDED macOS start now reports a process monitor that its cleanup did not end. The start's failure carries
a suppressed `SandboxEstablishmentException`, "macOS process monitor pid=P uniqueId=U did not end after the failed
start's stop". When warden could not read the monitor from the kernel and fell back to a `ProcessHandle`, which reads
an exited, unreaped process as alive, it says "could not confirm that macOS process monitor pid=P ended after the
failed start's stop". A signal to that monitor that macOS refuses with an errno other than ESRCH adds "macOS refused
signal N to pid=P uniqueId=U with errno=E" to the same failure, once for each signal and errno. When the monitor's read
is refused, warden signals the version its last answered read saw and reports any errno of that signal, ESRCH
included, in the same way. A change of the monitor's effective uid, for example by a set-uid image, no longer counts
as its end. On Linux, a failed or abandoned launch that read the process it started through a `ProcessHandle`, because
no pidfd of it could be opened, still keeps the session when that process reads alive, and its kept line now says
"pid P, which warden started for it, could not be confirmed ended" in place of "has not ended".

`NetworkDecisions` now leaves the cancellation of the consumer's answer future to an ask thread, so a close does not
wait on a slow `cancel()`. `SandboxEndScanOutcome` adds `unreadable(String, Throwable)` and `cause()`. On Linux a
scan that throws an exception now keeps the session with the kept line for every closer, and its outcome carries the
exception. An `Error` from the scan is still rethrown.

`SandboxLaunchRequest` has a new component, `SandboxLaunchRequest.brokeredUpstreams`, between `networkAskHandler` and
`timeouts`. Callers constructing the record directly must supply it, an empty list for none.
`SandboxLaunchRequestBuilder.brokeredUpstream` adds one. A `BrokeredUpstream` binds a sentinel host under `.invalid`
to a hook outside the sandbox, which adds the real credential to what the payload sends there as plain http, see
[network-egress.md](network-egress.md#a-brokered-upstream).

The names under `.invalid` are reserved, whether or not a launch binds one:

- A `NetworkRule` for `invalid` or a pattern under it is refused when it is built. `*` stays allowed and no longer
  covers these names.
- A request to such a name that no upstream binds gets 403 from the proxy, where a caller that allowed `*` saw 502
  after a failed lookup. A CONNECT to any such name gets 403.
- `NetworkAskHandler` is never asked about them, and no lookup is made for them.

> `refusesEveryPatternUnderTheReservedInvalidNameWhichTheProxyDecidesBeforeAnyRule`,
> `refusesAnUnboundInvalidHostOnTheForwardPathBeforeAnyDecisionAskOrLookup`,
> `refusesaTunnelToaBoundAndAnUnboundInvalidHostAndKeepsAnAllowedTunnel`

On Linux a launch is refused when the machine's interface list names `::1` and the kernel's route lookup for it does
not answer `LOCAL`, with "The sandbox proxy does not start, because it cannot tell this machine's own addresses from
others (route-self-test-failed)". Before, only `127.0.0.1` was asked. A machine without `::1` launches as before.

> `selfTestsTheIpv6LoopbackWhenThisMachineListsItAndRefusesUnlessItAnswersLocalOnLinux`
