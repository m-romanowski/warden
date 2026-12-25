# Embedded terminal stop and continuation

The contract: only INHERIT passes payload stops to the external shell's JVM
job. EMBEDDED retains an independent PTY owned by the embedder. Stopping a TUI there does not stop
the JVM or its proxy. An interactive shell started inside that PTY owns its own job control and fg.

The six `EmbeddedTerminalControlEnforcementTest` rows, four direct public-control rows and two
inner-shell rows, pass on Linux and on macOS. On macOS the
inner shell continues its job because every session's signal scope is `same-sandbox`. The missed
INHERIT continuation has a deterministic regression and a measured fix. What single runs showed is in
[measurements/embedded-terminal-control.md](measurements/embedded-terminal-control.md).

| Mode | Stop/resume interface | Shell fg |
| --- | --- | --- |
| NONE | No terminal control | None |
| INHERIT | Existing stop pass-through. No embedded control | External interactive shell, already measured |
| EMBEDDED | Public `SandboxedProcess.embeddedTerminalControl()`. On Linux the payload leads its own group in the terminal's foreground, so Ctrl-Z stops it | Inner shell only. On macOS the session's `same-sandbox` scope lets it continue its job |

On Linux warden's payload loader makes the payload's own process group under bwrap's init and gives
it the terminal's foreground, so the payload's group is not orphaned and Ctrl-Z stops it
(`LinuxEmbeddedGateEnforcementTest#payloadOnTheTerminalIsStoppedByControlZedAndGoesOnOnceResumedUnderaPosixShell`).

The orphaned-group row in `LinuxRealTuiEnforcementTest`,
`openCodeIsNotStoppedAndKeepsTheForegroundAfterTheSuspendKeyInTheOrphanedControlGroup`, runs
OpenCode without warden. It is a control of the kernel and of the launch shape, not a property of
warden, and no warden code can turn it red. In an orphaned job group POSIX discards an
application's default SIGTSTP, including OpenCode's signal to its own group, so the group is not
stopped and keeps the terminal's foreground. What the application does next is its own: OpenCode
2.4.5 leaves its alternate screen and raw mode on the key and does not return to raw mode. The row
records that without asserting it, so another application version can differ. Warden does not turn
that signal into SIGSTOP. The embedder can run an interactive shell in its PTY for job control and
use the public state/resume interface for verified stopped jobs.

The macOS signal scope is `same-sandbox` for every session, including NONE
and INHERIT. It permits signalling payload children and descendants while excluding a different
sandbox session and outside processes, including the monitor and anchor. Terminal mode does not
select or broaden this scope. `SeatbeltServiceGrants` and `SeatbeltSignalTarget` are package-private
implementation types. The public launcher uses `SeatbeltServiceGrants.DECIDED`, whose target is
`SAME_SANDBOX`. There is no public signal-grant option. `SeatbeltSignalTarget` holds only `SELF`,
`CHILDREN` and `SAME_SANDBOX`, so no profile can name a wider target.

`embeddedTerminalControl()` returns an Optional. Old third-party SandboxedProcess implementations
retain its default empty result. Library-created EMBEDDED sessions expose `EmbeddedTerminalControl`:

```java
var terminal = process.embeddedTerminalControl().orElseThrow();
if (terminal.state() == EmbeddedTerminalState.STOPPED) {
  terminal.resume();
}
```

`state()` returns RUNNING, STOPPED, EXITED or UNAVAILABLE. Observation is a snapshot. A continuation
request does not invent RUNNING before the kernel reports it. A failed or unverifiable observation
is UNAVAILABLE. `resume()` refuses lost identity/control or an exited/closed session. `close()` first
invalidates later resume requests and requests continuation of a verified stopped group before
TERM. Failure there must not skip remaining termination, proxy release or session cleanup. The
existing bounded force path still applies. It does not solve unobserved detached descendants.

warden never calls `isAlive`, `destroy`, `destroyForcibly`, `waitFor` or `exitValue` on the starter's `Process` from its own
release work, a failed or abandoned launch included. It reads the backend's end itself, through a pidfd on Linux and the
kernel's process table on macOS, and counts an exited, unreaped backend as ended. The consumer's own `isAlive`, `exitCode` and
`waitFor` still reach that `Process`, and reaping stays with the consumer. So a failed Linux launch names bwrap's exit status
only when it is known without reaping, and a macOS monitor that refuses before exec reports "status unread" in place of its
exit code.

> `BwrapSandboxedProcessVerdictTest.releaseWorkNeverCallsTheConsumersProcess`,
> `OsSandboxedProcessDeliveryTest`: `releaseWorkNeverCallsTheConsumersProcess`, `consumersOwnIsAliveStillReachesTheDelegate`

The embedder still owns PTY streams and window-size delivery. Stop/resume does not turn a GUI or
web embedder into an external shell job. Applications must cooperate with their own signal and
terminal-mode handling. The new kernel probes save/compare modes across continuation and restore
them on exit/TERM. The existing raw-mode limit rows remain separate.

## Platform implementation and prerequisites

macOS uses the existing system-Perl monitor, with no new helper. It reads the root's public
`proc_bsdinfo` state and validates PID, birth time, group and foreground ownership. The local SDK
compile-time layout check confirms size 136 and the field offsets. Live state and group
continuation passed the direct rows in the macOS guest. Saved stopped modes are restored before group CONT.
Unknown foreground jobs are reported UNAVAILABLE rather than resuming an unverified group. An inner shell handles its own
jobs. Terminal queries use a separate, sequenced reply queue and a 500 ms reply deadline, so a
late state reply cannot acknowledge a later resume or consume a legacy group-signal reply.

Linux reads native host `/proc` identities and states, including the payload behind bwrap. It
requires the backend's native root to remain a controlling-terminal session/group leader. A root
that is init or the JVM itself is refused. Handover checks the retained ProcessHandle before and
after reading the birth token. Before public handover, signal 0 through a group pidfd verifies
the native capability without continuing the process. Unsupported kernels/native access refuse
EMBEDDED launch and release partial resources. A foreground group is checked again after opening its pidfd.
Continuation uses `pidfd_send_signal` with `PIDFD_SIGNAL_PROCESS_GROUP`, not a reusable numeric
kill target. There is no numeric-PID fallback or helper process.

That group flag requires Linux 6.9 or newer, as specified in the
[Linux syscall manual](https://man7.org/linux/man-pages/man2/pidfd_send_signal.2.html) and
[kernel UAPI flag definitions](https://github.com/torvalds/linux/blob/master/include/uapi/linux/pidfd.h).
The implementation currently supports Linux arm64 and x64 only. Syscall numbers follow the
[generic ABI table](https://github.com/torvalds/linux/blob/v6.9/include/uapi/asm-generic/unistd.h) and
[x64 table](https://github.com/torvalds/linux/blob/v6.9/arch/x86/entry/syscalls/syscall_64.tbl).
The JDK 25 Foreign Function and Memory API calls libc syscall/close directly. There is no JNI
artifact or new dependency. Enable native access for warden-core's module. For the classpath:

```sh
java --enable-native-access=ALL-UNNAMED ...
```

A missing native capability or a rejected syscall refuses continuation rather than falling back
to unsafe signalling. The arm64 path passed on Linux 7.0.0-42. This does not verify
every supported ABI/kernel. The host unit tests inject signal leases and proc data and do not execute this native path.

## Verification

`EmbeddedTerminalControlEnforcementTest` adds four direct public-launch rows on each platform:
kill(0,SIGTSTP) or self-SIGSTOP, each followed by public resume or close while stopped. They require
public STOPPED, JVM heartbeat progress, another public session's progress and a live proxy response
during the stop. Resume must reach the payload group, preserve modes, permit another raw key and
exit zero. Close must wake the stopped payload so its TERM handler executes, restore the test TUI's modes and leave no
retained native payload process alive before trusted fixture cleanup. The close rows record
public-close duration separately from startup and compare it with the request's grace and
privileged-release budget. Post-close resume must be refused. No fixture CONT satisfies
any sandbox assertion. Native ProcessHandle identities are retained. Namespace-local manifest PIDs
are data only and are never used for host signalling.

Two additional rows run interactive bash inside the embedded PTY with both self-stop forms, each
with a same-run unconfined positive control. A typed inner fg must resume the application group.
Those do not substitute for the four wrapper-free public-control rows.

Host regressions include fake-proc stopped/running and ownership checks, PID reuse after lease
acquisition, failed/unavailable observations, public close invalidation and cleanup after CONT
refusal. Fake-monitor tests cover state/resume, refusal, timeout and stale replies across terminal
and legacy group commands. These models and syntax/layout checks cannot establish kernel behavior.

## Signal-scope regression not yet written

`SeatbeltServiceGrants.DECIDED` is the public launcher's grant, and both public inner-shell fg
rows pass with it on both kernels. No row yet holds the refusal side: a package-level macOS row
that constructs the same service settings with `SeatbeltSignalTarget.SELF` and shows that inner
fg cannot continue its job, with a same-run unconfined control that works and a refused payload
that stays stopped before bounded cleanup. It would use the package-private launcher seam, add
no public API, replace neither public success row and count no cleanup CONT as fg. The default
`SAME_SANDBOX` path keeps the monitor/anchor and cross-session signal refusal rows of
`SeatbeltSignalScopeEnforcementTest`.

## Immediate foreground return correction

One test reproduces the missed INHERIT continuation: it delays the resumer until actual shell fg has
already returned the launcher group to the foreground. Without the correction the monitor records the correct foreground but never delivers payload CONT
or the next key. This confirms a missed handoff observation, rather than a failed shell fg.

The system-Perl sentinel uses `POSIX::SigAction` with `SA_SIGINFO` to report
the kernel's CONT sender. A positive user-signal sender different from the recorded resumer can
supplement the handoff acknowledgement, only while the launcher owns the foreground. Unknown
sender information is a hint, and the resumer's own CONT cannot authorize payload continuation.
The resumer identity is retained after reaping so a late report is still classified correctly.
The private pipe uses buffered fixed-size frames. No new process or native ABI layout was added.

## Linux native exit during handover

A fast payload can finish while terminal capability is being checked. Its native root may still
be a zombie, so `ProcessHandle.isAlive()` alone does not distinguish a live controlling-terminal
session from an exited identity with revoked foreground state. Linux proc states Z/X or a reaped
record for the saved identity now resolve through actual backend completion. A changed birth token
is not normal completion, and an unfinished backend is still refused after a single 500 ms bound.
No live controller or PID replacement is invented. Public state reports EXITED for the saved
zombie even while the backend finishes draining.

Six host models cover those transitions and refusals. Behind the release gate the payload runs
only after the handover, so a native root that has already ended at the handover is a launch that
failed before the release. The launch refuses it by name, "ended after warden captured its init
and before warden let the payload go", and writes no byte, so the refusal does not rest on the
byte's write failing. The kernel row ends the root through a seam after the capture, so the launch
reaches the handover with an ended root. The cage held there before the named refusal too, in one
run with the refusal removed that no row repeats: the row went red on its message alone, the byte's
write failed with EPIPE and no payload went, because killing the outer bwrap ends the namespace
through `--die-with-parent`. The named refusal makes that outcome a decision rather than a write
failure. A root that ended before its init could be read is
the capture's own refusal, which a second row holds.

> `LinuxEmbeddedGateEnforcementTest#embeddedLaunchWhoseRootEndedAfterItsInitWasCapturedIsRefusedNamingThatEndAndLetsNoPayloadGo`,
> `LinuxEmbeddedGateEnforcementTest#embeddedLaunchWhoseRootEndedBeforeItsInitWasCapturedIsRefusedAndLetsNoPayloadGo`,
> `EmbeddedFastExitTest#launchWhoseEmbeddedRootEndedBeforeTheReleaseIsRefusedNamingThatEndWhileaLiveRootAndNoTerminalGoOn`

## Direct Linux application job groups

Once the gate's byte came, warden's payload loader makes the payload's own process group, gives it
the terminal's foreground and puts TSTP, TTIN and TTOU back to their defaults, then execs the shell
named by `LinuxHostTools.shell`, any POSIX shell, which execs the requested command. It creates no
additional persistent process. bwrap's existing init remains the parent in another group of the
same native session, so default SIGTSTP stops a direct application. A shell's own job control
cannot do this inside the pid namespace, where the outer's session and group read as 0.

> `LinuxEmbeddedGateEnforcementTest`: `payloadOnTheTerminalLeadsItsOwnGroupAndHoldsTheTerminalsForegroundUnderaPosixShell`,
> `payloadOnTheTerminalIsStoppedByControlZedAndGoesOnOnceResumedUnderaPosixShell`,
> `payloadOnTheTerminalIsStoppedByControlZedThoughItsAncestorIgnoredTheStopSignal`,
> `payloadOnTheTerminalGetsTheJobControlSignalsAtTheirDefaultsThoughItsAncestorIgnoredThem`,
> `payloadOnTheTerminalReadsNoInteractiveStartupFileUnderaPosixShell`,
> `payloadOnTheTerminalReadsNoInteractiveStartupFileButTheBashEnvItsCallerGaveUnderBash`

That shell runs with `-c` and reads no interactive startup file, though bash sources a `BASH_ENV` the caller put into the
payload's environment. No shell remains around the application.

The root identity remains the backend session leader. State/resume follows the verified current
foreground group, as it already did for inner shell jobs. The native terminal probe checks
that TTIN/TTOU reach the application with default dispositions. `NONE` and `EMBEDDED` run the
same shell line.
