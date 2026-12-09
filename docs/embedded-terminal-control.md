# Embedded terminal stop and continuation

The operator selected this contract: only INHERIT passes payload stops to the external shell's JVM
job. EMBEDDED retains an independent PTY owned by the embedder. Stopping a TUI there does not stop
the JVM or its proxy. An interactive shell started inside that PTY owns its own job control and fg.

The six `EmbeddedTerminalControlEnforcementTest` rows, four direct public-control rows and two
inner-shell rows, pass on Linux and on macOS (Lima and tart, at `c3690e7c`). On macOS the
inner shell continues its job because every session's signal scope is `same-sandbox`. The missed
INHERIT continuation has a deterministic regression and a measured fix. Measurements and limits
are below.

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

The embedder still owns PTY streams and window-size delivery. Stop/resume does not turn a GUI or
web embedder into an external shell job. Applications must cooperate with their own signal and
terminal-mode handling. The new kernel probes save/compare modes across continuation and restore
them on exit/TERM. The existing raw-mode limit rows remain separate.

## Platform implementation and prerequisites

macOS uses the existing system-Perl monitor, with no new helper. It reads the root's public
`proc_bsdinfo` state and validates PID, birth time, group and foreground ownership. The local SDK
compile-time layout check confirms size 136 and the field offsets. Live state and group
continuation passed the direct Tart rows. Saved stopped modes are restored before group CONT.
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
to unsafe signalling. The arm64 path passed in Lima on Linux 7.0.0-42. This does not verify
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

Run the focused Linux rows only after Lima assignment:

```sh
./scripts/verify-terminal-round7.sh linux-embedded-control
```

Then run `linux` and `linux-real-tui` separately. Use `macos-embedded-control` for the six
macOS rows and `macos` for its wider selected matrix. VM assignment is required before each use.
The historical two red external-fg EMBEDDED rows are replaced by these approved-contract rows. Their measurements remain in the
handoff. INHERIT's external fg rows remain unchanged.

Host regressions include fake-proc stopped/running and ownership checks, PID reuse after lease
acquisition, failed/unavailable observations, public close invalidation and cleanup after CONT
refusal. Fake-monitor tests cover state/resume, refusal, timeout and stale replies across terminal
and legacy group commands. These models and syntax/layout checks cannot establish kernel behavior.

## Guest results, 2026-11-10

- Linux on `90966f2`: selected matrix 88/88, no skips/errors, including the six control rows.
  On `9093271`, the focused six pass again after fixture corrections. The TERM fixture now waits
  for its child before exiting, so EOF cannot race and replace the child's TERM observation.
- macOS on `bd7ecfe`, `e939e1e` and final `0b2237e`: four direct public-control rows pass.
  Both unconfined inner-shell controls pass on `e939e1e`. Their sandbox counterparts fail. Kernel logs identify bash's
  SIGCONT to its child as denied by `(target self)`. No fixture CONT replaces it. Existing
  `SeatbeltSignalScopeEnforcementTest` rows pass: same-sandbox permits child/setsid-grandchild
  signals and refuses both a second sandbox session and an outside process. The operator
  confirmed that grants at `7fa1a6d` already defaults every public-launcher session to
  `same-sandbox` through package-private settings. These two public rows await V7 and keep
  their same-run positive controls, with no fixture CONT or extra public grant.
- Wider macOS selection on `e939e1e`: 224 positions, 220 passed, three failed, one fish skip.
  Besides the two inner-shell failures, INHERIT/suspend issued outer fg but recorded neither
  CONT nor KEY before timeout cleanup. A separate repeat of all 25 inherited scenarios plus
  the two signal-scope rows passed 27/27. That repeat does not erase the missed continuation.
  That revision remained unresolved. The later forced-race correction below supersedes that status.

The inner-shell fixture compares exact terminal settings while bash executes a plain read after
fg and before shell exit. This avoids measuring readline's intentional editing modes at its prompt
and macOS terminal revocation after session-leader exit. Direct rows compare after payload exit.
The earlier Claude Code/OpenCode failures are superseded by the `d58af36` bootstrap and isolated
Claude `--bare` fixture. See the [real-app results](linux-real-tui-verification.md).
These selected runs are not the complete post-merge kernel gates or the required reviews.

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

`63fd3f0` reproduces the missed INHERIT continuation without changing the baseline monitor:
the test delays the resumer until actual shell fg has already returned the launcher group to
the foreground. The baseline records the correct foreground but never delivers payload CONT
or the next key. This confirms a missed handoff observation, rather than a failed shell fg.

`103df76` has the existing system-Perl sentinel use `POSIX::SigAction` with `SA_SIGINFO` to report
the kernel's CONT sender. A positive user-signal sender different from the recorded resumer can
supplement the handoff acknowledgement, only while the launcher owns the foreground. Unknown
sender information is a hint, and the resumer's own CONT cannot authorize payload continuation.
The resumer identity is retained after reaping so a late report is still classified correctly.
The private pipe uses buffered fixed-size frames. No new process or native ABI layout was added.

The same regression passes after the fix, and ten independent launches pass on `0f867ca`.
The wider `103df76` macOS selection reports 225 positions: 222 passed, the two pre-V7 inner-shell
rows failed, one fish skip. INHERIT, own-CONT/no-shell, bg, foreground, terminal lifetime and
restoration rows pass. These results resolve this identified missed-handoff regression. They do
not resolve unobserved detached ancestry, the V7 dependency or all future timing scenarios.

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

The root identity remains the backend session leader. State/resume follows the verified current
foreground group, as it already did for inner shell jobs. The normal Linux matrix passes 93/93,
including all six control rows, on this revision. The native terminal probe additionally checks
that TTIN/TTOU reach the application with default dispositions. `NONE` and `EMBEDDED` run the
same shell line.
