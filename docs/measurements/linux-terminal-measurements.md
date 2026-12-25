# Linux launcher terminal measurements

Measurements of single days on single machines, kept as they were taken and not maintained. What warden claims
today is on the other pages of `docs/`.

## Public terminal API

The measurements below precede public stop-state/group-resume control. The updated control
regressions are prepared and await a new guest run. Earlier fixture SIGCONT is not their verdict.

The run took `LinuxTerminalEnforcementTest#thePublicTerminalContractIsHeldByTheLinuxLauncher`
through the public `OsSandboxedProcessLauncher` and `SandboxLaunchRequest` API. The provisioned
guest has Linux 7.0.0-42, OpenJDK 25.0.4.1, bubblewrap 0.11.1 and Python 3.14.4. Its eleven rows
include nine public EMBEDDED launches, a NONE launch from a JVM with a controlling terminal,
and an INHERIT refusal from a JVM with a controlling terminal. Terminal modes require no new
production helper. The proxy remains in the embedder JVM.

| Mode or operation | Held behavior |
|---|---|
| NONE | Descriptors 0–2 are not terminals. Opening `/dev/tty` fails with ENXIO. The payload stops itself while the JVM heartbeat continues, then public close completes. bwrap uses `--new-session`. |
| INHERIT | Refused before tool lookup or profile loading with the shared foreground group / Ctrl-C reason. No payload executes and loaded session profiles and directories stay unchanged. |
| EMBEDDED | The public starter receives the prepared command, environment and working directory. The forkpty backend returns a Process with `pid()` but no `toHandle()`. The native PTY root leads its group and session. Payload descriptors 0–2 are terminals. |
| Raw keys | The payload reads `q` and public exit status is 0. Its raw terminal settings remain afterward. |
| Ctrl-C and Ctrl-\ | Public status is 130 and 131 respectively. The JVM stays alive, reaches close and releases the session. The foreground payload group can terminate before the Python signal handler records its event. Handler delivery is not promised. |
| Suspend | The payload records TSTP and stops. The JVM heartbeat continues. The trusted backend sends CONT to its own PTY group, then the payload records CONT and reads `q`. There is no automatic Linux monitor or shell `fg` handling. |
| Resize | The payload receives WINCH and reports 117 columns and 43 rows. |
| Vim and less | Commands execute directly, without a shell wrapper or `/dev/tty` redirections. Both render the document, exit 0 and restore their own saved terminal settings. |
| Close with a TERM-ignoring child | Public close ends the descendants retained before close. No retained handle remains alive when close returns. The raw terminal settings remain afterward. |
| Quick exit | A direct `/usr/bin/true` payload exits 0 through the public PTY backend. |

Each row compares the loaded warden profiles and session directory entries before and after the
launch. These assertions include the INHERIT refusal and the stubborn-child close. PTY setup
publishes its PID atomically, retains its identity before exec, and uses pidfds for emergency
fixture cleanup. Emergency cleanup does not establish public close: the close row independently
retains the payload's descendant handles and checks them after the API returns from close,
before the fixture can report success. The backend driver is a test fixture standing in for an embedder's PTY library.

The payload is pid 2 inside bwrap's PID namespace. EMBEDDED gives it its own foreground job
group through warden's payload loader, under any POSIX shell. Its existing bwrap init
parent stays in a different group of the same native session. The inherited session identifier
can still appear as zero inside the PID namespace. The backend's root remains a native session
and group leader. The controller validates and resumes the actual foreground group separately.
Zero namespace values alone do not establish ownership.

Linux EMBEDDED supplies stream and PTY attachment. The embedder owns window-size delivery,
continue requests and terminal-state management. The new [public embedded control](../embedded-terminal-control.md)
provides stop state and group resume. Its six focused rows pass in the Linux guest on Linux 7.0.0-42. The
selected terminal matrix passes 88/88, with no skips/errors. Warden adds no Linux terminal restoration:
the raw and close rows keep their altered modes, while Vim and less restore theirs. These rows
do not establish JVM-death cleanup, detached unobserved descendants or Vim suspend/resume.
Those additional Linux lifetime and job-control contracts require their own implementation work.

## Actual Claude Code and OpenCode follow-up

`LinuxRealTuiEnforcementTest` exercises direct public EMBEDDED and inner-shell fg workflows for
OpenCode 2.2.6 and Claude Code 2.1.311, each with a same-run unconfined control. OpenCode also has
a separate direct-I/O row. The control keeps a test-only session parent to match bwrap's existing
init parent. The requested application still executes directly, and sandbox resume uses only
the public API. See [the runner and evidence limits](linux-real-tui-verification.md).

The payload loader gives the application a non-orphaned foreground group, which fixes the direct
OpenCode SIGTSTP failure. It needs no particular shell: the final shell is `LinuxHostTools.shell`,
which runs with `-c` and reads no interactive startup file, though bash sources a `BASH_ENV` the caller
gave, and the job-control signal dispositions are the defaults at its exec, even when the embedder
started the terminal's root with them ignored.

> `payloadOnTheTerminalLeadsItsOwnGroupAndHoldsTheTerminalsForegroundUnderaPosixShell`,
> `payloadOnTheTerminalReadsNoInteractiveStartupFileUnderaPosixShell`,
> `payloadOnTheTerminalReadsNoInteractiveStartupFileButTheBashEnvItsCallerGaveUnderBash`,
> `payloadOnTheTerminalGetsTheJobControlSignalsAtTheirDefaultsThoughItsAncestorIgnoredThem`,
> `embeddedBootstrapPreservesArgumentsWithoutReadingTheStartupFileItsEnvironmentNames`

OpenCode uses `--standalone` and explicit LOCK on its private data. Claude uses supported `--bare`,
empty private HOME/config/cache/data, and real onboarding for only that fixture directory. No
account configuration is copied and no draft is submitted to a model. The fixture separates
Claude draft cancellation from its double-Ctrl-C exit gesture. This measures actual TUI behavior,
not interruption of an active model operation.

## Historical measurements before the public terminal API

The Linux launcher was exercised in Linux guest with Linux
7.0.0-38, OpenJDK 25.0.4.1, bubblewrap 0.11.1, Python 3.14.4 and Vim 9.1. These are measurements of
the earlier Linux behavior. They are separate from the public API regressions above.

### Launch paths and controls

The inherited-terminal rows run the public launcher inside a real interactive bash on a PTY. The
launcher keeps its ordinary log-file output and pipe input. The payload opens `/dev/tty`. Vim
redirects its own three streams to that device.

For the embedder rows, a guest-only measurement factory replaces `ProcessBuilder.start` at the
last launch step. It receives the original prepared argv, environment and working directory after
policy loading. A Python `forkpty` backend establishes the controlling terminal before execing the
same bwrap command. Its Java wrapper reports the actual bwrap pid and `ProcessHandle`. The backend
hands the PTY master to the driver through `SCM_RIGHTS`. The profile, namespace arguments and bridge
are unchanged. This factory is not part of the production branch. It has an extra parent process,
so these rows do not establish the behavior of embedder JVM death.

Each embedding has direct Python or Vim controls for keys, interrupt, quit, suspend, resize and Vim
exit. There are 26 completed rows: twelve launcher rows, twelve direct controls and two launcher
close rows. The native PTY root is confirmed to have `pid == pgid == sid` before exec. The payload
inside bwrap sees pid 2 and zero for its inherited group, session and foreground group, whose ids
are outside its PID namespace. The driver also records the corresponding host process ids and
states. Those zero values alone are not evidence of foreground ownership.

### Results

| Operation | Inherited terminal through the launcher | Embedder PTY through the launcher | Direct control |
|---|---|---|---|
| Raw keys and output | Reads `q`, writes `PAYLOAD_KEY=q`, payload exits 0 | Same | Same |
| Ctrl-C in cbreak mode | Payload records INT and exits 130. The launcher JVM job also exits 130 and never writes its post-close marker | Payload records INT and exits 130. The JVM completes normally and closes | Payload records INT and exits 130 |
| Ctrl-\\ in cbreak mode | Payload records QUIT and exits 131. The JVM also prints a full thread dump | Payload records QUIT and exits 131. No JVM thread dump | Payload records QUIT and exits 131 |
| Ctrl-Z and resume | The JVM and payload stop. Real bash `fg` resumes the job. The payload records CONT and reads `q` after a newline | The payload records TSTP and is resumed by the driver's explicit SIGCONT, then reads `q` | Same stop/continue flow for each embedding |
| Resize | Payload records WINCH with 117 columns and 43 rows | Same | Same |
| Vim | Real Vim opens, accepts `:q!` and exits 0 | Same | Same |
| Close with an attached SIGTERM-ignoring child | Close returns and the launcher exits. The terminal remains raw | Same | No close API in the direct control |

The inherited Ctrl-Z probe deliberately stops itself after catching SIGTSTP. At CONT its terminal
has returned to canonical mode, so the driver sends one `q` plus newline. The direct Python control
has the same mode change. This proves the shell stop/resume route, not that an application which
fails to reapply its own modes can continue reading single keys. Vim suspend/resume is not a Linux
row in this report.

The raw and cbreak probes do not restore their own modes. Their modes remain after exit in both
launcher and direct starts. Linux close does not restore them. Vim restores its own original modes
in both embeddings. The inherited suspend row ends in the original modes because bash restored
them. This does not establish launcher-driven terminal restoration.

The inherited launcher JVM belongs to the foreground group with its session processes. Ctrl-C can
therefore end the embedding JVM, and Ctrl-\\ reaches its thread-dump handler. The missing post-close
marker in the Ctrl-C row means the measurement driver must reclaim that session's policy and files.
An embedder-created PTY separates the payload's terminal group from the JVM's.

The close rows record return from close and terminal state. The driver subsequently forces its own
retained process identities. They do not independently assert that every stubborn descendant was
already dead before that final harness cleanup.

### Kernel release and cleanup

`LinuxCloseReleaseEnforcementTest#anInterruptedCloseRemovesTheSessionItsProfilesAndItsLock` passed
both values of its interruption parameter through the unmodified launcher. It checks session and
profile removal, lock removal and reacquisition, and preservation of the interruption flag. This
run preceded the guest-only PTY factory patch.

Each terminal row has an eleven-second driver bound, a twelve-second native backend bound, a
128 KiB PTY-output cap, a 2 MiB regular-file limit and disabled core dumps. The driver retains pidfds,
uses them for final signals, waits for process exit and unloads only session ids created by its row.
It removes the corresponding session directories and lock files. Failed fixture iterations are
retained separately and are excluded from the 26-row result set.

Before and after the run, the guest had no warden session entries or loaded warden profiles. No
Java, Python, Vim, bwrap or socat payload remained at handover. The owned source and measurement
trees were archived and removed.

The 26 exploratory rows above used a guest-only process factory seam. They are measurements,
not repository regression tests and do not hold the new public terminal API. In particular they
do not establish public EMBEDDED cleanup, Vim suspend/resume, or terminal restoration. JVM death
under EMBEDDED is held by its own row: a probe JVM whose backend ends with it is killed with
`SIGKILL` after its launch let the payload go, and within 3 s no process of the session is left.
The same probe with a backend that outlives the JVM leaves the session running, still confined,
which is why `EmbeddedTerminalStarter` asks the backend's fork to end with the JVM. The next sweep
then leaves neither session nor profile
(`LinuxEmbeddedJvmDeathEnforcementTest#embeddedSessionWhoseBackendEndsWithItsJvmEndsOnceThatJvmIsKilledWhileaBackendOutlivingItKeepsItRunningAndTheSweepReclaimsBoth`).
The current API refuses INHERIT before starting tools because its inherited foreground group
can deliver Ctrl-C to the JVM. The public NONE and EMBEDDED regressions above supersede the seam
as evidence for the current launch API.

## Latest selected regression after terminal fixes

The selected Linux terminal matrix passes 93/93 with no skips/errors, including
five forced native-zombie handovers. This follows an 88-case run that caught a fast less exit
during terminal preflight. A saved zombie/reaped identity now resolves only after actual backend
completion within one 500 ms bound. Changed identities and unfinished backends still refuse.
The [embedded control documentation](../embedded-terminal-control.md) describes the model and
before/after native regressions. This selected run does not stand in for all post-merge gates.
