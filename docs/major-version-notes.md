# Upcoming major release: terminal compatibility

Version numbers are assigned by CI. These notes do not change the project version.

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
continues a verified stopped group before TERM. Linux focused rows and macOS direct rows pass
in guests. macOS inner-shell verification after V7 remains open. The identified fast-fg
INHERIT race is corrected by distinguishing the existing resumer's CONT from a kernel-reported
external sender while checking foreground ownership. V7 supplies `same-sandbox` signalling to
every macOS session through package-private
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
launch with `SandboxLaunchInterruptedException` and releases what it built. warden 4 let such a
launch go on to its outcome and kept the flag. An embedder that cancels a launch task closes what
that task's launch returned.

macOS launches in every terminal mode now require native access for warden-core (classpath:
`--enable-native-access=ALL-UNNAMED`). The JVM uses private libproc/libsandbox APIs for process
identity, signature inspection and audit-token signalling. Unsupported capability refuses before
payload exec. No production helper is added. Close and force termination now include matching
unobserved detached processes. A new launch reclaims abandoned records under the same verified P.
This changes the previous no-automatic-sweep behavior and reserves `m-owner-v1`, `m-control/` and
random `m-<32 hex>` ownership entries in the socket directory. See
[the ownership contract, probability bound and measured ABI](macos-session-ownership.md).
