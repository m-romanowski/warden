# Linux real TUI verification

On `d58af36`, OpenCode 2.2.6 and Claude Code 2.1.311 pass all five real-application rows in
Lima: each row includes an unconfined control and a public EMBEDDED sandbox run. Direct Ctrl-Z
now stops the application, public resume restores it, and inner-shell fg works. Claude uses
its supported `--bare` mode with isolated onboarding. No account or model request is needed for
these draft/input tests. The separate Linux terminal matrix passes 93/93 on the same revision.

## Running

Only from a clean committed worktree, after the guest has been assigned and started:

```sh
./scripts/verify-terminal-round7.sh linux-embedded-control
./scripts/verify-terminal-round7.sh linux-opencode-tui
./scripts/verify-terminal-round7.sh linux-real-tui
```

`linux-opencode-tui` selects three OpenCode rows. `linux-real-tui` additionally selects the two
Claude workflows. The usual `linux` selection is a separate required terminal matrix.
The runner copies the exact revision to a new guest directory and collects XML/HTML, logs and
`real-tui-audits`: version, raw transcript, stage/byte offsets, modes and process identities.
It does not start the VM or install applications. Missing prerequisites fail rather than skip.

| Optional host environment variable | Meaning |
| --- | --- |
| `WARDEN_TEST_CLAUDE_EXECUTABLE` / `WARDEN_TEST_OPENCODE_EXECUTABLE` | Absolute guest executable path. Otherwise resolve guest PATH |
| `WARDEN_TEST_CLAUDE_INSTALLATION` / `WARDEN_TEST_OPENCODE_INSTALLATION` | Installation directory containing the resolved executable, explicitly mounted read-only. Default is its parent |
| `WARDEN_TEST_CLAUDE_READY_REGEX` / `WARDEN_TEST_OPENCODE_READY_REGEX` | Initial screen pattern. Default matches application name, combined with raw mode and actual application foreground ownership |

The same variables can be exported for a direct guest Gradle invocation. A packaged installation
may need its whole package directory. These fixture mounts use public path rules. No production
filesystem ceiling is relaxed.

Each role has empty private HOME/config/cache/data directories and receives only the test PATH,
HOME, TERM, LANG, shell settings and fixture flags disabling Claude nonessential traffic and
official-marketplace auto-install. No credentials or existing application configuration are
copied. Draft text is never submitted as a model request. Version commands are metadata only.
Both roles run even when the control fails, and either role's failure fails the row.

The fixture targets OpenCode v2 and supplies its supported `--standalone` option. This uses a
private server rather than the default persistent background service. The public request also
explicitly allows `AccessKind.LOCK` only for its private application data tree. The previous
request granted READ/WRITE/EXECUTE but omitted LOCK. AppArmor denied `file_lock` on `opencode.db`,
and SQLite timed out. This was a missing fixture permission, not an account requirement.

## Rows and expectations

| Row | Required behavior |
| --- | --- |
| OpenCode direct I/O | Actual application owns the foreground, raw input and draft rendering, Ctrl-C redraw, new draft, 43x117 layout, further input, normal exit zero, restored modes and no retained process survivors |
| OpenCode direct suspend | Same input/resize checks, plus actual application STOPPED after its own Ctrl-Z, public state/resume, JVM progress during stop and fresh resumed input |
| OpenCode inner shell | Interactive bash is the public EMBEDDED command. OpenCode is its foreground job. Actual Ctrl-Z returns the inner prompt and typed fg resumes it, followed by new input, zero exit, restored modes and no survivors |
| Claude direct / inner shell | Same strict suspend workflows, using supported `--bare` and isolated onboarding |

OpenCode startup waits for the composer and dismisses release notes with Escape. The driver
checks the retained actual application's foreground ownership before typing. A returned bash
prompt cannot count as application input. Real-app pidfds and birth checks retain only descendants
of live recorded identities. Final emergency cleanup happens after, and cannot satisfy, the
normal-exit/no-survivor assertions. Sandbox rows also require unchanged loaded AppArmor profiles
and session directories after public close. No fixture CONT satisfies a sandbox assertion.

For resize the driver drains the preceding Ctrl-C redraw, changes the PTY to 43x117, independently
checks TIOCGWINSZ and waits for actual layout beyond the old 80x24 bounds. OpenCode must place
its cursor beyond those bounds. Claude uses relative cursor moves, so its redraw must contain
a horizontal rule wider than the original 80 columns. The earlier
check accepted any output and could mistake delayed interrupt output for resizing. Screen review
found that weakness. It is corrected in `2206af8`.

The public [embedded stop-control contract](embedded-terminal-control.md) remains independently
held by six Linux kernel rows, with four direct cooperative TUI cases and two inner-shell cases.
Those do not replace the actual OpenCode or Claude measurements.

## Measured results, 2026-11-10

Pinned applications came from official artifacts with a verified signature/checksum or release
asset digest. No account or model request was used.

- `e985a5c`: `--standalone` plus private-data LOCK makes both OpenCode inner-shell roles pass.
  Both direct roles enter the UI but never stop after Ctrl-Z.
- `7e47a4d`: adds the independent direct-I/O row, preserving the strict direct suspend row.
- `2206af8`: direct-I/O and inner-shell roles pass with the stronger resize condition.
- `2d7526b`: the same two rows and their controls pass after fixing bridge diagnostics leaking
  into the terminal. The separate strict direct suspend row still fails in both roles.

The Linux egress listener previously inherited the TUI's standard descriptors, so a connection
reset could overwrite the composer. Its standard descriptors are now detached. A host execution
regression verifies that relay diagnostics stay out while payload stdout/stderr and exit status
remain observable. Bridge readiness still has a bounded explicit failure message.

## Direct application foreground groups

The pinned [OpenCode implementation](https://github.com/anomalyco/opencode/blob/v2.2.6/packages/tui/src/app.tsx)
suspends its renderer, installs a CONT callback and sends SIGTSTP to its group. The previous
session-leader foreground group was orphaned, so default SIGTSTP did not stop it. The
[GNU job-control reference](https://sourceware.org/glibc/manual/2.27/html_node/Job-Control-Signals.html)
describes that kernel behavior. Both previous direct roles failed. Their strict assertion was retained.

warden's payload loader makes the application's process group and gives it the terminal's
foreground before its final exec. bwrap's existing init remains the parent in another group of the
same native session, so the foreground application group is non-orphaned. No shell or new helper
remains around the application, and the final shell is any POSIX shell. The native terminal probe
asserts default dispositions.

The unconfined control uses a test-only session parent matching bwrap's existing init. It gates
a direct exec in a foreground child group, waits for it and mirrors its status. This topology
permits default SIGTSTP without an interactive-shell wrapper. No automatic CONT is supplied:
only the control driver uses its retained pidfd. Sandbox direct rows require the public API.

Claude runs `--bare`, then selects a theme, acknowledges notes and confirms only the exact
isolated fixture directory through the real interface. The fixture waits for the actual composer;
onboarding text cannot satisfy readiness. Two draft cancellations are separated by two seconds
because rapid repeated Ctrl-C is Claude's exit gesture. No credential, fake token or model call
is used. The stronger actual-app foreground and stop/resume/normal-exit assertions remain.

On `d58af36`, the committed-source runner passes all five positions, without skips/errors. All ten
role/workflow executions restore modes, exit zero and leave no retained application processes.
The report is `warden-terminal-round7.krWExy`. The 93/93 terminal matrix is `warden-terminal-round7.gEPiN7`. The reports
identify source `b9da411`, subsequently reworded as `d58af36` to add the required commit body;
`git diff b9da411 d58af36` is empty, with identical Git tree IDs. No source changed in that rewrite.

## Screen review and limits

Stage reports preserve byte offsets for replay. Review of the successful control and sandbox
captures on `d58af36` confirms that Ctrl-C removes the draft, the composer accepts further input,
and resize moves the OpenCode logo/composer and footer to the 117x43 layout. Claude redraws
its full-width 117-column rules and accepts the resumed draft in the resized composer. The footer moves from row 23
to row 42, and input after resize/inner fg remains visible. The sandbox captures are clean after
the bridge correction. Thirty stage snapshots were replayed and the direct sandbox screenshots
for both applications were viewed. These observations concern draft cancellation and layout. No running
model operation was started or interrupted.

The automated `interrupt_requires_screen_review` and `resize_requires_screen_review` flags stay
true. A run still needs review rather than treating bytes alone as full correctness. The PTY
driver answers common cursor/device/color queries. It is not a complete terminal emulator.
Its deadline is 55 seconds and output cap is 2 MiB. Recorded replay and the stronger layout
condition support this measured version. They do not establish every terminal protocol or GUI.
