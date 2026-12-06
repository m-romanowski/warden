# Round 7 terminal verification

The release branch refuses macOS requests enabling own-PTY in all three modes, before any launch
resources or backend calls. Three public-launch refusal rows replace the former own-PTY success
expectations. The unchanged experimental implementation and original cases, including six red V13
cases, remain on `experiment/macos-own-pty` at `5ba6f7c`. Do not merge or release that ref.
The release macOS boundary matrix retains all three operations, existing/future terminals and all
three modes with the option disabled, including unconfined positive controls in the same run.
Linux retains both option values and private devpts. The replacement macOS ownership model is
described in [session ownership and recovery](macos-session-ownership.md). Its dedicated integration
evidence is separate from the historical terminal rows below and from the still pending V7 merge.
The historical results below must not be read as validation of the new refusal.

## Run from the host

Use the assigned, provisioned guest after it has been started. From this worktree:

```sh
./scripts/verify-terminal-round7.sh macos
```

Row 12 requires `tmux` in each guest. It is a real terminal parser that runs without a GUI.
Provision it once if absent (`brew install tmux` on macOS, or the distribution's `tmux` package
on Linux). The runner does not install tools. A missing tmux fails the boundary row with a setup
message. It is not a passing or silently skipped security measurement. macOS searches
`/opt/homebrew/bin` as well as the system PATH.

For the Linux cases, after Lima has been assigned and started:

```sh
./scripts/verify-terminal-round7.sh linux
```

The script copies the exact committed revision into a new guest directory, runs the selected
kernel test classes, and collects the log, XML and HTML reports in a newly created host temporary
directory. It prints that directory and preserves the guest's exit status. It requires a clean
checkout, does not start or stop guests, and does not replace another worker's checkout. The
report contains the source revision and guest path. On macOS it uses `/Users/admin/jdk-25` and
provisioned Python. On Linux it uses the provisioned Java installation.

The guest startup commands are `tart run warden-macos --no-graphics` in a separate host terminal
or `limactl start warden-linux`, respectively. Start only the guest assigned to this work.

## Historical coverage before the macOS refusal

The operator run on `b023e6b` executed 218 cases: 215 passed, two failed and one fish case was
skipped. Both failures were root-exit cases with a child leading its own session, under NONE and
EMBEDDED. The master descriptor disappeared but the child remained live. The fix retains observed
descendant handles during payload execution and uses them after root exit.

The operator rerun on `b89ba1e` executed 220 cases: 218 passed, one failed and one fish case was
skipped. Both earlier root-exit failures passed, as did the two added detached-child close cases.
The remaining failure was EMBEDDED / close / session: there were no live survivors and the master
descriptor was gone, but close threw on EOF while probing the group after monitor cleanup. Java
now accepts that EOF when CLOSED already acknowledged cleanup. Protocol fixtures cover all three
signals in both monitored and embedded modes, plus missing acknowledgement and ERROR controls.
The operator run on `c356a9b` passed all 219 executed macOS cases, with one fish skip. That run
confirms the EOF correction in this selected kernel matrix. Host protocol tests alone do not
prove the kernel behavior.

The lifecycle tests first observe a live master descriptor and child, retain
the process identities, and only then request close or root exit. They cover both a child in the
root's group and a child leading its own session with its own controlling PTY. A child ignores
SIGHUP so a successful close must actually release it. Cleanup after a failed assertion cannot
turn a surviving child into a passing result.

> `PayloadPtyEnforcementTest#anOwnPtyLeavesNoLiveHolderOrMasterAfterCloseOrRootExit`

The own-PTY TUI cases run real Vim or less under script, wait for a document marker to be drawn,
feed the tool's exit keys, and require a normal exit. The launcher supplies NONE or EMBEDDED
through public API. Attached-mode cases also compare saved terminal state with the own-PTY
option enabled.

> `ownScriptPtyTuisDrawReadKeysAndExit`,
> `experiment/macos-own-pty:SessionSocketTerminalEnforcementTest#attachedTuisRetainTheirModeRestorationWithTheOwnPtyOption`

Linux cases exercise the node-style lifecycle, both allocation paths, script, null-device use,
host-terminal isolation and INHERIT refusal with each flag value. Existing Linux terminal cases
now run with both option values, including named-launcher refusal in NONE. Every Linux case
compares the loaded profiles and session directories before and after the launch.

> `LinuxPayloadPtyEnforcementTest#privatePtyAllocationFollowsThePublicOptionInBothAcceptedModes`,
> `LinuxPayloadPtyEnforcementTest#privateDevptsDoesNotExposeTheDecoyHostTerminal`,
> `inheritKeepsItsRefusalReasonForEitherPtyOption`,
> `LinuxTerminalEnforcementTest#thePublicTerminalContractIsHeldByTheLinuxLauncher`

| V11/V13 row | Prepared coverage and remaining limit |
| --- | --- |
| 1–2 | Existing public NONE on-terminal and headless cases. Native probes now also assert metadata refusal, including broad caller grants and the existing peer exception cases. The macOS metadata assertions passed on `b89ba1e`. |
| 3–4 | Existing public node/script cases off/on, headless and with a launcher PTY. Alias and named-launcher refusal are asserted. |
| 5 | Launch-terminal and own-PTY injection refusal, plus prepared foreign-terminal ioctl rows for terminals present before/after launch, each accepted mode and both option values. macOS requires a successful unconfined ioctl control and EPERM at the sandbox boundary. Linux records the raw kernel refusal when TIOCSTI is globally unavailable. No profile allows hid-control. |
| 6 | Existing twelve-case peer matrix covers existing/later terminals in all modes with both flags. It checks fake input and actual peer output. No file-mode-only narrowing is used. |
| 7 | Existing terminal matrix plus new attached TUI mode comparisons with the option enabled. Linux also runs both flag values. |
| 8 | The six-combination host profile test covers null-device preservation, terminal clauses, exact attached bindings and hid-control absence. The own-PTY option also adds its snapshot deny. |
| 9 | New own-script Vim/less cases require drawing, fake-key input and normal exit under NONE and EMBEDDED. |
| 10 | New close/root-exit cases retain descriptor and process observations, for both child group shapes on macOS and Linux. The macOS run on `1323b42` again found a detached survivor. The tracker follow-up needs a rerun. |
| 11 | Existing macOS off-option peer cases and new Linux host-peer isolation cases. |
| 12 | Prepared real-tmux cursor-query response test with an outside consumer that can only run fixed `/usr/bin/true`. Each case first proves the response and outside action without the sandbox, then requires sandbox denial and no outside action. Covers existing/future peers and all accepted mode/option combinations. First kernel run pending. One emulator and one bounded input/action path do not prove all terminal configurations safe. |
| 13 | Prepared ownerless-PTY rows. An unconfined control must acquire a fresh PTY and report its session. The sandbox attempt must fail, leave the holder's identity unchanged and preserve writes through its retained descriptor. Covers existing/future peers and all accepted mode/option combinations. The first macOS run measured three successful future-peer acquisitions with the option enabled. The holder still wrote afterward. Follow-up and release review remain open. |

> `SessionSocketTerminalEnforcementTest#payloadPtyCreationRequiresThePublicOptInAndNeverEnablesInputInjection`,
> `anotherSessionsTerminalHasTheMeasuredAccessBeforeAndAfterLaunch`,
> `theLauncherWithoutAnyControllingTerminalStillRunsAndClosesThePayload`,
> `PayloadPtyEnforcementTest#anOwnPtyStillRefusesInputInjection`,
> `SeatbeltTerminalProfileTest#theRequestSelectsTerminalClausesInAllSixCombinations`

The new boundary rows go through the public launch request and the real launcher. The C probe
only sends one fixed cursor query, attempts one fixed input byte, or tries the controlling-terminal
ioctl on a test-created PTY. It writes a separate result artifact so INHERIT's interactive-shell
JSON output cannot obscure its measurements. Native process/session ids, open/ioctl results,
errno, holder identity and before/after writes are retained in `boundary-result.json` and failing
assertions. Measurements are made before trusted cleanup.

For row 12, a private tmux server owns a test pane, using `/dev/null` instead of user tmux
configuration. A raw-mode outside consumer records the real cursor-position reply. Its only
response action is a hard-coded `/usr/bin/true` invocation, with no shell or command text supplied
by the payload. The control must prove that path first. The sandbox run fails if output reaches
that action or the peer write succeeds. This is a conservative requirement rather than a claim
of arbitrary command injection into a stock interactive shell. The parser path is described in
[tmux's input implementation](https://github.com/tmux/tmux/blob/master/input.c).

The host-only reader check covers split input, ordinary data, the fixed action and restoration.
It does not replace the real-tmux kernel row. A terminal created after launch with the own-PTY
option enabled may expose the current policy's known broad access: the new tests must report
that outcome, not redefine it as safe. A successful claim or outside action comes back to the
operator before any release decision.

> `TerminalBoundaryEnforcementTest#anotherSessionsTerminalRefusesInputInjection`,
> `anOwnerlessOutsideTerminalCannotBeClaimedOrRevokeItsHoldersDescriptor`,
> `outputCannotMakeTheOutsideTerminalConsumerExecuteItsFixedAction`,
> `TerminalResponseReaderTest#cursorRepliesRunOnlyTheFixedActionAndRestoreTheReadersTerminal`

## Recorded results

The operator's selected run on `0f0b006` had 200 cases: 198 passed, one failed positive control and
one fish skip because the executable was unavailable. All twelve peer cases passed. The test
control was corrected in `a231c32`, and the operator subsequently reported it passed. The macOS
functional and metadata cases have since run on `b023e6b` and `b89ba1e`, as recorded above. The
Linux run on `c356a9b` reported 59 XML positions: 52 passed, six failed and one platform-skipped
parameterized container (58 executed cases). All 22 earlier Linux terminal cases passed. Four
failures came from the future-peer positive control receiving no input. The sandbox open-denial
assertions passed. Two failures came from direct `script` with the own-PTY option enabled, under
NONE and EMBEDDED: SCRIPT_READY appeared but the process was still alive at the six-second limit.

The peer harness now queues one complete control line before publishing the terminal path or
starting the payload. Periodic feeding supplies additional input, but no longer supplies the
positive control's first line. A host fixture delays the feeder until after a fast payload exits;
both existing and future peer controls fail before this correction and pass afterward.

> `OtherTerminalHarnessTest#thePositiveControlHasInputEvenWhenThePeriodicFeederStartsAfterThePayloadExits`

The bridge also passed its background listener to the payload as an inherited child. The host
regression observes a live child before the fix and ECHILD after it. Existing bridge jobs now
start under a short-lived subshell. The main shell still directly execs the payload. This is a
candidate correction for the direct-script hang: upstream util-linux has a blocking wait-for-all
children path in [ul_pty_wait_for_child](https://github.com/util-linux/util-linux/blob/v2.39.3/lib/pty-session.c#L469-L506).
The report does not identify the guest's exact wait path or util-linux version. The operator's
`61450d7` reruns passed: macOS 219 executed cases plus one fish skip. Linux 58 executed cases plus
one platform-skipped parameterized container. Both source markers and exit statuses match that
commit. Direct-script zero-exit, retained-child cleanup and the shared peer controls pass those
selected matrices. Boundary measurements were added afterward. Their first macOS outcomes and the
remaining incomplete measurements are described below.

> `BwrapNetworkBridgeScriptTest#thePayloadDoesNotInheritTheBridgeListenerAsItsOwnChild`

The earlier host suite had API 3356 and core 951 cases with no failures, with eleven core platform
skips. The retained-descendant fix had 959 host core cases with no failures, including eight new
model tests. The protocol correction adds ten cases: the full host core suite now has 969 cases,
zero failures and eleven platform skips. The Linux corrections add three host regression cases,
bringing the host core suite to 972 cases, zero failures and eleven platform skips. Core test style
has the same 243 baseline findings in fifteen files. Final compilation, style delta
and syntax checks are recorded with the implementation handoff. The boundary-reader addition adds
one host case: 973 host core cases, zero failures and eleven platform skips. C syntax, Python
syntax, Bash syntax, main style and comment/process-start policies pass. Test style matches the
243 existing findings. The new kernel matrix adds 36 macOS and 24 Linux cases, none run by the
implementer. No version bump or grants merge is part of this work.

## First boundary run and follow-up

The first macOS boundary run on `1323b42` had 256 positions: 227 passed, 28 failed and one fish
case was skipped. Twelve query cases stopped at the explicit missing-tmux check. Twelve input
injection cases hit the outer ten-second timeout without a completed measurement. The old report
does not establish the exact stuck setup step. Those cases prove neither denial nor success.

Three claim cases succeeded for a future terminal with the own-PTY option enabled, one in each
mode. The terminal's session changed to the payload child's session. The retained outside holder
still wrote 11 bytes afterward, with unchanged identity. This sandbox run therefore does not
establish descriptor revocation. Each unconfined positive control did see EIO on the holder's
next write. Preserve that difference when reviewing row 13. The assertion requiring a refused
claim remains unchanged and these three measured acquisitions still require operator review.

The same run also left a live detached child in NONE / root-exits / session despite removal of
the master descriptor. A deterministic host regression found a distinct tracker race: root exit
while examining a later candidate discarded an already validated earlier child. The correction
preserves that identity-bearing handle and checks owner liveness at each ancestry match. This
race is reproduced by the host model, but its contribution to the guest survivor still needs a
rerun. The ordinary observation gap remains documented.

The positive input-injection control now establishes its terminal in the native probe, without
Python `preexec_fn`. It sets the foreground group with SIGTTOU ignored during control setup. The
native parent bounds its child wait to about 2.5 seconds and kills/reaps an overdue or stopped
child. Peer-owner readiness also has a one-second bound and child setup exceptions exit locally.
No setup failure is converted to a passing kernel measurement.

Boundary process output goes directly to a test log file, so waiting for exit cannot fill an
unread stdout pipe. The ten-second audit deadline still fails the test. A timeout first allows
up to five seconds for SIGTERM cleanup, then forces and waits up to one further second. Failure
messages retain the output and last stage. Native setup progress and stopped-child signals are
reported. Both audit scripts unwind their owned resources on SIGTERM. The host logger controls
cover 128 KiB output and log retention after timeout.

The PTY lifetime report now records when the manifest and public process handle were seen, their
visibility intervals before releasing the root, and surviving pid/ppid/group/state/start/command
rows before trusted cleanup. It adds no synchronization with the library's observer, sleeps or
weaker survivor assertions. These measurements can distinguish a short observation window from
a child lost despite a long visible window.

The follow-up host suite has 976 cases, zero failures and eleven platform skips. The new
retention regression fails on `1323b42` and passes after the correction. The existing PID-reuse,
ended-owner and helper-exclusion cases still pass. Main style is clean and test style retains
the same 243 findings. Native syntax and Python syntax checks pass. The changed controls and
cleanup behavior have not yet run on a guest. A failing real-tmux setup also includes its reader's
stderr file in the audit log.

> `BoundaryAuditProcessTest#outputLargerThanThePipeCapacityCannotBlockTheAuditBeforeExit`,
> `timeoutKeepsTheOutputAndLastStageAndAllowsGracefulCleanup`,
> `MacOsPayloadDescendantsTest#validatedChildrenStayRetainedWhenTheRootExitsWhileOtherCandidatesAreExamined`

## Additional prepared offline checks

`PtyNumberReuseEnforcementTest` adds three macOS rows for NONE, INHERIT and EMBEDDED with the
own-PTY option. A test-created PTY stays open until the payload has executed under the generated
profile and reached a gate. The harness releases only that PTY, then an unconfined control must
reacquire the exact same device name and open its slave. It releases the control before allowing
the payload's allocation. The payload must receive that same name. A different name is a failed
fixture precondition, never evidence of snapshot behavior. The native probe can retain up to
sixteen allocations while finding the exact target, so newly freed lower slots do not cause an
accidental different-name measurement. All retained masters are closed. The allocation count is
reported. If libc's ptsname fails, the probe also asks its own retained master for the kernel
name via Darwin TIOCPTYGNAME, keeping the libc errno in the result. This identifies the allocated
slot rather than counting a metadata refusal as an unknown-name allocation. Failure to reach the
target is a fixture failure. The current snapshot policy is
expected to refuse the recycled slave even though it was freshly allocated by the payload.
Grant/unlock/open results and errno are retained. This holds a known reliability cost, not a
promise that own-PTY allocation always succeeds. These rows have not run on a kernel.

> `PtyNumberReuseEnforcementTest#reusingAnExcludedNumberRefusesThePayloadsOwnPtyEvenWithTheOption`

`CharacterDeviceCeilingEnforcementTest` adds eighteen macOS rows. Twelve compare explicit
ALLOW/ALLOW_EXCEPTION writes to `/dev/zero` in all six mode/option combinations, against the same
unconfined one-byte write. Six assert that bootstrap restoration does not undo an explicit
caller READ deny, with an unconfined one-byte read as control. These rows measure both the
compatibility cost and the obligation not to widen a caller restriction. Neither kernel claim
is established merely by the host's generated-clause ordering checks. The broader device-policy
compatibility decision remains open. No device rule was relaxed or newly restricted here.

> `CharacterDeviceCeilingEnforcementTest#theMandatoryDeviceCeilingAlsoRestrictsAnExplicitDeviceWriteGrant`,
> `bootstrapDeviceRestorationDoesNotUndoTheCallersExplicitReadDeny`,
> `SeatbeltTerminalProfileTest#theMandatoryDeviceCeilingFollowsExplicitDeviceGrantsInEveryTerminalCombination`

The runner selects both classes on macOS, adding 21 kernel cases to the previous 256 positions.
Linux selection is unchanged. Actual new kernel results remain pending the operator. Guests were
not started, inspected or used during this offline preparation.

V15's AF_UNIX half-close limit does not change this branch's macOS proxy route: the Mac launcher
uses a TCP loopback connector and HTTP/HTTPS proxy URLs. The host wiring regression connects to
the actual TCP listener and checks the prepared environment, while using a stub payload and
retaining the host process-start refusal guard. It also checks WARDEN_SOCKET_DIR and log routing.
The Linux AF_UNIX bridge is unchanged. This test is a transport/configuration contract, not a
macOS kernel half-close rate measurement.

> `MacOsProxyTransportTest#theMacLauncherExposesItsLiveProxyThroughTcpLoopback`

The offline host suite now has 989 cases, zero failures and eleven platform skips. Twelve new
profile-order cases and the live-TCP/stub-payload check pass. Core/API main style and comment
policies pass, with the same 243 core-test style findings and no new findings. Prepared kernel
C/Python/Bash syntax checks pass. There were no guest commands or kernel measurements in this
phase, and no grants merge, version bump or device-policy change.

## Offline host validation after test-fixture cleanup

The 243 inherited core-test Checkstyle findings have been removed without changing the style
configuration or suppressions. Test helper types now live in separate files. Eight embedded
service/TLS source fixtures moved to test resources. A comparison of 86 generated fixture
values before and after the refactor was byte-identical, including scripts and grants. All
461 original compiled String constants remain in the recompiled classes or exact resource bytes.

The explicit host command succeeds, including all 3,356 API and 989 core cases (eleven platform
skips), Checkstyle for main and test sources, comment policies and the test process-start policy:

```sh
./gradlew --offline --no-daemon --console=plain test checkstyleMain checkstyleTest \
  commentPolicyMain commentPolicyTest processStartPolicyTest
```

This command excludes the kernel-tagged cases through the existing host guard. It does not run
the full `check` task, which also depends on the VM enforcement gates. The remaining kernel
measurements and release decisions below are unchanged.

## macOS rerun on `a4f6866`

The collected macOS runner report has 277 positions: 241 passed, 35 failed and one fish skip.
The run used tmux 3.8. These results supersede the earlier absence of emulator measurements:

| Area | Measured result |
|---|---|
| Explicit device write grants | All twelve ALLOW/ALLOW_EXCEPTION `/dev/zero` write cases were refused. The compatibility cost is measured, not yet accepted. |
| Explicit device read denies | All six `/dev/zero` READ denies were undone by the late bootstrap restoration. The generator correction removes that restoration and excludes bootstrap devices from the relevant ceilings instead. Its kernel rerun is pending. |
| PTY number reuse | All three strict exact-name reuse cases passed: reusing an excluded name refused the payload's own PTY, confirming the documented reliability cost. |
| Ownerless peer control | The three own-option/future cases acquired the terminal in a new session. The retained outside holder kept its identity and wrote eleven bytes afterwards. The sandbox run establishes acquisition, not descriptor revocation. Raw controls did get EIO. |
| Foreign input injection | All twelve cases failed in the unconfined positive control, which timed out after four seconds. No sandbox injection verdict was reached. |
| tmux response | All twelve positive controls produced a cursor response and the fixed outside action. The nine cases other than own-option/future refused the payload open. All three own-option/future cases wrote four bytes and caused the test-owned outside reader to run its fixed `/usr/bin/true`, exit zero. No arbitrary command text or stock-shell execution was tested. |
| Response audit cleanup | All twelve query cases also failed their private-socket removal assertion after `kill-server` returned zero. Preserve the measured reports, then correct and rerun cleanup. The suite is not green. |
| Descendant lifetime | NONE/root-exits/session again left a child alive after JVM exit zero and master closure. Manifest visibility before release was 27.63 ms, public handle visibility 27.58 ms. The existing sampling gap remains unresolved. |
| Shell job control | The ksh stop/foreground row lacked CONT/KEY. The other selected shell rows did not fail. Fish was unavailable. This needs a focused rerun/diagnosis. |

The own-PTY option fails the V13 release requirement in this shape. Its future-terminal write
access reaches the bounded outside-action scenario above. No terminal grant was relaxed to make
these cases pass. The device correction is independent of that release decision: it keeps caller
refusals effective without opening character-device writes or ioctls more broadly. Six new host
regressions failed before that correction and pass afterwards. The host core suite has 995 cases,
zero failures and eleven platform skips, with all style and source policies passing.

## Device correction and audit follow-up

A focused macOS rerun on `02c89f5` has 36 positions: 34 passed, one failed and one fish skip.
All eighteen character-device cases pass, including all six formerly overridden read denies.
The `/dev/null` bootstrap control and all three exact PTY-reuse rows also pass. The five available
shell stop/foreground cases pass, including ksh. This does not erase its earlier failure.

The remaining focused failure is EMBEDDED/root-exits/session. Child 52112 survived with PPID 1,
while launcher exit was zero and the master's descriptor was gone. Its manifest was visible
30.66 ms before release and the public handle 30.61 ms. Together with the preceding NONE failure,
this establishes that the detached-child sampling gap remains a release issue, despite the
previously fixed retention race. The strict survivor assertion is unchanged.

The unconfined input-control timeout is now localized: the ioctl succeeded and printed its
result, but unread echo kept terminal teardown from completing. On an otherwise identical owned
PTY the control exited zero in 46 ms with raw/no-echo mode, and in 93 ms when the master consumed
the echoed `Z`. The audit now makes only its unconfined positive-control PTY raw. It retains the
same operation and success assertion, and reports native setup stages and captured timeout output.

The response audit now records the identities of its private tmux server and reader. Cleanup
requires both processes to end and the server to stop answering. Only then may it remove a
remaining socket, after verifying the original inode, socket type and current-user ownership.
The payload-write and outside-response assertions remain unchanged. Both audit corrections
await a full macOS rerun. They do not clear the measured own-PTY release failure.

## Final macOS boundary rerun on `3389bb9`

The full selected run on `0b5fbc8` has 277 positions: 258 passed, eighteen failed and one fish
skip. All 241 positions outside `TerminalBoundaryEnforcementTest` had zero failures (240 passed,
one skipped), including the device correction, PTY-number reuse, TUIs, shell control and lifetime
matrix. That passing lifetime run does not erase the two earlier detached survivors.

The remaining twelve injection failures were localized after successful measurements to cleanup's
`waitpid`: an unread peer master was still open while waiting for its controlling-terminal owner
to exit. `3389bb9` closes only that test-owned master after observations and assertions, before
releasing and reaping the owner. All thirty-six boundary cases were then rerun:

| Boundary operation | Passed | Failed | Result |
|---|---:|---:|---|
| Foreign input injection | 12 | 0 | Every positive control succeeded. Every sandbox attempt was refused, with EPERM at open or ioctl on macOS. Cleanup completed. |
| Ownerless terminal claim | 9 | 3 | All three own-option/future combinations acquired the terminal. Outside-holder identity and successful eleven-byte write observations remain as reported above. Descriptor revocation was not demonstrated by the sandbox cases. |
| Real tmux response | 9 | 3 | The same three own-option/future combinations wrote the query and triggered the fixed outside action. All other combinations refused the open. Server/reader identity checks and socket cleanup completed. |

The final boundary result is thirty passed and six failed, with no skips or errors. Assertions
were retained. The six failures are the measured release conditions, not positive-control or
cleanup failures. The outside reader is constructed by the test and runs only `/usr/bin/true`;
this establishes the bounded response-to-action case, not arbitrary commands in a stock shell.

Host validation now has 3,356 API cases and 998 core cases, zero failures and eleven platform skips.
The additional three cases hold unsupported-platform refusal before profile preparation or process
start. Main/test Checkstyle, comment policies and process-start policies pass. The inherited 243
style findings are gone without suppressions. The full `check` task and post-merge kernel gates
have not been declared green.

## Discovery publication and original-parent capability follow-up

`MacOsPayloadDescendants` now publishes each validated child before continuing to the next
candidate. Previously, an overlapping cleanup read could see no child while another candidate
kept the discovery pass in flight. A latch-controlled host regression fails on the batched
publication and passes with immediate publication. It also retains the published handle through
root exit and closing during the unfinished scan. This fixes a separate demonstrated race. It
does not prove that race caused either earlier guest survivor.

> `MacOsPayloadDescendantsTest#validatedChildrenArePublishedBeforeTheRemainingScanFinishes`

An unprivileged Tart prototype compared libproc and system Perl's direct `proc_info` call. Both
returned the same 56-byte identity record. A direct child's original-parent unique ID remained
the root's unique ID after its current PPID became 1. A grandchild whose intermediate parent was
fully reaped retained that intermediate's unique ID, leaving no link to the known root in the
remaining process table. Thus this identity can help recover a direct orphan, but cannot recover
an unobserved, already-reaped generation. No PID-only ownership inference is introduced.

The repeatable kernel capability row is now in the repository. It runs three samples of each
shape, checks the root identity before releasing its fork gate, compares the C/Python and Perl
readings, and keeps every leaf on a private release pipe. Cleanup releases that pipe and checks
that all recorded members ended. It also rejects a missing PID. A separate short-lived native
process calls `setaudit_addr(AU_ASSIGN_ASID)`: the observed unprivileged call returned EPERM.
This measurement covers that direct syscall rather than every possible audit-session facility.

> `MacOsOrphanDiscoveryKernelTest#originalParentIdentitiesRecoverDirectOrphansButLeaveTheUnobservedGenerationUnknown`

The capability row is unconfined kernel evidence, not a Seatbelt launch/lifetime assertion.
Production still uses the existing retained-handle observer and monitor. The kernel's immutable
parent field and private identity layout are described in Apple's
[process internals](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/proc_internal.h)
and [private proc-info header](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/proc_info_private.h).
The direct audit-session syscall's privilege check is in
[Apple's audit implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/security/audit/audit_syscalls.c).
No private ABI, new helper, privilege requirement or polling interval was added to production.
The macOS runner now includes this one capability case. Its full selection has 278 positions.
The committed macOS capability row passed on `9f79a8c`: all three direct-child samples retained
the known root's original-parent ID, and all three fully reaped-intermediate samples retained
only that missing intermediate's ID. C/Python and Perl readings matched in every comparison.
The direct audit-session creation call returned EPERM as user 501.

The full selected run on that revision has 278 positions: 270 passed, seven failed and one fish
skip. Six failures are the unchanged own-PTY release cases. The other is NONE/root-exits/session:
root 58815 ended, child 58816 remained alive with PPID 1, launcher exit was zero and the master
was gone. Manifest visibility before release was 27.85 ms and public-handle visibility 27.80 ms.
This establishes that immediate publication fixes the demonstrated host race while the earlier
sampling limitation still occurs. It is not a full detached-descendant cleanup solution.
The final host suite has 3,356 API and 999 core cases, zero failures and eleven platform skips;
main/test Checkstyle and all source policies pass.

## Open release conditions

The operator chose early macOS launch refusal for enabled own-PTY requests. The experimental model
and its original tests remain unchanged at `experiment/macos-own-pty` (`5ba6f7c`). Removing that
refusal requires all six V13 cases and existing native use passing on macOS 26, positive controls,
ten clean loops, two independent reviews and an operator release decision. The accepted cost is
reading and consuming other terminals' input. It does not authorize outside writes or control.
The disabled-option boundary contract remains a separate release condition in every mode.

The detached-child sampling gap also remains open: 27.63 ms and 27.85 ms (NONE) and 30.66 ms
(EMBEDDED) visible windows still produced survivors. A later passing matrix does not establish a
cleanup guarantee. Its original own-PTY regression remains on the experimental ref. The release matrix retains
the observed detached-child cases without that option. Their 200 ms window does not test the
unobserved/reaped-generation case or close this gap.

PTY-number reuse and the explicit device compatibility cost are now measured on macOS. Reusing
an excluded number refuses the payload's own PTY. Explicit ALLOW/ALLOW_EXCEPTION writes to
`/dev/zero` are also refused. The compatibility decision is still required. Caller read denies
are preserved after the generator correction, as confirmed by all six kernel rows.

Linux's new boundary matrix and the shared audit corrections still require their kernel run when
Lima is assigned. V7/V14 still wait for the operator's grants merge signal. After that merge,
run the complete host check, both complete kernel gates and final reviews. Version assignment
remains with CI.

## Decision A verification (2026-11-10)

`experiment/macos-own-pty` preserves `5ba6f7c` before any refusal change. `c5b1e6a` adds the early
refusal, three public-launch no-effects cases in both host and guest runs, API documentation and
the release-branch test contract. The generator still has all six clause combinations, while
enabled public macOS requests cannot reach it. Linux remains unchanged.

Tart on `c5b1e6a` completed 219 reported positions: 215 passed, zero failures/errors, one unavailable
fish skip and three Linux-only method skips. The runner now omits that Linux-only class on macOS.
All 18 disabled-option V13 boundary cases passed, including positive controls, as did all three
refusal cases. Both inherited and embedded resize cases passed. This selected matrix is not the
complete kernel gate and does not close the detached ancestry gap. The experimental six red
own-PTY cases were preserved rather than made passing or skipped.

`37583b7` separately makes termination continue after discovery failures while surfacing the
original error. Retained validated handles remain readable when their liveness/exclusion check
fails, observer close preserves recorded errors, and the scheduled root check cannot lose an
error to close. Failed liveness inspection does not authorize a signal to that target. Eight new
host regressions give seven failures on `5ba6f7c`, then all pass after the fix. This is bounded
cleanup of known processes, not discovery of unknown ancestry.

`b893e5d` adds four public-launch kernel rows for TUI self-suspension with `kill(0, SIGTSTP)` or
self-SIGSTOP, then an interactive shell's `fg`. The first focused run has 43 cases: 41 pass and
two EMBEDDED self-suspension failures. Both INHERIT self-suspension and both resize cases pass.
`c3ef70b` corrects the test harness to send embedded input only to its PTY, avoid issuing `fg`
after close and require an actual `fg` command while the job exists. The final four-case run on `c3ef70b` confirms two INHERIT passes and two EMBEDDED failures.
In EMBEDDED the payload is Ts+, the JVM S+, and no shell job becomes available to `fg`. No outside SIGCONT is used to satisfy the assertions.

The complete host suite on `b893e5d` passes 3,356 API and 1,010 core cases, zero failures/errors,
eleven platform skips, all main/test Checkstyle, comment/process-start policies and API Javadoc.
The subsequent harness-only correction passes the core host suite and test source checks.
Linux Claude CLI/OpenCode TUI through the public EMBEDDED path still needs the assigned Lima,
installed application versions and raw-mode, Ctrl-C, resize, self-stop/fg and terminal-restoration
measurements. Synthetic TUI or `--version` success does not establish that requirement.

## Approved EMBEDDED job-control contract

The subsequent operator answer selects independent embedder control: external shell Ctrl-Z/fg
belongs only to INHERIT. The two historical red external-fg EMBEDDED rows asserted an unsupported
contract. Their measurements remain in the handoff. They are replaced by six approved-contract
rows in `EmbeddedTerminalControlEnforcementTest`: public state/resume or close for two self-stop
forms, plus two inner-shell fg rows with same-run unconfined controls. INHERIT rows are retained.

`SandboxedProcess.embeddedTerminalControl()` now exposes observed state and group continuation.
The [implementation and prerequisites](embedded-terminal-control.md) describe the macOS monitor
protocol and Linux pidfd path. Host model/protocol tests do not verify the native paths. Fresh
measurements on 2026-11-10 pass all six Linux rows and the four direct macOS rows. The macOS
inner-shell sandbox rows fail because the current pre-V7 self-only policy refuses bash CONT
to its job. The same-run unconfined controls pass. The operator confirmed that V7 supplies the
package-private decided `same-sandbox` scope for all sessions. Keep these public rows unchanged
and rerun them after V7. Add the SELF refusal control through the package-private launcher seam,
without a new public grant or terminal-mode-dependent signal scope.
The wider macOS matrix on e939e1e has 224
positions: 220 pass, three fail, one fish skip. Its additional INHERIT/suspend failure recorded
outer fg with no payload CONT or next key before cleanup. A repeat of all 25 INHERIT scenarios
and two signal-scope rows passes 27/27, without clearing that intermittent failure. Linux
selected matrix passes 88/88. Actual-app rows remain red, detailed in
[the real TUI handoff](linux-real-tui-verification.md). The general detached ancestry gap and
eventual grants merge/review conditions remain separate. These are selected matrices, not
complete post-merge gates or release approval.

## Forced INHERIT race and real OpenCode follow-up

`63fd3f0` deterministically reproduces the missed fg handoff on the old monitor: actual shell fg
restores launcher foreground before the resumer's first sample, but no payload CONT/key follows.
`103df76` adds kernel-reported CONT sender information through the existing Perl sentinel and
excludes its own resumer while retaining the foreground requirement. The same case passes after
the fix. Ten forced repetitions pass on `0f867ca`. The broader `103df76` macOS selection has 225
positions: 222 pass, only the two V7-dependent inner-shell cases fail, one fish skip. No-shell,
own-CONT, bg and the remaining terminal cases pass. These supersede the unresolved status for
that identified INHERIT regression, while preserving the historical failed measurement above.

OpenCode 2.2.6 passes direct interaction/normal exit and inner-shell fg in Lima with successful
unconfined controls. See the [real TUI measurements](linux-real-tui-verification.md) for the
separate direct SIGTSTP limit, explicit private-data LOCK and screen-review details. Linux relay
diagnostics were found overwriting TUI output and now have detached standard descriptors;
the host execution regression fails before the correction and passes after it.

A further unprivileged Tart kqueue probe accepts NOTE_FORK, but returns ENOTSUP for NOTE_TRACK
and NOTE_CHILD. A real owned fork reports the parent identifier and data zero, not the child's
identity. This agrees with [Apple's event header](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/event.h)
and [filter implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_event.c).
It rules out that automatic-tracking route on the measured guest. It does not prove every Darwin
ownership mechanism impossible. The unobserved, fully reaped intermediate ancestry gap stays open.

`38007fc` also corrects the Linux native-exit handover race found by the wider regression.
Five forced zombie handovers fail on the old production and pass after the fix. The selected
Linux matrix then passes 93/93, with no skips/errors. Host validation passes 3,356 API and
1,039 core cases, zero failures/errors and eleven platform skips, plus all source policies and
API Javadoc. New kernel resources compile under the unchanged host/guest guard.

## Direct Linux real applications completed

`d58af36` supersedes the earlier direct OpenCode SIGTSTP limit and Claude startup gap. The existing
Linux bootstrap uses Bash job control before final exec, so the direct application has a parent
in another group of the same native session. Native regressions require restored TTIN/TTOU
handling. No extra persistent process is added. `NONE` keeps its old bootstrap. The host suite
passes 3,356 API and 1,041 core tests, zero failures/errors and eleven platform skips, plus all
source policies and Javadoc.

The assigned Lima passes the full selected matrix 93/93 and all five actual-app positions:
OpenCode 2.2.6 direct I/O, direct suspend/resume and inner fg. Claude Code 2.1.311 direct and inner
fg. Each position includes its unconfined control and public sandbox run. Thirty captured stage
screens were replayed. Both direct sandbox screenshots were viewed after resume. Drafts clear,
new input remains visible after 117x43 resize and no relay diagnostic corrupts the composer.
Claude uses supported `--bare` and private real onboarding. No account or model request is used.
These measurements remain distinct from V7-dependent macOS rows and full post-merge gates.
See [the real-application contract and evidence](linux-real-tui-verification.md).

## Further macOS ownership primitive measurements

The measurements in this section preceded the replacement birth-filtered 64-bit signature.
See [session ownership and recovery](macos-session-ownership.md) for its independent assumptions,
required native access and integration tests. These earlier primitives did not solve ownership.
Assigned-Tart probes as uid501 obtained no session identifier from `__mac_get_pid` labels;
`coalition_create` for either coalition type returns EPERM, and `SessionCreate(0,0)` returns `100001`
without changing its audit SID. A self-only experimental `sandbox_inspect_pid` probe also returns
EPERM. None of these failures establishes that every Darwin route is impossible.

A test-only private launchd job provides a useful different primitive. Two GUI jobs and two
Background jobs each receive distinct resource/jetsam coalition identifiers. A leaf retains the
pair after setsid and full reaping of its intermediate parent. Two further Background probes
confirm the same identity after the root is also fully reaped. External reads validate native
unique IDs before comparing coalition data. They do not adopt processes by PID alone.

A separate temporary kernel test runs the existing public NONE launcher inside a private
Background job. In both sessions, the payload and detached leaf inherit the job's pair through
actual Seatbelt enforcement. Both fail mkdir under their own protected WARDEN_SOCKET_DIR with
EPERM and both public launches close with status `0`. A subsequent probe accepts the spawn attribute
for a coalition but the actual spawn returns EPERM, for both the sandbox root and detached leaf.
All disposable jobs are removed and subsequent lookup reports them absent.

This is an ownership-metadata prototype, not a production cleanup implementation. Its test JVM
runs inside the job. Moving an embedding JVM per request is not the selected architecture.
Integrating only the existing monitor while retaining the original JVM proxy, INHERIT session,
EMBEDDED backend identity, terminal descriptors, and every failure path remains unproved. The
production monitor/discovery code is unchanged, and the existing ancestry limitation is retained.

A controlled private-PTY follow-up holds a concrete integration obstacle: an ordinary child in
the anchor's session creates a new group, has terminal descriptors and opens `/dev/tty`. A private
launchd job starts in SID1. Joining the anchor's group returns EPERM. After its own setsid,
opening the PTY name succeeds but TIOCSCTTY returns EPERM while the anchor still owns it. Thus
launchd is not a replacement for a JVM child retaining INHERIT's existing controlling session.
The same unconfined job runs a plain `/usr/bin/true` successfully, while the spawn with an
explicit coalition attribute returns EPERM. Every private job and PTY anchor finishes normally.
Preserving descriptor inheritance and the public EMBEDDED identity requires a different ownership
integration. A private PTY with JVM I/O forwarding would change the INHERIT contract and has not
been accepted or implemented. The current production contract and release blocker remain.
