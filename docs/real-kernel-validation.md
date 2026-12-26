# Real-kernel validation

Clause text is not evidence that a rule enforces. Every claim warden makes about a deny is decided by
loading the generated profile into the real mechanism and running the attack it is supposed to refuse.

`./gradlew check` depends on that gate. Locally it runs both guests, and their scripts end in a verdict
that every kernel class meant for the guest's platform executed some of its tests there. On CI the same
verdict is the job step after `check`, so a green job carries it from each runner's own kernel.

## Where it runs

| environment | AppArmor and bwrap            | Seatbelt                  |
|-------------|-------------------------------|---------------------------|
| local       | `warden-linux` Lima guest     | `warden-macos` tart guest |
| CI          | native, `ubuntu-26.04` runner | native, `macos-26` runner |

Locally the tests never run on the development host. They unlink, rename, plant symlinks and rebuild
directories. The payload is caged by the profile under test, but the fixtures that set it up are plain
code, so a defect in a fixture spends its damage on whatever machine it runs on.

On CI the runner is a GitHub-hosted image, a fresh VM per job, so `WARDEN_GATE_NATIVE=1` makes the
runner the subject and no guest is involved. That is the only native case. A self-hosted runner can be
a persistent machine, and a Linux development host is a development machine, so the gate refuses both.

## The machine of the check

The check runs every kernel class admitted by its platform. The workflow installs the missing prerequisites before the gate.
The runner image supplies the other tools. Guest provisioning does not supply every entry below.

| system | required by the rows | supplied by the check |
| --- | --- | --- |
| both | JDK 25, a C compiler, Python 3, Perl, POSIX tools, bash, Vim and less | Temurin setup, the runner image and macOS Command Line Tools |
| both | tmux | apt on Linux and Homebrew on macOS |
| Linux | bubblewrap, socat, AppArmor tooling and the policy helper, passwordless sudo | apt packages and the policy helper install step |
| Linux | Node, wget and iproute2 | the runner image |
| Linux | FUSE 3 and fuse-overlayfs in /usr/local/bin or /usr/bin | apt fuse3 and fuse-overlayfs |
| Linux | OpenCode 2.4.5 | the release archive, unpacked after its SHA-256 was checked |
| Linux | Claude Code 2.1.337 | the archive of its Linux package in the npm registry, unpacked after its SHA-512 was checked, no install script runs |
| macOS | sandbox-exec, netstat, scutil, log, security, sudo, git and git-credential-osxkeychain | the image and Command Line Tools |
| macOS | /opt/homebrew/bin/python3, /opt/homebrew/bin/node and wget | the runner image |
| macOS | pinned Python 3.15, Node 24, Go, Bun, OpenCode, Rust and the native payload probes | scripts/provision-macos-test-payloads.sh |

The workflow puts both Linux applications on `PATH` and runs each with `--version` before the gate, without a login or
configuration. It sets no `WARDEN_TEST_` variable, because the unit rows of `TestProcesses` refuse a program that would inherit one.
A session gets the single executable of OpenCode and the directory of Claude Code as a read-only mount.

The provisioning of the guests does not install every program of this table, see the backlog task
`tests-guest-kernel-tools-are-not-all-provisioned`. Look for them before a local gate.
Interactive shells beyond the system shells, such as fish, are optional rows and report an assumption when absent.

The two starved setup rows use one busy process per processor beside the SCHED_IDLE launcher and hold it for one second
once capture begins. A completed measurement must show counted-ms below wall-ms. The stalled refusal keeps its wall-time
lower bound and has an upper bound of 15 seconds of counted time. Before applying starvation each row measures three runs
of the same probe unstarved. The launcher reports its all-thread CPU ticks from /proc/<pid>/stat at capture start and outcome.
The watchdog reads those counters before ending a probe without an outcome. Only a sampled probe with no decision or payload,
no earlier wrong result, and less CPU time than the least successful unstarved control ends as an assumption with both times.
Enough CPU with no outcome, a wrong outcome, and a refusal beyond the counted bound remain red.

The DNS row installs a resolver file for a fresh .invalid zone with passwordless sudo, pointing only at its loopback UDP
fixture. It removes that file and ends the fixture on every exit. The control must actually resolve a name through that
fixture before either sandbox is launched. The sandbox names are fresh and have never been queried by the control.
The row prints matching /private/etc/hosts lines, local interface addresses, the returned IPv4 addresses and the fixture
queries. A hosts-file answer or the system's answer for its own .local name does not establish a network lookup.
Resolving a fixture-only name or sending its query under either profile is red.

An outside control that cannot demonstrate the operation ends its row as an assumption with the missing prerequisite and
its measured output. It does so before a sandbox refusal could be excused. The trust-service rows require an outside
certificate-metadata fetch. A trust evaluation alone is insufficient. Their sandbox fetch, sender and unnamed-certificate
assertions remain required when the control works. The static service-grant row still executes on every Mac.
The socket-table row first fills the table outside the sandbox. A machine file limit reached before the socket ceiling
makes that measurement unavailable. When the ceiling is reached, the exhausted allocation and bounded listener query
remain required. Other cases of the class still execute.

The relocation controls intentionally retain unconfirmed sessions for their JVM's lifetime. Each such launch uses one
proxy connection and the minimum proxy thread pool through SandboxLimits. With the defaults eight of them would spend the
whole budget of a JVM that may open 10240 files, and every later launch in the gate would be refused. The set-uid embedded-start control also uses small limits because it accepts a named close failure and does not
retry the close after ending its driver. The release-scan census rows also use small limits because their cleanup logs
a close failure and ends native processes without retrying the close. Other teardown controls confirm a later close or
keep their abandoned session in a child JVM that ends.

The Git TLS comparison accepts the two forms in which the keychain helper fails, fatal with status 128 and unprefixed
with status 1. Both must say failed to get: -50.

The embedded-terminal backend waits for the Java resume acknowledgement within its existing deadline after observing
both continued processes. The acknowledgement is published after the public resume call returns, so a payload event can
precede it.

## Prerequisites

A host for the local gate needs an Apple Silicon Mac, because the macOS guest runs on
Virtualization.framework. A Linux host runs the AppArmor half in the Lima guest like a Mac does, and
has no way to run the Seatbelt half.

```
brew install lima                       # Linux guest, measured against limactl 2.2.1
brew install openai/tools/tart          # macOS guest, measured against tart 2.40.1
```

Install tart from `openai/tools`. The older `cirruslabs/cli` tap is unmaintained and its formula
fails on current Homebrew. The tap also carries `softnet`, which may need
`brew trust --formula openai/tools/softnet` before it installs. The gate does not use softnet, but
tart pulls it in.

Resources, measured:

|                                  | disk                                 | memory                                 |
|----------------------------------|--------------------------------------|----------------------------------------|
| macOS guest image plus its clone | about 32 GB, the clone shares blocks | 6 GiB, set by the script               |
| Linux guest                      | about 5 GB of a 20 GiB sparse disk   | 6 GiB, from `scripts/linux-guest.yaml` |

Both guests running at once reserve about 12 GiB, which is most of a 16 GiB machine. Override with
`WARDEN_MACOS_VM_MEMORY` and `memory` in `scripts/linux-guest.yaml`, or run one half at a time with
`scripts/verify-on-linux.sh` and `scripts/verify-on-macos-vm.sh`.

## The Linux guest

```
./scripts/provision-linux-vm.sh
```

Creates `warden-linux` from `scripts/linux-guest.yaml` when it does not exist, starts it, and installs
the AppArmor policy helper and its sudo grant inside it. Safe to re-run. Override the name with
`WARDEN_LINUX_VM`.

The packages are installed at the guest's first boot only, and a marker in `/var/lib/warden-guest`
keeps every later start from asking the package archive. A start that upgraded the JDK, bwrap or
AppArmor between two validation runs would make them measure different guests. Upgrading is a
deliberate step: remove the marker, or recreate the guest.

Ubuntu 26.04 is deliberate: AppArmor's `priority=` qualifier needs `apparmor_parser` 4.1 or newer, and
26.04 carries 5.0.2. Lima ships no `ubuntu-26.04` template, which is why the repository carries its
own. What the guest ends up with, measured:

|                              | version                              |
|------------------------------|--------------------------------------|
| Ubuntu                       | 26.04.1 LTS, kernel 7.0.0-38-generic |
| `openjdk-25-jdk-headless`    | 25.0.4.1                             |
| `bubblewrap`                 | 0.11.1                               |
| `apparmor`, `apparmor-utils` | 5.0.2                                |
| `socat`                      | 1.8.1.1                              |
| `rsync`                      | 3.4.1                                |
| `gcc`, as `cc`               | 15.2.0                               |

`scripts/install-apparmor-policy.sh` puts `/usr/local/sbin/warden-apparmor-policy` in place together
with `/etc/sudoers.d/warden-apparmor`, which is how an unprivileged caller loads a profile. Without
it every AppArmor case fails at profile load.

A C compiler is a hard prerequisite, not a convenience. The `EXECUTE` cases compile a native binary
and run that, because exec of a script tests the interpreter's name rather than the payload's. Without
`cc` those cases fail with `Cannot run program "cc"`.

`kernel.apparmor_restrict_unprivileged_userns` is `1` in this guest. That is the configuration warden
must work under, and a host where it is `0` hides a class of defect.

## The macOS guest

```
./scripts/provision-macos-vm.sh
```

Clones `ghcr.io/cirruslabs/macos-tahoe-base` when the guest does not exist, boots it headless, and
installs a Temurin JDK matching the build's toolchain into `/Users/admin/jdk-25`. The pull is about
30 GB and takes a while. Safe to re-run. Override the name with `WARDEN_MACOS_VM`.

The guest ships `/usr/bin/sandbox-exec`, a `python3` under `/opt/homebrew`, an `admin` user with
passwordless sudo, and the Tart Guest Agent. It ships no JDK, so the script installs Temurin 25 and
prints the version it got.

### The payloads the Seatbelt tests run

```
./scripts/provision-macos-test-payloads.sh [directory]
```

The service grant tests run Go, Bun, OpenCode, Rust and Go probes, Python and Node under the profile,
so their results depend on those versions. The script pins each one: every archive and `rustup-init`
is checked against a pinned sha256 before it is unpacked or run, rustup checks the toolchain it
fetches against its own channel manifest, and cargo builds the Rust probe with `--locked`, so
`Cargo.lock`'s checksums decide its crates. `run-gates.sh` and the macOS CI job run it before the
gates. It installs into one directory, the argument, else `WARDEN_TEST_PAYLOADS`, else
`warden-test-payloads` in the home directory. The kernel gate asks the script for that directory with
`--print-directory`, which prints it and installs nothing, and hands it to the tests as
`warden.testPayloads`, so the default lives in one place. A test whose payload is absent fails and
names the command, because a skip would turn a missing payload into a green run.

- **The directory sits outside the source tree.** The verify scripts wipe the guest's copy of the tree
  on every run, and the Rust toolchain alone is a long download.
- **The script owns the directory, and nothing in it may point elsewhere.** It writes a marker into
  it before anything else, so a run killed at any later point leaves a directory the next run
  accepts, and refuses a directory that holds files without one, that it cannot fully list, read and write,
  that another user's files sit in, that is itself a symbolic link, or that holds a symbolic link
  resolving outside it, a dangling one, or a file with a second hard link, all before it writes
  anything. A link resolving inside it, as a toolchain may carry, is allowed. An unpacked archive is
  checked before it replaces the payload it updates: one holding an absolute link, a link resolving
  outside its own payload, a relative link whose target takes a step above the payload, a file with
  a second hard link or anything else the directory check refuses is removed and refused, so the old
  payload stays and the next run starts clean. The target is walked one component at a time from
  where the link sits, following every link of the payload it passes through, so a link that climbs
  out only through another of its links is refused too. Each target is read byte for byte, so a
  target ending in a newline is followed to the entry the kernel follows. A relative link that climbs
  only within the payload, through its other links or not, is installed, and so is one that resolves
  to the payload root itself, while one step above the root is refused. Every file the script writes lands in a fresh
  directory of its own first and is renamed into place, a download only once its sha256 matches, and
  a rename onto a symbolic link is refused, so nothing is written through a link an archive planted.
  Every path it writes or removes is resolved first and refused outside the directory, and it writes
  nothing into the home directory: rustup runs with `--no-modify-path`, so the shell profiles stay as
  they were. A payload is replaced by removing its directory, so a directory it does not own would
  lose files.
- **A stamp records what was installed**: the pin and the sha256 of each payload's named executables,
  `go/bin/go`, `bun`, `opencode`, `cargo` and `rustc`, and each probe. A run that finds either
  disagreeing installs that payload again, so a deleted or edited executable is repaired rather than
  trusted, and a changed probe source rebuilds its probe. The other files of a payload are not
  stamped, so an edit to one of them goes unnoticed.
- **Python and Node come from Homebrew**, `python@3.15` and the keg-only `node@24`, because those are
  what the grant measurements ran. They go into Homebrew's prefix, not the script's directory. The
  tests run `python3.15`, which outlives 3.15 being Homebrew's default. Homebrew checks its bottles'
  digests but cannot pin a patch release, so the script checks the minor version instead and fails on
  any other.
- **The Command Line Tools are a prerequisite, not a payload.** git, the osxkeychain helper and `cc`
  come from them, and they install only through `xcode-select --install`.

> `installsEveryPayloadAndNeedsNoDownloadTheSecondTime`, `reinstallsPayloadWhoseExecutableWasRemovedOrChanged`,
> `reinstallsPayloadWhosePinChanged`, `rebuildsProbeWhoseSourcesChanged` for both probes,
> `refusesDirectoryItCannotListAndLeavesItsFilesAlone`, `refusesOwnedDirectoryHoldingAnUnreadableEntry`,
> `refusesOwnedDirectoryHoldingAnUnreadableFile`, `refusesDirectoryItCannotWriteInto`,
> `refusesSymbolicLinkResolvingOutsideItsDirectoryAndWritesNothingThroughIt`,
> `acceptsSymbolicLinkResolvingInsideItsDirectory`, `refusesDanglingSymbolicLinkInsideItsDirectory`,
> `refusesDirectoryThatIsItselfSymbolicLink`, `refusesArchiveThatPlantsLinkLeadingOutside`,
> `refusesArchiveWhoseTopEntryIsLinkLeadingOutsideWritesNothingThroughItAndInstallsOnTheNextGoodRun`,
> `refusesArchiveWithLinkLeadingOutsideBeforeReplacingThePayloadAndInstallsOnTheNextGoodRun`,
> `refusesArchiveWhoseLinkLeavesItsOwnPayloadAndInstallsOnTheNextGoodRun`,
> `refusesArchiveWithAbsoluteLinkAndInstallsOnTheNextGoodRun`,
> `refusesArchiveWhoseRelativeLinkClimbsAboveItsPayloadAndKeepsTheOldPayload`,
> `refusesArchiveWhoseLinkClimbsAboveItsPayloadThroughAnotherOfItsLinksAndKeepsTheOldPayload`,
> `installsArchiveWhoseRelativeLinkClimbsOnlyWithinItsPayload`,
> `installsArchiveWhoseLinkPassesThroughAnotherOfItsLinksWithinItsPayload`,
> `refusesLinkThatClimbsThroughLinkWhoseTargetEndsInNewline`, `installsLinkToEntryWhoseNameEndsInNewline`,
> `installsTopLevelLinkWhoseTargetIsAnEntryNamedDotDotAndNewline`,
> `installsLinkThatClimbsOnlyToThePayloadRootItself`, `refusesLinkThatClimbsOneStepAboveThePayloadRoot`,
> `refusesArchiveWithSecondHardLinkAndKeepsTheOldPayload`,
> `refusesToWriteItsStampThroughLinkTheArchivePlantedAndLeavesTheLinkedFileAlone`,
> `refusesStampWithSecondHardLinkAndLeavesTheLinkedFileAlone`,
> `refusesDirectoryHoldingFilesItDidNotPutThere`, `exitsOneWhenDownloadFailsOrDoesNotMatchItsPin`,
> `downloadsAgainWhenTheCachedArchiveDoesNotMatchItsPin`, `followsRedirectsToTheArchive`,
> `leavesNoTransientEntryAfterSuccessAndNothingOfTheRefusedDownloadAfterFailure`,
> `refusesHomebrewPayloadOfAnotherMinorVersion`, `refusesAnotherPlatform`, `refusesRelativeDirectory`,
> `refusesMachineWithoutTheCommandLineToolsBeforeWritingAnything`,
> `refusesMachineWithoutHomebrewBeforeWritingAnything`, `installsIntoDirectoryNamedThroughLinkedParent`,
> `failsWhenAnArchiveLacksItsExecutable`, `printsTheDirectoryItInstallsIntoByDefault`,
> `printsTheNamedDirectoryAndInstallsNothing`, `installsAfterFirstRunKilledBeforeItsOwnerMarkerLanded`,
> `installsAfterFirstRunKilledAtItsFirstLanding`, `refusesMoreThanOneDirectory`,
> `installsMissingHomebrewFormulaThroughBrew`, `buildsTheProbesWithThePinnedToolchainLockedCratesAndLocalGo`,
> `writesNothingIntoTheHomeDirectoryNotEvenItsShellProfiles`,
> `reinstallsPayloadWhoseExecutableLostItsExecuteBit`, `installsNothingFromStaleStagingDirectory`

What will bite you: the link walk refuses a link that leaves the payload and comes back by name,
such as `../go/bin/go` at the top of the Go payload, although it points at the same file after the
move. What the script writes outside the home directory and the payload directory, `TMPDIR` and
the caches of go, cargo and Homebrew included, is not measured.

Nine guards have no test. Refusing a directory, or a file in it, that another user owns needs root
to create one, which is two guards. The guard that stops the script removing its own directory is
unreachable, since the refusals before it already rule out every path that would trip it. So is the
check, just before an unpacked payload is moved into place, that its destination still resolves
inside the directory: the destination's parent was resolved when the script made it, and whatever
stood at the destination was removed the line before. Moving the payload with `-f` changes nothing a
test sees, for the same reason, since nothing stands at the destination to overwrite. Writing
the owner marker without clobbering is unreachable the same way: the one marker it would refuse to
write through is a dangling link, which the directory check refuses first. Unpacking without
overwriting is unreachable as well, because the staging directory is always fresh, so a file already
in place could only be a second entry of the same name in one archive, and the pinned sha256 decides
the archive. Reading a link's own target whole decides: a top-level link whose target is `..` and a
newline names the entry of that name inside the payload, while the same target with its newline
dropped climbs above the payload and is refused. Reading the resolved path whole, rather than with
its trailing newline dropped, changes no verdict: a resolved path that differs from the payload's own
path only by a final newline names a sibling of the payload, which only a target climbing above the
payload reaches, and the walk refuses that climb whichever way the path was read. The same holds
for the inside check accepting a path that only starts with the payload's own, a sibling such as
`go-other`: only an absolute target or one climbing above the payload resolves to a sibling, and the
walk refuses both, so the inside check never decides alone. The walk's reads of the links it passes
through and the read of each link's own target decide, and both are held. curl's
certificate check is not a guarantee either: turning it off changes nothing a test sees, because the
pinned sha256 decides what is unpacked.

### It is driven over vsock, not SSH

`scripts/verify-on-macos-vm.sh` uses `tart exec`, which talks to the Tart Guest Agent over vsock.
Every non-vanilla Cirrus Labs image carries that agent. The source tree goes in as a tar stream
through `tart exec -i` and results come back on its stdout.

No guest address is involved, and that is deliberate: **a macOS host does not necessarily reach a
vmnet address at all.** macOS 15 added a Local Network privacy control, and a terminal application
without that permission reaches nothing on any local subnet while loopback and the internet keep
working:

| target                        | kind          | result         |
|-------------------------------|---------------|----------------|
| guest on the vmnet bridge     | local network | `EHOSTUNREACH` |
| the host's own bridge address | host-local    | reachable      |
| the host's own LAN router     | local network | `EHOSTUNREACH` |
| a public address              | internet      | reachable      |

Granting the terminal application Local Network access in System Settings makes SSH and rsync work.
The guest agent makes that unnecessary, which is why the scripts use it.

A reachable Lima guest beside an unreachable tart guest proves nothing about tart. Lima's guest sits on
a user-mode network and the host talks to it on loopback, so it is not subject to that control.

tart offers no loopback forwarding either. `--net-softnet-expose` forwards from the host's egress
interface, and its own documentation states that the forwarded port cannot be reached from the host.

## How a kernel test stays off the development machine

A test class that starts a sandbox, loads an AppArmor profile or calls the root policy helper carries
`@KernelTest` on the class itself, an annotation from `build-logic/kernel-guard` that gives it the
`kernel` tag. Class names decide nothing. Nine such classes once had names no pattern matched. On a
Mac host only `WardenExampleSimpleTest` of them executed, and the other eight are Linux-only.

Whether this JVM may do kernel work is one decision, `KernelEnvironment` in `build-logic/kernel-guard`.
It holds in exactly two places:

- a guest whose `/etc/warden-guest` is a regular file, owned by root, mode `0644`, holding exactly the
  token the provisioning scripts write
- a GitHub-hosted runner, `GITHUB_ACTIONS=true` with `RUNNER_ENVIRONMENT=github-hosted`

It guards against accidents, not against intent. Anyone who exports those two variables or writes that
file as root has decided to run the tests where they are, and nothing here stops them.

Four layers ask that decision, two act everywhere, and each catches a hole in the others:

| layer                                                                  | asks the decision | what it refuses                                                    |
|------------------------------------------------------------------------|-------------------|--------------------------------------------------------------------|
| discovery filter, in any JUnit launcher, Gradle's and an IDE's alike    | yes, and the gate | every `kernel` test outside a gate in a guest or runner, and anywhere a `kernel` tag the outermost class does not declare through `@KernelTest` |
| session listener, before any test class loads                          | yes, and the gate | sets `warden.processStart=refuse` in every task but a gate, a guest's or runner's `test` included |
| `PrivilegedProcesses`, both launchers' entry and their `startProcess`  | through the property | every start while `warden.processStart` is `refuse`, and a launch before it creates anything |
| `TestProcesses`, for every process a test starts                       | yes, and the gate | an argument naming `sandbox-exec`, `bwrap`, `aa-exec`, `sudo` or `apparmor_parser` as a word, in any case, in every task but a gate, a guest's or runner's `test` included |
| `processStartPolicy<SourceSet>`, every source set but `main`           | no                | `new ProcessBuilder`, `ProcessBuilder::new`, an `exec` call and `ProcessBuilder.startPipeline` outside the declared helper, everywhere |
| JFR `jdk.ProcessStart` recording, every test task but the gates        | no                | a recorded command naming one of the five tools the same way, and a recording that is missing, empty or unreadable, everywhere |

The two comparisons ignore case, because APFS resolves `/USR/BIN/SANDBOX-EXEC` to the tool, and read
each argument as text rather than as a path, because `sh -c 'sudo …'` starts the tool through a shell.
Both are `KernelTools` in `build-logic/kernel-guard`.

A kernel tool may start only where the machine permits kernel work and the JVM runs in a gate, and
the session listener, the discovery filter and `TestProcesses` all ask that of one predicate,
`KernelEnvironment.permitsKernelToolStarts`, so the production launchers are refused through the
property, and a bare JUnit launcher leaves the kernel classes out, in exactly the JVMs where
`TestProcesses` refuses a kernel tool. The plugin marks a gate's test JVMs with
`warden.enforcementGate=true` on the same tasks it tells apart as gates everywhere else, the
`EnforcementGate` ones, and every other test JVM with `warden.enforcementGate=false`, on the JVM's
command line. The predicate reads the marker from the arguments the JVM itself reports it received,
`RuntimeMXBean.getInputArguments()`, not from the property: a gate is a JVM whose input arguments
carry `-Dwarden.enforcementGate=true` exactly once, and any other count, value or spelling, `false`
and `true` both present or `true` twice included, reads as no gate. Measured on JDK 25, the command
line, an argument file, `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS` plain or naming an argument file,
`_JAVA_OPTIONS` and `-XX:VMOptionsFile` all appear there as that same argument, so a marker from the
environment beside the plugin's `false` makes two and reads as no gate, whichever of the two the
property ends up holding. A property a test sets after the start reads as no gate. So a
guest's or a runner's `test` refuses a kernel tool before anything starts, as a development machine's
does, and only the two gates start one. The audit records only the tasks that are not gates and
refuses every kernel tool it finds there. The wrapper of `TestProcesses` really starts perl for a
command that names one, so a start the machine alone permitted would be recorded and fail the audit.

What this cannot hold: the input arguments do not say where an entry came from. A JVM whose
environment carries the marker and whose command line carries no marker of the plugin's, such as a
JVM a test forks, reads as a gate on a machine that permits kernel work, and it gets no
`warden.processStart=refuse` either, because no session listener runs in it. A JVM a test forks with
no marker at all reads as no gate, but it gets no `warden.processStart=refuse` for the same reason, so
the production launcher in it is unrefused on any machine. A build script or an
init script that sets `warden.enforcementGate` on a test task replaces the plugin's `false` with its
own value, and is build code that can set anything. That matters only where the machine check
already permits kernel work, a provisioned guest or a GitHub-hosted runner, where the build's
environment is build configuration. The machine check itself reads the guest marker from the file
system and `GITHUB_ACTIONS` and `RUNNER_ENVIRONMENT` from the JVM's own environment, so on any machine
a JVM forked with those two variables set as on a GitHub-hosted runner and with the marker in its
environment reads as permitted. That is the limit: the check trusts the environment a JVM was handed.
A machine that permits no kernel work, with neither the guest marker nor those two variables, refuses
every kernel tool start whatever marker a JVM carries.

> `KernelEnvironmentTest`: `permitsKernelToolStartsOnlyInAnEnforcementGateOnAMachinePermittingKernelWork`,
> `readsAJvmWhoseInputArgumentsCarryTheMarkerOnceAsTrueAsAnEnforcementGate`,
> `readsAJvmWithAnyOtherCountValueOrSpellingOfTheMarkerAsOutsideAGate`, `readsAPropertySetAfterTheStartAsOutsideAGate`,
> `refusesKernelToolStartsInATestJvmNoEnforcementGateMarked`.
> `KernelTestsPluginFunctionalTest`: `permits kernel tool starts in the gates' test JVMs on a runner and in no test
> task's JVM`, `fails a test task on a runner that starts a decoy named like a kernel tool, as it fails one
> elsewhere`, `refuses kernel tool starts in a runner's test task whose environment adds the marker to the plugin's
> false`, `refuses kernel tool starts in a runner's test task whose build adds the marker to the plugin's false`,
> `reads a runner's test task as a gate when its build sets the marker itself, which replaces the plugin's false`,
> `reads a JVM a test forks with the marker only in its environment as a gate on a runner, unrefused`,
> `ProcessStartRefusalTest.jvmForkedWithTheMarkerInItsEnvironmentReadsAsGateExactlyWhereTheMachinePermitsKernelWorkAndIsNeverRefused`,
> `ProcessStartRefusalTest.jvmForkedWithNoMarkerReadsAsNoGateAndLeavesTheProductionLauncherUnrefused`,
> `refuses kernel tool starts in that forked JVM on a machine that permits no kernel work`,
> `leaves out a kernel class of a bare JUnit launcher on a runner, where every other reader refuses its starts`.
> `TestProcessesTest`:
> `refusesKernelToolsBeforeAnythingStartsInEveryTaskThatIsNotAnEnforcementGate`.
> `TestProcessesEnforcementGateTest`: `startsCommandNamingKernelToolThroughTheWrapperInAnEnforcementGate`.
> `ProcessStartRefusalTest`: `refusesEveryProcessStartInEveryTaskButAnEnforcementGate`,
> `linuxLaunchIsRefusedBeforeItChecksTheInstallOrOpensItsSession`, `macOsLaunchIsRefusedBeforeItStartsItsProxy`.
> `LaunchCleanupTest`: `cleanupFailureDuringFailedLaunchIsSuppressedOnTheLaunchFailure`,
> `cleanupThatSucceedsLeavesTheLaunchFailureAsItWas`, `errorFromCleanupStepIsSuppressedOnTheLaunchFailureRatherThanThrown`,
> `everyCleanupStepRunsAfterAnEarlierOneFailedAndEachFailureIsSuppressedInOrder`,
> `stepsThatRunEachThrowTheFirstFailureCarryingTheLaterOnesAfterEveryStepRan`, `stepsThatRunEachThrowAnErrorThatFailedFirst`,
> `releaseStepThrowingTheLaunchFailureItselfLetsEveryLaterStepRunAndSuppressesNothingOntoItself`,
> `stepsThrowingTheSameFailureRunEachAndThrowItOnceWithNothingSuppressedOntoItself`.
> `BwrapSandboxedProcessLauncherReleaseTest`: `launchFailingAfterItsSessionOpenedUnloadsAndRemovesTheSessionAndReleasesItsLock`,
> `launchWhosePolicyOutcomeIsUnknownKeepsTheSessionDirectoryAndReleasesItsLockWithoutUnloading`,
> `failedUnloadKeepsTheSessionDirectoryReleasesItsLockAndLaterSweepUnloadsAndRemovesIt`,
> `launchWhoseDiagnosticsFailAfterItsProcessStartedStillDestroysTheProcessStopsTheProxyAndClosesTheSession`,
> `launchWithControlPlaneWhoseDiagnosticsFailAfterItsProcessStartedStopsTheControlPlaneRelay`,
> `launchChecksTheInstallAfterTheRefusalAndBeforeItOpensTheSession`, `launchFailingWithAnErrorStopsItsProxyAndClosesItsSession`,
> `launchWhoseUnloadFailsWithAnErrorStillReleasesTheSessionLockForLaterSweep`,
> `releaseWhoseRelayStopFailsStillStopsTheProxyAndClosesTheSession`,
> `releaseWhoseProcessDestroyFailsReportsItAndStillStopsTheRelayAndProxyAndClosesTheSession`,
> `closeWhoseStopReportsFailStillStopsTheRelayAndProxyClosesTheSessionAndThrowsTheFirstReportFailure`,
> `launchFailingOnItsStartedReportStopsWhatThePayloadForkedBeforeTheSessionGoes`,
> `launchFailingOnItsStartedReportAsksThePayloadToStopAsCloseDoes`, `launchFailingOnItsStartedReportAfterThePayloadExitedReleasesOnce`.
> `BwrapSessionReleaseEnforcementTest.launchFailingOnItsStartedReportAtAnyMomentOfTheSetupLeavesNoProcessOfTheSession`.
> `OsSandboxedProcessLauncherReleaseEnforcementTest`: `launchFailingOnItsStartedReportOnceThePayloadStoppedForkingLeavesNoProcess`,
> `launchFailingWhileThePayloadForksLeavesNoProcessOutsideItsSandboxAndNoProxyAccepting`.
> `ControlPlaneRelayStartTest`: `startWhoseDiagnosticsFailAfterItBoundStopsListeningBeforeItThrows`,
> `startWhoseUnixSocketBindFailsLeavesNoTcpListenerBehind`, `startWhoseDiagnosticsFailWithAnErrorStopsListening`,
> `startWhoseDiagnosticsFailStopsItsUnixListenerToo`, `startWhoseUnixBindFailsWithAnErrorLeavesNoListenerOfEitherKindAndThrowsTheError`,
> `startsWhoseUnixBindFailsLeaveNoUnixDescriptorBehind`.
> `SandboxProxyServerStartTest`: `startWhoseUnixSocketConnectorFailsLeavesNoListenerAndNoJettyThreadBehind`,
> `startWhoseDiagnosticsFailWithAnErrorStopsListening`,
> `startWhoseUnixSocketConnectorFailsWithAnErrorLeavesNoListenerAndNoJettyThreadBehind`,
> `startsWhoseUnixSocketConnectorFailsToBindLeaveOneUnixDescriptorEachThatJettyNeverCloses`.
> `BwrapSessionStoreReleaseTest`: `sessionOpenWhoseDirectoryRemovalFailsKeepsTheCreationFailureAndStillReleasesTheLock`,
> `sweepThatMeetsAnErrorFromOneSessionReclaimsEveryOtherAndThrowsTheFirstErrorCarryingTheRest`,
> `sweepThatMeetsRuntimeFailureFromOneSessionReportsItAndReclaimsEveryOther`,
> `sessionWhoseDirectoryRemovalFailsAfterItsUnloadStillReleasesItsLock`,
> `sweepWhoseDiagnosticsFailOnEveryMessageReclaimsEverySessionReportsEachOnceAndThrowsTheFirstFailureCarryingTheRest`,
> `sweepWhoseDiagnosticsFailBesideAnErrorThrowsTheErrorCarryingTheDiagnosticsFailure`,
> `sweepMeetingTheSameErrorFromTwoSessionsReachesEverySessionAndThrowsThatErrorOnce`,
> `sweepWhoseSessionHolderFailsForOneSessionReportsItReleasesItsLockAndReclaimsEveryOther`,
> `sessionOpenMeetingAnErrorWhileCreatingItsDirectoriesRemovesTheDirectoryReleasesTheLockAndThrowsTheError`.
> `OsSandboxedProcessLauncherReleaseTest`:
> `launchWhoseDiagnosticsFailAfterItsProcessStartedDestroysTheProcessRemovesItsProfileAndStopsItsProxy`,
> `launchWhoseDiagnosticsFailAfterItsProcessForkedDestroysTheChildrenAsCloseDoes`,
> `launchWhoseStartFailsAfterItsProxyStartedStopsTheProxyAndRemovesItsProfile`,
> `releaseWhoseProcessDestroyFailsIsUnconfirmedRemovesTheProfileAndKeepsTheProxy`, `launchFailingWithAnErrorStopsItsProxy`,
> `launchFailingOnItsStartedReportAsksThePayloadToStopAsCloseDoes`,
> `closeWhoseProxyStopReportFailsStillRemovesTheProfileAndThrowsTheReportFailure`.
> `closeWhoseConsumerThrowsCheckedFailureOnTheProxyStopStillRemovesTheProfileAndThrowsItAsItself`.
> `GateTemporaryDirectoriesTest`: `refuses a directory spelled with a dot and removes it`, `resolves a link in the root,
> so the directory is spelled through no link`, `tries every directory and throws the first failure carrying the rest,
> naming each path and entry`.
> `SandboxProxyServerStartTest`: `startWhoseDiagnosticsFailAfterItBoundStopsListeningBeforeItThrows`,
> `startWhoseDiagnosticsFailWithCheckedFailureStopsListening`.
> `LaunchCleanupTest`: `stepsThatRunEachGoOnPastCheckedFailureAndThrowItAsItself`,
> `oneInstanceMetTwiceBehindAnotherFailureIsCarriedOnce`, `everyStepRunsUninterruptedAndTheStatusComesBackAfterThem`,
> `stepThatInterruptsItsThreadLeavesTheNextStepUninterruptedAndTheStatusSet`, `failureWhoseGetCauseThrowsStopsNoLaterStep`,
> `failureWithSuppressionOffStopsNoLaterStepAndCarriesNothing`,
> `instanceAlreadyCarriedDeeperAsSuppressedOrAsCauseIsNotCarriedAgain`.
> `BwrapSessionStoreReleaseTest`: `sweepWhoseConsumerThrowsCheckedFailureReclaimsEverySessionAndThrowsItAsItself`,
> `sweepThatMeetsAnUncheckedLockFailureReportsThatSessionAndReachesEveryOther`,
> `BwrapSessionStoreTest.consumerFailingOnTheSweepFailsTheFirstOpenOfJvmWithItsOwnFailureAndTheNextRuns`,
> `secondFailureMetTwiceInTheSweepIsCarriedOnce`, `sweepThatCannotListReportsItAndThrowsTheConsumersFailureOnce`,
> `sessionWhoseCloseFailsIsReportedOnceAsNotReclaimedAndNeverAsReclaimed`,
> `sessionOpenFailingRemovesItsDirectoryBeforeItReleasesItsLock`.
> `InterruptedReleaseTest`: `closeOnAnInterruptedThreadCompletesItsReleaseAndKeepsTheStatus`,
> `proxyClosedOnAnInterruptedThreadStopsReportsAndKeepsTheStatus`,
> `interruptArrivingWhileTheServerStopsStillEndsWithTheServerStoppedAndTheStatusSet`,
> `seatbeltLaunchOnAnInterruptedThreadKeepsTheStatusAndLeavesNoListener`,
> `bwrapLaunchOnAnInterruptedThreadKeepsTheStatusAndLeavesNoListener`.
> `SandboxedProcessTreeTest.gracefulWaitInterruptedOnceItWaitsParksRatherThanSpinsAndKeepsTheStatus`.
> `PrivilegedProcessesTest`: `releaseCommandWaitsThroughAnInterruptToItsOwnEndAndKeepsTheStatus`,
> `releaseCommandThatHangsStillEndsAtItsBound`, `releaseCommandRunOnInterruptedThreadWaitsForItsOwnEndWithoutSpinningAndKeepsTheStatus`.
> `SandboxProxyServerStopTest`: `slowStopRunsOnItsOwnNamedDaemonThreadThatHasEndedWhenTheStopReturns`,
> `stopThatNeverReturnsEndsTheWaitAtItsBoundAndKeepsTheInterrupt`,
> `stopThatOverrunsEndsAtTheThreadPoolStopTimeoutPlusOneSecondAndThrowsNamingThatBound`,
> `stopThatFailsIsThrownCarryingWhatTheStopThrew`, `stopThatOverrunsItsBoundLeavesNoTcpListenerThatAccepts`,
> `stopThatOverrunsItsBoundLeavesNoUnixListenerThatAccepts`,
> `stopThatOverrunsWhileInterruptedKeepsTheStatusAndLeavesNothingAccepting`, `stopThatHangsAcceptsNothingWhileItIsWaitedFor`,
> `listenerThatFailsToShutDownIsThrownAndTheServerStillStopsWithNothingAccepting`,
> `stopThatOverrunsBeforeTheAcceptorThreadRanLeavesNoTcpListenerThatAccepts`,
> `stopThatOverrunsBeforeTheAcceptorThreadRanLeavesNoUnixListenerThatAccepts`,
> `listenerWhoseCloseFailsIsThrownOnceAndTheServerStillStopsWithNothingAccepting`.
> `SandboxProxyServerStartTest`: `serverHoldingConnectorWithoutAcceptorThreadIsRefusedBeforeItListens`,
> `proxyStartsItsTcpAndUnixConnectorsEachWithAnAcceptorThread`.
> `BwrapSessionReleaseEnforcementTest.closeLeavesTheProxysUnixSocketNotAccepting`.
> `SandboxedProcessTreeTest.interruptArrivingAnywhereInTheCloseIsKept`.
> `OsSandboxedProcessLauncherReleaseEnforcementTest.closeInterruptedAnywhereInItsRunThrowsNothingKeepsTheStatusAndLeavesNothing`.
> `BwrapSandboxedProcessLauncherReleaseTest`: `twoConcurrentClosesAndThenThirdReleaseTheSessionOnce`,
> `closeDuringRunningReleaseWaitsForItsEndAndThrowsNothingOfItWhileTheCloseThatRanItNamesItsFailure`,
> `closeAndForcedDestroyFromTheDiagnosticsConsumerAfterTheVerdictReturnAndRunNothingAgain`,
> `forcedDestroyFromTheDiagnosticsConsumerAfterTheVerdictStillKillsTheTree`,
> `closeInterruptedWhileAnotherCloseReleasesReturnsOnlyOnceThatReleaseEndedAndKeepsTheStatus`,
> `forcedDestroyOnAnotherThreadDuringTheReleaseKillsWithoutWaitingForIt`.
> `ReleaseOnceTest`: `waiterInterruptedWhileItWaitsStillReturnsOnlyOnceTheReleaseHasEnded`,
> `waiterInterruptedWhileItWaitsKeepsTheStatus`, `waiterInterruptedBeforeItCallsStillWaitsAndKeepsTheStatus`.
> `OsSandboxedProcessLauncherReleaseTest`: `twoConcurrentClosesAndThenThirdStopTheProxyOnce`,
> `closeAndForcedDestroyFromTheDiagnosticsConsumerAtTheDeliveryReturnAndRunNothingAgain`,
> `forcedDestroyFromTheDiagnosticsConsumerAfterTheConfirmedEndKillsNothing`,
> `forcedDestroyOnAnotherThreadDuringTheReleaseKillsWithoutWaitingForIt`.
> `OsSandboxedProcessSignalRaceTest.closeDuringTheBindGuardsActKillsTheTreeBeforeAnyTermAsTheGuardReports`,
> `SandboxControlPlaneBindGuardEnforcementTest.closeDuringTheGuardsActKillsThePayloadBeforeItHandlesAnyTerm`.
> `OsSandboxedProcessLauncherReleaseTest.launchThatFailsAfterTheHostStartKillsTheWholeTreeStopsTheProxyAndRemovesTheProfile`,
> `launchWhoseProfileWriteFailsLeavesNoProfileStartsNothingAndStopsTheProxy`.
> `SandboxTimeoutsTest`: `everyTimeoutRefusesValueAboveTheMaximumByItsName`,
> `everyTimeoutAtTheMaximumLeavesTheDerivedCloseWaitAndEveryDeadlineInsideLongOfNanoseconds`.
> `ControlPlaneRelayDiagnosticsTest`: `acceptFailureWhoseReportFailsKeepsTheLoopAcceptingAndTheCloseHolds`,
> `connectionFailureWhoseReportFailsReachesTheThreadsHandlerAndNeverTheClose`, `closeLeavesNoListenerByTheTimeItReturns`,
> `closeReturnsOnlyOnceTheAcceptLoopHasLeftItsListener`, `interruptArrivingWhileCloseWaitsDoesNotEndTheWaitAndComesBack`,
> `waitForAnAcceptLoopThatNeverLeavesEndsAtTheDrain`, `drainUnderOneMillisecondCannotMakeCloseWaitForever`,
> `closeFromTheAcceptThreadsOwnConsumerDoesNotWaitForItself`, `acceptFailingForGoodPausesBetweenItsReports`,
> `socketFailureWhileOpenIsReportedAndTheLoopKeepsAccepting`, `acceptFailingBecauseTheRelayClosesIsNotReported`,
> `loopThreadThatCannotStartClosesBothListenersEndsTheOtherAndThrows`,
> `connectionThreadThatCannotStartClosesThatConnectionReportsItAndKeepsAccepting`,
> `closingAgainOrFromSeveralThreadsReportsStoppedOnce`, `connectionWaitingWhenTheRelayClosesReportsNoFailure`.
> `SandboxProxyServerDiagnosticsTest`:
> `deniedRequestIsAnswered403WhateverTheConsumerThrowsAndTheFailureReachesTheThreadsHandler`.
> `OsSandboxedProcessLauncherLinuxEnforcementTest`:
> `launchFailingAfterItsPolicyLoadedAndItsProxyStartedLeavesNoSessionNoProfileAndStopsItsProxy`,
> `refusesTheLaunchWhenTheDenyCoversWardensOwnReservedPaths`. > `OsSandboxedProcessLauncherLinuxRefusalTest`:
> `launchRefusedByTheProcessStartPropertyLeavesTheSessionsDirectoryAsItFoundIt`.
> `KernelTestsPluginFunctionalTest`: `tells every test JVM outside a guest to refuse a process start, a runner's test
> task's too`, `leaves a process start unrefused in both gates' test JVMs on a runner`.

The filter and the listener sit in a library on the runtime classpath of every JVM test suite. A test
task whose classpath does not hold it refuses to start, so one given some other classpath cannot run a
kernel class unfiltered. The plugin acts on every project that applies `java-base`, so a project
without JVM test suites still gets that refusal for every test task it registers. The source rule exempts only the files a build lists in
`kernelTests.processStartHelpers`, which for warden-core is its `TestProcesses`. The rule of a source
set runs before that source set's Java compiles, so every test task that runs those classes, the
gates and another project's tests of a test fixture included, waits for it, and a start written
outside the helper stops `test` before that start can run, not only `check`.

The annotation goes on the outermost class, never on a method or a nested class. A method tag would
leave the class's own `@BeforeAll` running for its untagged methods, so the filter fails discovery
instead.

The tag comes from an annotation in the guard library, rather than from a bare `@Tag("kernel")`, so a
kernel class compiles only where the guard is on its classpath. An IDE that compiles the class itself
with the guard jar gone from Gradle's caches fails to compile it. One that runs the classes Gradle
compiled, on a runtime classpath without the jar, drops the missing annotation and with it the tag, the
filter and the session listener. So the plugin copies the guard jar's two `META-INF/services`
registrations into every test suite's own resources. A launcher that reads them without the guard
fails with a `ServiceConfigurationError` before any test runs, and one that also finds the guard's own
copy loads each provider once. For the same
reason the filter fails discovery on a `kernel` tag that the class does not declare through
`@KernelTest` itself, whether it comes from a superclass, an interface, another annotation or a bare
`@Tag`. Each of those compiles without the guard, and none of them is what the gate's verdict counts.

`./gradlew :warden-core:test --tests '*DenyEnforcementMatrixTest'` answers `No tests found` on a
development machine, and an IDE's runner leaves the class out the same way.

What will bite you:

- a kernel class whose annotation is lost still runs its fixtures up to the first refusal, so it can
  compile its C probes with `cc` before the production guard or `TestProcesses` stops it
- a launch is refused before it checks the install, opens a session, copies a tool or starts a proxy, so
  a refused launch leaves nothing in `/var/lib/warden/sessions`. On Linux the request's checks and the
  checks of the host tools run before the refusal and create nothing, so a refused launch on a machine
  without `bwrap` reports the missing tool, not the refusal. A
  launch that fails before its process started releases what it created, every step whether an earlier one
  failed, the relay, the proxy and the session on Linux and the profile and the proxy on macOS, a profile file whose
  write failed half way included. One that fails
  after the start closes the process it built right after the start, as `close()` does: the TERM round and the
  graceful wait, the kill of what outlived it, then the release once. Between the start and that process object only
  the object's own construction runs, and a failure there kills the whole tree with the forced kill before it
  releases the rest as above. On macOS that construction starts the bind guard, and a timeout whose use overflowed
  reached it until `SandboxTimeouts` refused every timeout above 10000 days. Before that a failed launch killed the
  direct process alone, so on Linux it left the tree to the session's own scan before the unload, and on macOS
  to one walk. Either way each step's failure, an `Error` included, is added to the launch's own failure as a
  suppressed exception, never a failure onto itself. A diagnostics consumer that throws on the launch's own
  report of the started process fails that launch, which closes as above, because the caller never receives
  the process. A process's close runs every one of the same steps whether an earlier one failed, and
  throws the first failure carrying the rest. A session whose unload fails keeps its directory, which is
  the sweep's only handle on a profile that may still be loaded, and still releases its lock, so a later
  sweep unloads and removes it. A session whose unload succeeds removes its directory and releases its
  lock even when one of the two fails. A session whose directories cannot be created, an `Error`
  included, removes what it made and releases its lock, and throws the creation failure with a failed
  removal suppressed on it, and it removes the directory before it releases the lock, so no other JVM's sweep
  takes the session while it goes. A sweep goes on past a session it cannot lock or reclaim, whatever failed:
  a runtime failure, a failing session holder or an overlapping lock in this JVM included, reports that session
  once in the diagnostics and releases its lock, and an `Error` is thrown after every other session was reached,
  the first one carrying the rest, an instance already carried anywhere under the first being carried once. A
  diagnostics consumer may throw anything, a checked exception too, because Kotlin has none and
  `Consumer<String>` declares none. What it throws changes nothing on a release. On a calling thread, the
  launch, the close and the sweep, every step still runs, each session is still reported once, and the
  consumer's first failure comes out as itself, undeclared, suppressed onto what the operation throws or
  thrown at its end carrying the rest. The first sweep runs on the first open of a JVM, so a consumer failing on it
  fails that JVM's first launch with that very exception after every session it reached, and the next
  launch runs. A later sweep runs on a thread nobody waits on. On a thread nobody waits on there is nothing to carry it: the relay's accept and connection
  reports, the proxy's report of each request's decision and everything the macOS bind guard reports hand what
  the consumer threw to that thread's uncaught exception handler and go on. The accept loop keeps accepting and
  a denied request still gets its 403. A proxy's request report has no route to a launch, so a failing consumer
  there is seen only by that handler, which prints to stderr unless the embedder set one. A release does not stop for an
  interrupt: each step of a close or a failed launch runs on a thread that is not interrupted, what the proxy reports
  it still reports, and the status comes back when the steps are done, so a close on an interrupted thread costs what any close
  costs and throws nothing for it. That holds for an interrupt that arrives while a step runs, too: the AppArmor `unload`
  a release runs is waited for to its own end through it, and only its privileged-command timeout, 3 min by default,
  ends a command that hangs, killing it and reporting the release's outcome unknown. Without that 24 of 70 interrupts
  timed into the release on a Linux guest made `close()` throw and left the session directory behind. The proxy's
  Jetty stop runs on a daemon thread of its own, because Jetty's stop clears the interrupt status of the thread it runs
  on: 46 of 176 interrupts timed into a proxy close were lost that way. Close waits for that thread through an interrupt
  for at most Jetty's thread-pool stop timeout plus one second, 6 s by default, and past that throws that the stop did
  not end while the stop finishes on its own thread. Before it waits, close shuts every proxy connector down and closes
  its listening socket, TCP and unix, on its own thread, so a close that throws past that bound leaves nothing accepting
  on the connectors warden builds. Jetty closes its listeners inside its stop, so a stop that hung before that point
  left the port accepting after close threw. Each connector warden builds has one acceptor thread, and the proxy
  refuses to start a connector without one: Jetty leaves the socket of a connector without an acceptor thread to its
  selector, which closes it only in the stop, and 20 of 20 such TCP and 20 of 20 such unix connectors still accepted
  after close threw on the host. With one acceptor the close shuts the socket at once, also before the acceptor
  thread first ran. The release runs once per process on both platforms. A `close()` that comes while another close
  releases waits for it to end, through an interrupt with the status kept, and throws nothing of it. The close that
  ran the release throws its failures. On Linux every `close()` reaches its own verdict on the end, a concurrent or
  later one included, and the diagnostics lines produced while closes run are delivered only after the verdict, so a
  consumer that calls `close()` from a line makes an ordinary later call.
  `destroyForcibly()` has no such exception: on any thread, that one included, it shuts the gate and kills the tree,
  and it never waits for the release. On macOS the whole close runs inside the release, and when a close comes during
  the bind guard's act the close may be the thread that runs the guard's kill. A forced call that returned on that
  thread left the payload that bound outside loopback to the close's TERM and graceful wait in 40 of 40 such closes
  on the host. Before the release ran once three closes unloaded a Linux session three times, two of them at once,
  and a `close()` from the consumer's report that the proxy stopped re-entered the release on its own thread without
  end. A launch on an
  interrupted thread fails closed with the status kept. What this does not hold is a
  throwable built to fight it: one whose `getCause` throws stops no later step and its cause goes unread, and one with
  suppression turned off stops no later step and silently carries nothing. A proxy or a control-plane relay whose start fails after it bound, an
  `Error`, a diagnostics consumer that throws on its start or a unix socket that cannot be bound
  included, stops listening, and the proxy stops its Jetty threads, before the start throws. The relay
  waits for its accept loop to leave the listener before a close or a failed start returns, through an interrupt and for
  at most its drain time, because on Linux a listener keeps accepting until the thread blocked on it wakes, and a closing
  relay reports no connection it cut. An accept that fails for good, real `EMFILE` being the known way, reports and pauses
  100 ms, so it costs a report ten times a second rather than a spinning thread. The relay
  closes the unix listener it could not bind. Jetty does not: its connector opens the channel and binds
  it inside one private method, so a proxy whose unix socket cannot be bound leaves one unix descriptor
  open that warden cannot reach, one per failed start. Each gate run gives its test JVMs a
  `java.io.tmpdir` of their own, a fresh owner-only `warden-gate-` directory under `/tmp` as the kernel
  resolves it, `/private/tmp` on macOS, spelled without a dot or a link in at most 45 bytes, shorter than
  the per-user one, because a unix socket path has 104 bytes on macOS. After the gate's test JVM ended, a
  failed test or a halted JVM included, the gate fails if that directory holds any entry, naming the
  entries, and also if it cannot read the directory any more, because a class removed or closed it. A static
  initializer that ran before JUnit's first callback, a `PER_CLASS` constructor and a static `@TempDir` JUnit is
  told to keep are all seen by it, and it blames nobody. Each JVM also reports the `java.io.tmpdir` it reads when
  its session opens and after each kernel class, and the gate compares those with the directory it created,
  not with anything the build could move along with it, so `_JAVA_OPTIONS`, an argument provider, a `doFirst` or
  `System.setProperty` fails the gate whatever else they move. To name a class, `@KernelTest` carries the kernel
  guard's extension, which lists the directory before and after the class, JUnit's own `junit-<digits>` directories
  aside, and fails a class whose `java.io.tmpdir` is not what the gate's property says. Parallel classes or forks can
  make that extension name the wrong class, and the gate's check holds all the same. The directories are removed at the
  end of the build, every one tried, a directory that cannot be removed fails the build naming its path and entries,
  and one already gone is nothing to report. What this leaves out: a class that moves `java.io.tmpdir` and restores it
  inside itself, so no report reads the move, and a process outliving the test JVM that writes after the check, whose
  entry goes with the directory unnamed. A build killed from outside leaves its directory with nothing to
  reclaim it. The per-user temporary directory on macOS is not checked, because the system's own services write into it
  while a class runs, a background download from a sandboxed payload's own `CFNetworkDownload_` file included, so a
  class can leave an entry there unseen. And a JVM a test forks reads its platform's default unless it is given the
  path, the per-user directory on macOS and `/tmp` on Linux, so what it leaves is out of sight too.
  The Linux launch classes write their launch
  logs into such a directory, and the classes that write a log beside it remove the log after its
  launch. `AppArmorExceptionContainmentEnforcementTest` and `AppArmorResolvedSpellingEnforcementTest`
  also hold that each of their launches, the refused ones included, leaves no session and no warden
  profile behind. The host cases reach these failures through
  package-private launch seams whose refusal, install check, session store, policy load and process
  start a test replaces, so none of them clears `warden.processStart` or starts a kernel tool
- a test JVM that halts writes an empty recording, which fails its task, while one that exits normally
  writes a recording only of what it started through the JDK. A process forked by native code is not
  recorded
- `TestProcesses` starts a command through `/usr/bin/perl` in a process group of its own when the
  call names a working directory and an environment, `start(command, directory, environment)`, and
  for every `run`, on macOS and Linux alike, so perl is a prerequisite of the tests. `start(command)`,
  `start(command, input)` and `TestProcesses.startWithoutTheWrapper` are plain JDK starts that run in the test
  JVM's process group, recorded for the cleanup like the others. perl receives the program as the command
  names it and does the JDK's own search, ported from `JDK_execvpe` and `execve_with_shell_fallback`
  in `childproc.c` of the JDK the build runs on, so the Java side predicts nothing about a command.
  A program holding a `/` is executed as given, a relative one from the command's working directory.
  A start that hands an environment searches a bare name on the `PATH` the test JVM started with, or
  `:/bin:/usr/bin` without one, the JDK's `parentPathv`: an empty entry becomes `.`, the name is
  joined with one `/` unless the entry already ends in one, an entry whose joined length reaches
  `PATH_MAX`, 1024 on macOS and 4096 on Linux, is skipped, and each joined spelling is executed
  through `execvp`, whose shell fallback runs a script without a `#!` line, so a script sees the
  `$0` a plain start gives it and the command's own `PATH` plays no part in the search. `run` leaves
  the environment untouched, so perl executes a bare name through `execvp` over the environment it
  hands the command, as the JDK does for such a start, and without a `PATH` that search does not
  look in the working directory. A start enters the cleanup record once its exec is reported, so a
  refused one leaves nothing in it, while the JDK's process-start recording holds the perl of every
  wrapped start. The bare-name cases run both starts in a
  child JVM that `env -i` starts with a `PATH` the case builds, so the search over the JVM's own
  `PATH` is held without the host's environment. perl starts with an empty
  environment and reads the command's from its standard input, a pipe from the JVM: a length, then
  every variable in the encoding the JDK writes an environment in. A short or malformed read refuses
  the start with its reason, so the environment never reaches the disk and the command never runs
  with less of it. No variable acts on perl, dyld, libmalloc, libobjc or the Linux loader before the
  exec, `OBJC_HELP`, `MallocStackLogging` and `LD_DEBUG` included, `LD_DEBUG` held by the variable
  case's run in the Linux guest, and the command receives exactly the environment a plain start hands it, an empty value,
  an equals sign and a newline in a value, a key outside ASCII, `PERL*`, `OBJC_*` and locale
  variables, a 200 KB value, 3000 variables and an empty key included. On Linux the kernel refuses a
  single string over 128 KiB, so the 200 KB value refuses both starts alike, and neither start
  delivers an empty key, so the case compares the two outcomes whole, a refusal included. The input's path, or a dash
  when there is none, comes before the program in perl's arguments, so a relative program named like a switch, `-l/tool`, runs. perl
  reports the exec on its standard error, which it keeps close-on-exec and replaces with the
  command's merged output, so `start` returns at the exec itself, also for a set-user-ID command
  such as `top` whose arguments no other user can read. A command that cannot be executed is refused
  with an `IOException` reading `Cannot run program "…" (in directory "…"): Exec failed, error: N
  (text) `, with the working directory where one was set and the trailing space. For a path, N is the
  exec's own errno, 2, 13, 20, 62 or 63 among them on macOS. For a bare name the search passes over
  an entry whose exec failed with 13, 2, 20, a loop, a stale handle, an absent device or a timeout,
  and stops at the first entry that failed with any other errno, which N then is, 63 for a spelling
  with a component over the 255-byte name limit among them. A search that passes every entry gives 13 when any entry
  gave 13, a file without execute permission, a directory, `.` or an entry that cannot be searched,
  and otherwise the last entry's errno, 63 when the last entry was skipped for its length. An empty
  name gives 2.
  The text is the C library's own for that errno. A NUL anywhere in the command is refused with an
  `IOException` reading `invalid null character in command`. The tests compare each of these with a
  plain start of the same command, and a perl that
  ends before it reports the exec says that no errno came back. A start the JDK refuses itself, a
  missing working directory or an argument list too long, names the command with the JDK's own
  text and keeps the JDK's exception as its cause. A perl stopped before its exec is killed with its
  group and the start refused after ten seconds. A start on an interrupted thread waits for the
  exec, returns the process and leaves the interrupt set, as a plain start does, and `run` then fails
  its own wait at once with an `AssertionError` for a command still running. `run` hands the command its input through a file holding only the input, which perl
  opens onto the command's standard input once the environment is read, and removes it afterwards, so
  one that exits without reading it still completes. `run` hands the command the test JVM's
  environment in the order a plain start that hands its child an environment does, which need not be
  the order of a plain start that leaves the environment untouched. The command's standard input is therefore a
  regular file, not the pipe a plain start hands it. The input is written in UTF-8, and one holding a
  lone surrogate is refused with an `UnmappableCharacterException` before anything starts, leaving no
  input file behind. The process a start returns has its error stream read to the end and closed,
  because perl's standard error carried the exec report and the command's own goes into its output,
  so reading it throws an `IOException` reading `Stream closed`, where a plain start that merges the
  error stream returns its end at once. A
  command under the decided profile reads that file through the descriptor it is handed although it
  cannot open the file by name, `cat` and Node alike, unlike the inherited log file Node aborts on,
  see `macos-seatbelt.md`
- what bites you in `TestProcesses`: the command's environment and the search equal a plain start's
  for every value valid in the JVM's `sun.jnu.encoding`. An inherited value or a `PATH` entry with
  bytes invalid in it reaches the command, or is searched, as the JVM decoded it, while a plain
  start hands an unmodified inherited value's own bytes and searches the `PATH` the JVM started with
  byte for byte. On macOS the encoding is UTF-8 under every locale the cases set, so a value holding
  a byte that is no UTF-8 differs, and on Linux the C locale makes it ASCII, so a UTF-8 value differs
  as well. A `PATH` entry that ends in such a byte one byte under the limit is skipped by the
  wrapper, which measures the three bytes of the replacement character, and searched by a plain
  start. The same decoding can make the wrapper run another program: it searches the
  entry spelled with the replacement character's bytes, so a directory of that name is searched in
  place of the raw one, and on Linux a plain start runs the raw directory's program while the
  wrapper runs the decoded directory's. APFS refuses a name holding such a byte, so on macOS the
  plain start gives 2 there. The environment still goes over the pipe, so the wrapper's own perl never reads the
  command's variables
- the command's exec carries exactly the bytes a plain start's would, so its environment limit is
  the plain limit to the byte, and so is its argument limit as long as the command's environment is
  larger than the wrapper's own arguments to perl, its path, its script, the input's path, the
  search mode, the `PATH` it searches and the program. With a smaller one the start of perl decides:
  the wrapped start refuses with 7 below the largest argument list a plain start takes by 1898 bytes,
  plus the bytes of the `PATH` the JVM started with, which goes to perl as the search's argument, plus
  the program's bytes on macOS and a fixed 13 bytes on Linux, plus the input's path, its bytes for
  `run` and one byte for a `start`'s `-`, plus the search mode's bytes, `parentPathv` for a `start`
  and `environ` for `run`, less the bytes of the command's environment as a plain start hands it,
  each variable's `NAME=value` and its NUL terminator, and eight bytes for each variable. On Linux
  the program's length cancels, because the kernel counts the exec's file name as well, so the 13
  bytes stay those of `/usr/bin/true` whatever the program, held in the Linux guest by the rows with
  `/usr/bin/true` and `/usr/bin/../bin/true`. A variable with bytes invalid
  in the JVM's encoding counts with its raw bytes, since a plain start hands those. So for `start`
  with `/usr/bin/true` in a JVM whose environment holds only `PATH=/usr/bin:/bin` it is 1909 bytes on
  Linux, and on macOS, where the JVM adds `__CF_USER_TEXT_ENCODING` built from
  `~/.CFUserTextEncoding`, 1863 in the macOS guest, whose file holds 7 bytes, and 1861 on this host,
  whose file holds 9. A longer `PATH` in the environment adds as many bytes to the wrapper's
  arguments as to the environment, so it leaves the window as it was. `run` names its input
  `warden-test-input-` and a UUID in `java.io.tmpdir`, so the path's length is fixed for a given
  temporary directory. The case
  that reads back more output than a pipe holds, a `ps` listing of a 200 KB command line, runs on
  macOS only, because procps-ng 4.0.4's `ps -ww` in the Linux guest prints at most 131072 bytes of a
  command line whose `/proc` entry holds all 200018. A variable the test JVM inherited
  under Gradle already arrives with each invalid sequence replaced, so a plain start in that JVM hands
  the command the same bytes
- eight of its guards are not held. The wrapper's exit code after a failed exec, 127 or any other,
  because `start` has thrown before any caller sees the process. Passing over a `PATH` entry whose
  exec failed with a stale handle, an absent device or a timeout, because no local file system
  gives an exec those errnos. That a start without a working directory reads a
  relative program and a relative `PATH` entry from the JVM's own working directory, because no test
  writes into it. The status reader failing, which reading the wrapper's own pipe never does. perl's
  refusal of a short or malformed environment, its text and the length check, because the JVM always
  writes a whole one, and only a JVM that dies ends the pipe early, with no one left to read the
  refusal. Telling a refusal from the exec report, for the same reason: every refusal perl reports
  needs an environment it cannot read, an input file it cannot open or a standard error it cannot
  merge, and the JVM writes a whole environment and creates the input file readable by its owner.
  Asking for no more of the environment than its length, because nothing follows the environment in
  the pipe while perl reads it: a `start` caller writes the command's input only after the exec, and
  `run` closes the pipe after the environment. Closing the pipe once `run` has handed the environment
  over, which only frees the JVM's end after perl has put the input file on the command's standard
  input
- after each `TestProcessesTest` case its cleanup kills the group and every descendant of each
  process `TestProcesses` started during the case, and spares whatever a process started before
  the case starts during it. It leaves three kinds of process: one `TestProcesses` started before the
  case's instance was made, a `@BeforeAll` start included, one that left its group with `setsid` once
  its parent had exited, and the child of a plain start once that start exited, because none of them
  is in a group or a tree the cleanup still reaches. A group is killed only while its leader still
  holds its pid, or while no process holds that pid. A pid is not given to a new process while a group
  of that number exists, so a group whose leader the JDK has reaped holds only what the leader left in
  it, and a pid another process now holds names a group that is not the case's. The one window left
  is a pid handed out between that check and the kill, which takes the pid counter wrapping within
  milliseconds. `killRecorded` kills the pid a case's command wrote, with its descendants, only when
  that process started no earlier than the first process the case started, and descends from what the case started or has
  left the test JVM's tree, so a pid file naming an older process kills nothing. It checks the pid and
  then kills it, so a pid freed and handed to a new process between the two would be killed, the same
  window of the pid counter wrapping within milliseconds that the group kill has. Both start times come
  from `ProcessHandle`, so they share one clock. On macOS it resolves milliseconds and reads up to one
  millisecond early, measured on the host. On Linux the JDK adds 10 ms ticks to a boot time it reads in
  whole seconds, so a start time there reads up to a second early against `Instant.now()`, but by the
  same amount for every process. Measured in the Linux guest, start times read up to 60.8 ms early,
  which is how far past its `btime` second the guest booted, and they hold only whole milliseconds.
  A process older than the case's first start by less than one millisecond on
  macOS, or one tick on Linux, is taken as the case's
- `LaunchedApps` watches the routes through Safari and Terminal. It records every process named like
  the apps or their helpers before a case. At the end it stops every app that appeared, whoever started
  it, matched by its name and its bundle executable, `/Safari.app/Contents/MacOS/Safari` or
  `/Terminal.app/Contents/MacOS/Terminal`, and every helper-named process that appeared and whose
  origin is one it stops. The origin is the helper's parent, or, once launchd is the parent, the
  process macOS holds responsible for it, read with `responsibility_get_pid_responsible_for_pid`
  through the JDK's foreign function API, so the test JVMs run with native access enabled. A helper
  is remembered once seen with a stopped origin, so one whose app dies first is still stopped. A
  helper-named process no stopped app started, an app's lookalike outside its bundle and the helpers
  of an app that ran before the case are spared. Linux gives no responsible process, so there a
  helper whose parent exited before it was seen is spared. Measured in the macOS guest, every WebKit
  and Safari helper a Safari starts has launchd as its parent and that Safari as its responsible
  process, while a WebKit GPU helper SoftwareUpdateNotificationManager started has that app as its
  responsible process and is spared. It sends TERM to what it
  stops and waits up to five seconds for all of it together, then sends KILL in rounds to whatever is
  left, a helper started in answer to TERM included, waiting up to a second each, all within ten
  seconds of the start of the close, and then fails the case when one it should have stopped is left, within that limit as well when one outlives every KILL. Four of its guards are not held on the host.
  Repeating the origin pass within one listing, because the next listing of the same close finds a
  helper whose origin a later entry condemned. Waiting after a KILL round, because the next listing
  kills again whatever is still dying and the limit ends the rounds either way. Reading the responsible process and refusing launchd as
  an origin, because on the host the responsible process of every reparented helper is the terminal
  that started the JVM, and in the guest Safari's helpers exit with Safari, so a cold Safari case
  leaves the same processes with either guard dropped. A zombie keeps no command, so it
  drops out of the listing rather than holding the close
- `DYLD_*` variables reach a command only when SIP does not protect it. The helper's own perl is
  protected and starts with an empty environment, the command receives them with the rest of its
  environment, and a protected command such as `/usr/bin/env` then drops them itself where SIP is
  on, as it would without the helper. The DYLD test reads `csrutil status` and holds the drop where SIP is on and the
  variable reaching `/usr/bin/env` where it is off, so its verdict depends on that state of the
  machine it ran on, and a status other than enabled or disabled fails it. The branch where SIP is
  on is unverified in a guest, because the macOS guest runs with SIP off, so only a machine with SIP
  on, such as a development Mac, runs it
- a command that exits has its process group killed before its output is read, because the JDK
  closes a pipe nobody is reading yet when the process exits, so an orphan holding the pipe would
  otherwise end the read on some runs and hold it on others. A command that outlives its timeout
  loses its group and every descendant alive at that moment. A descendant that called `setsid` and
  whose parent has already exited is in neither, so it escapes both, holds the read open until the
  deadline and outlives the call

> `TestProcessesTest`: `resolvesBareExecutableOnTheTestsPathNotTheCommandsPath`,
> `bareDotIsRefusedWithThePlainStartsText`, `emptyProgramNameIsRefusedWithThePlainStartsText`,
> `refusedStartsLeaveNothingInTheStartRecordWhileTheStartThatRunsIsRecorded`,
> `nulInTheCommandIsRefusedWithThePlainStartsExceptionAndText`,
> `bareScriptFoundThroughAnEmptyPathEntrySeesTheSameDollarZeroAsThePlainStart`,
> `bareScriptFoundThroughRelativePathEntriesSeesTheSameDollarZeroAsThePlainStart`,
> `bareNameOnlyBehindAnUnsearchableDirectoryOnThePathGetsThePlainStartsErrno`,
> `bareNameOverTheNameLimitGetsThePlainStartsErrno`, `everyPathThatCannotBeExecutedGetsThePlainStartsErrno`,
> `bareNameIsRefusedAtTheFirstEntryWhoseExecStopsTheSearchAsThePlainStartRefusesIt`,
> `bareNameOnlyBehindEntryThatCannotBeSearchedGetsThePlainStartsErrno`,
> `bareNameWithoutSearchPathIsSearchedOnTheDefaultPathAsThePlainStartDoes`,
> `startsWithoutWorkingDirectoryRunInTheTestJvmsProcessGroupWhileTheWrappedStartLeadsItsOwn`,
> `runRefusesInputHoldingLoneSurrogateAndLeavesNoInputFile`, `runHandsTheCommandItsInputAsRegularFile`,
> `runHandsTheEnvironmentInTheOrderAnEnvironmentHandingPlainStartHandsIt`,
> `startedProcessHasItsErrorStreamClosed`,
> `passesPerlVariablesToTheCommandWithoutApplyingThemToTheWrapper`,
> `passesPerlVariablesBeyondPerl5ToTheCommand`,
> `returnsOnlyTheCommandsOutputWhenItsLocaleIsNotInstalled`, `reportsMissingExecutableAsIoExceptionWithItsErrno`,
> `reportsAnExecutableWhoseInterpreterIsMissingAsIoExceptionWithItsErrno`,
> `reportsDirectoryAsIoExceptionWithItsErrno`, `reportsAnUnexecutableCommandAsIoExceptionUnderConcurrentStarts`,
> `startReturnsWhileTheCommandIsStillRunning`, `startReturnsWhileSetUserIdCommandIsStillRunning`,
> `startReturnsWhileTheCommandWaitsOnFileTheTestCreatesAfterwards`,
> `runMergesTheCommandsStandardErrorIntoItsOutput`, `startMergesTheCommandsStandardErrorIntoItsOutput`,
> `completesCommandThatExitsWithoutReadingItsInput`, `runRemovesTheFileItHandedTheCommandAsInput`,
> `killsWhatTheCommandLeftInItsGroupOnceItExits`, `killsWhatTheCommandLeftInItsGroupEvenWhenItIgnoresTermination`,
> `killsTheDescendantsOfCommandThatOutlivesTheTimeout`,
> `killsWhatLeftTheCommandsTreeButStayedInItsGroupWhenTheCommandOutlivesItsLimit`,
> `killsDescendantThatLeftTheGroupWhileTheCommandOutlivesTheTimeout`,
> `leavesDescendantThatLeftTheGroupAliveOnceItsParentExited`, `awaitExitKillsTheCommandThatOutlivesItsLimit`,
> `completedFailsOnceItsOwnLimitPasses`, `boundsTheOutputReadByTheDeadlineSetWhenTheCommandStarted`,
> `startReturnsTheCommandWhenLibmallocWritesAtLaunch`,
> `variableSystemLibraryReadsAtLaunchReachesTheCommandAndAddsNothingToItsOutput`,
> `passesValueHoldingNewlineEqualsSignAndBytesOutsideAsciiAsPlainStartDoes`,
> `handsTheCommandExactlyTheEnvironmentPlainStartHandsIt`,
> `startWritesNothingUnderTheTemporaryDirectoryWhileStartsRunAndGetKilled`, `runHandsItsInputFileOnlyTheInput`,
> `runsEnvironmentUpToThePlainLimitAndRefusesOneByteMoreNamingTheCommand`,
> `errnoTextInDirectoryEqualsThePlainStarts`, `errnoTextWithoutDirectoryEqualsThePlainStarts`,
> `startWhosePerlIsKilledBeforeItsExecRefusesNamingTheMissingReport`,
> `perlStoppedBeforeItsExecIsKilledAndTheStartRefusedWithinTheBound`, `relativeProgramWhoseNameStartsWithDashRuns`,
> `startOnAnInterruptedThreadReturnsTheCommandAndKeepsTheInterrupt`,
> `runOnAnInterruptedThreadFailsItsWaitAndKeepsTheInterrupt`, `startFailureNamesTheCommandNotTheWrapper`,
> `runsArgumentsUpToThePlainLimitAndRefusesOneByteMoreNamingTheCommand`,
> `inheritedVariableReachesTheCommandAsThePlainStartHandsItOnlyWhenItsBytesAreValidInTheJvmsEncoding`,
> `wrappedStartRefusesArgumentsByTheWrappersOwnArgumentsLessTheCommandsEnvironmentBelowThePlainLimit`,
> `returnsOutputLargerThanThePipeBufferFromCommandWhoseArgumentsItCannotRead`,
> `afterEachSparesWhatProcessFromBeforeTheCaseStartsDuringIt`,
> `afterEachKillsTheGroupAndDescendantsOfWhatTheCaseStarted`,
> `afterEachKillsWhatThePlainStartsWithAndWithoutInputFileStarted`, `afterEachLeavesWhatTheCaseStartedBeforeItsMark`,
> `afterEachLeavesSessionLeaderTheCaseStartedOnceItsParentExited`, `afterEachLeavesChildOfPlainStartOnceThatStartExited`,
> `killProcessGroupSparesGroupOfProcessThatNowHoldsTheReapedPid`,
> `killRecordedSparesProcessThatDidNotWriteThePidFile`, `killRecordedKillsTheOrphanTheCaseLeftOutsideTheTestJvmsTree`,
> `killRecordedKillsTheDescendantsOfTheOrphanTheCaseLeft`,
> `killRecordedKillsTheCasesOwnFirstStartThatThePidFileNames`,
> `killRecordedSparesProcessFromBeforeTheCaseStartedAfterTheCasesFirstStart`,
> `missingProgramWithNulInAnArgumentGetsThePlainStartsText`,
> `killRecordedKillsTheOrphanOfTheCasesFirstStartAfterLaterStarts`,
> `killRecordedSparesOlderProcessThatLeftTheTestJvmsTree`, `killRecordedSparesProcessFromBeforeTheCaseStartedDuringIt`,
> `killRecordedSparesOrphanThatStartedBeforeTheCasesFirstStart`.
> `TestProcessesSearchTest`: `bareScriptSeesTheSameDollarZeroAsThePlainStart`,
> `bareNameInTheWorkingDirectoryWithoutPathRunsOnlyFromStartThatHandsAnEnvironmentAsThePlainStartsDo`,
> `bareNameBehindFirstEntryThatCannotRunItReachesWhatThePlainStartReaches`,
> `bareNameNoEntryCanRunGetsThePlainStartsErrno`,
> `bareNameOnEntryWhoseJoinedSpellingEndsJustUnderThePathLimitGetsWhatThePlainStartGets`,
> `bareNameOnRelativeEntryUnderTheLimitThatTheWorkingDirectoryTakesOverItRunsAsThePlainStartRunsIt`,
> `relativePathUnderTheLimitThatTheWorkingDirectoryTakesOverItRunsAsThePlainStartRunsIt`,
> `relativePathOfEveryShapeGetsWhatThePlainStartGets`,
> `bareNameBehindEntryWhoseJoinedSpellingPassesThePathLimitIsFoundLaterAsThePlainStartFindsIt`,
> `missingBareNameAfterEntryPastThePathLimitGetsThePlainStartsErrno`,
> `bareNameWhoseFirstMatchNamesInterpreterThatCannotRunRunsTheLaterMatchAsThePlainStartDoes`,
> `bareNameBehindShortRelativeEntryUnderDeepWorkingDirectoryRunsAsThePlainStartRunsIt`,
> `relativeProgramUnderDeepWorkingDirectoryGetsWhatThePlainStartGets`,
> `bareNameDeniedAtOneEntryAndStoppedAtLaterOneGetsThePlainStartsErrno`,
> `bareNameStoppedAtEntryOverTheNameLimitAfterMissingOneGetsWhatThePlainStartGets`,
> `bareNameOnPathOfOnlyColonsIsSearchedAsThePlainStartDoes`,
> `bareNameBehindEntryThatIsLinkToFileThenDanglingLinkGetsThePlainStartsErrno`,
> `pathEntryValidInTheJvmsEncodingIsSearchedAsThePlainStartSearchesIt`,
> `pathEntryWithByteInvalidInTheJvmsEncodingIsSearchedAsTheJvmDecodedIt`,
> `pathEntryWithByteInvalidInTheJvmsEncodingRunsTheProgramOfItsDecodedSpellingWherePlainStartRunsTheRawOne`,
> `bareNameOnEntryEndingInSlashIsSkippedByTheEntrysOwnLengthAsThePlainStartSkipsIt`,
> `bareNameFoundBySearchReceivesItsNameAsArgumentZeroAsThePlainStartGivesIt`.
> `LaunchedAppsTest`: `launchedAppsSparesWhatRanBeforeAndKillsWhatAppeared`,
> `launchedAppsSparesServiceThatAppFromBeforeTheCaseStarts`, `launchedAppsKillsTheHelperOfAnAppThatAppeared`,
> `launchedAppsCloseStaysWithinItsLimitForAppsIgnoringTermination`,
> `launchedAppsCloseStaysWithinItsLimitWhenAppsStartHelpersAsTheyAreAskedToTerminate`,
> `launchedAppsSparesHelperNamedProcessThatNoWatchedAppStarted`,
> `launchedAppsSparesProcessNamedLikeTheAppOutsideItsBundle`, `launchedAppsAsksAppsToTerminateBeforeItKillsThem`,
> `launchedAppsGivesAppsTimeToTerminateBeforeItKillsThem`, `launchedAppsKillsHelperThatIgnoresTerminationAfterItsAppExited`,
> `launchedAppsKillsAgainWhatOutlivesTheFirstKill`, `launchedAppsSparesProcessWhoseNameOnlyContainsHelperPrefix`,
> `launchedAppsFailsTheCaseWithinItsLimitWhenAnAppOutlivesEveryKill`.
> `SeatbeltInheritedInputEnforcementTest`: `catUnderTheDecidedProfileReadsDescriptorHandedInForFileItCannotOpenByName`,
> `nodeUnderTheDecidedProfileReadsDescriptorHandedInForFileItCannotOpenByName`.
> `TestProcessesDyldTest`: `passesDyldVariablesToCommandOutsideSystemIntegrityProtection`,
> `protectedCommandDropsDyldVariablesItselfExactlyWhenSystemIntegrityProtectionIsOn`

## The gate

`<project>:enforcementGate` exists in every project, the root's `:enforcementGate` included, and
runs two test tasks for every JVM test suite. Both include only `kernel` tests, are never up to date
and never come from the build cache, and refuse to start outside a guest or a runner with a message
naming the provisioning scripts. A gate of a suite with no test classes, the root project's, the
`:examples` aggregate's or the opencode example's, is skipped as `NO-SOURCE` before that refusal and
passes anywhere, which is harmless because it has nothing to run:

1. `<project>:sessionSweepEnforcementGate`, or `<suite>SessionSweepEnforcementGate` for another
   suite, the classes also tagged `session-sweep`, which are `BwrapSessionStoreTest`,
   `BwrapSessionReleaseEnforcementTest`, `FastExitKernelEnforcementTest`,
   `SessionEndKernelEnforcementTest` and `SessionLivenessEnforcementTest`. They sweep abandoned sessions, so every sweep gate of a
   project runs before its other gates and in its own JVM
2. `<project>:kernelEnforcementGate`, or `<suite>KernelEnforcementGate`, every other kernel class
   except those tagged `own-address-setup`

`<project>:ownAddressEnforcementGate`, or `<suite>OwnAddressEnforcementGate`, runs only the classes
tagged `own-address-setup`, `OwnAddressRefusalEnforcementTest`, and `<project>:enforcementGate` does not
depend on it. Those classes need addresses, routes and a peer network namespace that no host should
carry, so `perl scripts/own-address-row.pl TREE` runs the gate inside a pid, network and mount
namespace of its own: `scripts/own-address-setup.sh`, the gate, `scripts/own-address-rule.sh`, the
gate again for the one leg that needs the rule, then `TwoRunVerdict`. On Linux
`scripts/run-gates.sh` runs it after the other gates, and the CI job runs it after `./gradlew check`
and before its verdict. It exits 0 only when every step passed, 1 on a failure, 2 on a usage error
and 3 when the verdict found a leg in neither or both runs: `mapsTheChainsEndToItsOwnExit`,
`refusesaUsageItDoesNotKnowWithExit2`, and on Linux
`passesaRowWhoseStepsPassAndMapsTheVerdictWithoutTouchingTheHostStore`. A relative TREE is resolved
first: `handsTheChainaRelativeTreeAsAnAbsolutePath`, `refusesaTreeThatIsNoDirectoryWithExit2`.
Off Linux it refuses at once: `refusesToRunAnywhereButLinux`.

The row needs `sudo -n` without a terminal, `/usr/bin/flock` and an `unshare` with `--kill-child`,
and refuses before it creates its run directory, its Gradle home or their links when one is
missing: `refusesaMissingPrerequisiteBeforeItCreatesAnything`. It runs
`sudo -n /usr/bin/flock` on `/run/lock/warden-own-address-row/<uid>.lock`, which root creates
`0600` in a root `0755` directory, so rows of one user run one at a time and no user can hold
another's lock: `keepsTheLockOutOfReachOfTheUserItIsFor`. A user asks whether a row holds it with
`sudo -n flock -n <lock> true`. Below the lock, `scripts/own-address-ns.pl` runs as root and as
pid 1 of the row's pid namespace, and refuses to run as anything but pid 1, so its `kill(-1)`
reaches only that namespace: `refusesToHoldaNamespaceItIsNotPid1Of`. It mounts a private tmpfs on
`/tmp`, `/var/crash` and `/var/lib/warden/sessions` before any step, runs every step as the caller,
and ends the namespace with TERM, `OWN_ADDRESS_ROW_GRACE` seconds (30), then KILL.
`OWN_ADDRESS_ROW_GRACE` and `OWN_ADDRESS_ROW_SETTLE` take whole seconds from 1 to 300, and
`OWN_ADDRESS_ROW_LOCK_WAIT`, how long a row waits for the lock (60), from 0 to 3600. With 0 the
chain's `flock -w 0` fails at once while another row holds the lock, which is held by no test: the rows
below hold the value the chain is handed. Any other value is a usage error before the row creates
anything: `refusesaRowSettingOutsideItsRangeBeforeItCreatesAnything`,
`handsTheChainaRowSettingAtTheEndsOfItsRange`, `handsTheChainaRowSettingAtTheLowerEndsOfItsRange`.

The row's own process holds the only write end of a pipe whose read end is the holder's input, and
it installs no signal handler. Whatever ends it, the holder sees end of input and ends the whole
namespace, also before a step has started and while the chain still waits on the lock:
`closesTheChainsInputWhenItIsKilled`, `endsTheWholeFamilyWithTermFirstWhateverEndsTheRow`,
`mountsThenStartsNoStepWhenItsRowEndedWhileWaitingOnTheLock`. Killing the outer `unshare` ends the
namespace with it: `endsTheNamespaceWhenItsOuterUnshareIsKilled`. A user's TERM to the row's `sudo`
frees the lock only after the family is gone, so the next row waits for it:
`freesTheLockOnlyAfterTheFamilyOfaRowWhoseSudoWasTermed`. A signal death of the holder's worker or
of a call's init fails the row: `failsaRowWhoseWorkerOrCallInitWasKilled`. When the row's own
process or its `sudo` is ended, the caller's wait on the row ends before the drain does, and the
drain takes up to the grace plus 10 seconds more. On a normal end the caller's wait ends after the
drain. Neither is held by a test. A HUP the caller ignored stays ignored:
`keepsaHupItsCallerIgnoredIgnored`.

The setup runs only inside the row's network namespace, so every address, route, link and namespace
it adds dies with the row: `keepsTheSetupOutOfTheNetworkNamespaceItStartedIn`. A host that carries
the own-address test addresses, routes, table-100 rule, `ownaddr-n` namespace or listener outside any
namespace is cleaned with `scripts/own-address-teardown.sh`, which no row runs. It removes each of
them and the listener's log, and exits 0 when none is left and 1 naming each one that is. No test
holds the teardown. Each Gradle call runs in a pid namespace of its own and gets
`OWN_ADDRESS_ROW_SETTLE` seconds (30) to let its processes end after it returns. A process left
after that fails the row, and the next step starts only when the call's processes are gone:
`failsaRowWhoseCallLeavesaProcessPastTheSettle`, `startsTheRuleOnlyAfterTheFirstCallsProcessesEnded`.
The calls get the caller's uid, groups, umask and environment, with INT, QUIT and TERM at their
default and no signal blocked: `handsItsUmaskGroupsAndEveryEnvironmentRecordToTheChain`,
`handsTheCallsTheCallersGroupsUmaskAndEnvironmentWithSignalsAtTheirDefault`,
`handsTheCallsEverySupplementaryGroupTheCallerHolds`. A groups record that is
not the caller's is refused before any mount:
`refusesaGroupsRecordThatIsNotTheCallersBeforeItMountsAnything`. Each run's folder holds only the
reports its own call wrote: `copiesEachCallsOwnReportsAndNoEarlierOne`.

The calls run offline with a private Gradle user home in `$XDG_CACHE_HOME/warden-own-address-row`,
whose locks never meet a daemon outside the row, which is held by no test. `GRADLE_RO_DEP_CACHE` is
the caller's or `<Gradle user home>/caches`, and must hold `modules-2`:
`handsTheCallersReadOnlyDependencyCacheToTheChain`,
`refusesaReadOnlyDependencyCacheWithoutModulesBeforeTheChain`. A caller who sets
`GRADLE_RO_DEP_CACHE` keeps every dependency and plugin of the build in it, because it is then the
only dependency cache the calls read, which is held by no test. The calls still read the wrapper,
JDKs, `gradle.properties` and init scripts from the shared Gradle home. On a cold shared home pass
`--warm`, which runs `./gradlew --no-daemon :warden-core:testClasses` online as the caller after
the root check and before the chain: `warmsTheCacheAfterThePrecheckAndBeforeTheChainOnlyWhenAsked`,
`failsAndNamesaWarmUpThatFailedBeforeTheChain`. It fills the shared home's dependency cache, so the
row refuses it as a usage error beside a `GRADLE_RO_DEP_CACHE` that does not resolve to that same
`caches` directory: `refusesaWarmUpBesideaReadOnlyDependencyCacheBeforeItCreatesAnything`,
`warmsBesideaReadOnlyDependencyCacheThatIsTheSharedHomesOwn`. When either path does not resolve yet,
as on a shared home that does not exist, the refusal names that path and asks to create it or run
without `--warm`: `refusesaWarmUpBesideaReadOnlyDependencyCacheWhoseSharedHomeDoesNotResolveYetSayingSo`. A tree, home or cache under a path
the holder mounts over is refused before anything is created, and an environment record that points
there is named, never its value, because the calls would not see it:
`refusesaPathUnderaDirectoryTheRowMountsOverBeforeItCreatesAnything`,
`namesAnEnvironmentRecordUnderaHiddenPathByNameOnly`.

warden inside the row sees the installed helper as installed, because no row mount covers it:
`letsWardenSeeTheInstalledHelperInsideTheRow`. Its sessions land in the row's private store, which
hides the host's: `givesTheCallsaPrivateStoreThatHidesTheHostsSessions`. Every entry left in that
store when the namespace has ended, a session directory, a lock or owner file or anything else, is
named and fails the row before any cleanup: `failsAndNamesaSessionWardenLeftInTheRowsStore`,
`failsAndNamesaLockOrOwnerFileWardenLeftInTheRowsStore`,
`namesaStoreEntryNoOneLoadedAndUnloadsOnlyTheRowsOwnIds`. After the first call, before the rule, the
holder names every entry in the store and every session whose profiles were loaded since the row
started, and each fails the row at its end, also when the second call's sweep reclaims it:
`failsAndNamesaFirstCallsLeakTheSecondCallReclaimed`. The holder looks only after the first call
and at the end, so it does not see an entry left and reclaimed within one call. A profile list the
holder cannot read at its end fails the row: `failsaRowWhoseProfileListCannotBeReadAtItsEnd`. The
holder then unloads only ids of session directories in the store it mounted, whose profiles were not
loaded when it started: `unloadsNothingFromaStoreItDidNotMount`,
`unloadsNoIdWhoseProfilesWereLoadedWhenTheRowStarted`. It unloads only after its namespace is
empty, which is held by no test. Profiles loaded during the row that are still loaded after the
cleanup fail the row, so a host warden session started during a row turns the row red, never
green: `failsAndNamesProfilesLoadedDuringTheRowThatAreStillLoaded`. Crash reports written
inside the row are named in its log and never copied: `namesaCrashReportWrittenInsideTheRowAndWritesNoneOutsideIt`.
Control characters in every log line are escaped: `escapesaCommandLineThatWouldForgeaLogLine`.

The log, the verdict and each run's reports are in `build/own-address-row/runs/<time>-<pid>/`, which
the CI job uploads. `OwnAddressRowScriptTest` runs the row's own process on macOS and Linux with a
stub `sudo`. `OwnAddressRowNamespaceEnforcementTest`, a Linux `<project>:kernelEnforcementGate` class, runs
the real scripts against a stub tree inside a throwaway mount, network and pid namespace with tmpfs
stand-ins for `/tmp`, `/var/crash`, `/run/lock` and the store, a root-owned stub helper and a
stand-in profiles list, and never touches the host's.

After both runs `TwoRunVerdict` fails the row unless every leg the compiled classes declare ran in
exactly one of the two. A leg is a `@Test` method, or one invocation of a `@ParameterizedTest`
method whose only sources are a `@CsvSource` with one line per value or a `@ValueSource`, one leg
per value. It is named by its method and parameter list, so two overloads are two legs. The verdict
reads the class itself, its superclasses, the default methods of its interfaces and its `@Nested`
classes at every depth, so a leg missing from both runs fails it wherever it is declared. Every
other test shape is `UNDECLARED LEGS` with its reason and fails it too: a `@RepeatedTest`,
`@TestFactory` or `@TestTemplate`, an annotation that carries `@Test`, another source such as
`@MethodSource`, `@EnumSource`, `@NullSource` or a `@CsvSource` text block, also beside a source it
can key, a class template, and a method or class annotation whose class file it cannot read. It
knows a test by the same marks `GateVerdict` uses. Two testcases of one run with the same key fail
it as an ambiguous key. The verdict
reads a class only that gate runs, with no report, as absent on Linux and as `SETUP GATED` on macOS,
which has no such setup. Without the setup every leg skips naming it, and the gate fails because it
ran nothing of a class due on Linux. `scripts/run-gates.sh --offline` passes `--offline` to every
Gradle call it makes, and every one runs without a daemon, so it stops no daemon it did not start.

> `TwoRunVerdictTest`, among them `failsaTestShapeItCannotKeyThatRanInNeitherRun`,
> `failsaTestWhoseAnnotationItCannotRead`, `failsaClassWhoseAnnotationItCannotRead`,
> `failsaKeyedSourceMixedWithaSourceItCannotKey`, `failsaKeyMoreThanOneTestcaseOfaRunNames`,
> `failsaLegTwoLevelsOfNestingDownThatRanInNeitherRun`,
> `GateVerdictTest.readsaClassOnlyTheOwnAddressGateRunsAsAbsentOnLinuxWhenNoGateReportedIt`,
> `GateVerdictTest.readsaClassOnlyTheOwnAddressGateRunsAsSetupGatedOnMacOsWhenNoGateReportedIt`.

Every project's `check` depends on its gate natively on CI and on the root's `:vmEnforcementGate`
everywhere else, so `./gradlew :warden-api:check` on a development machine runs both guests.

A gate fails on its own in three cases. Each of its JVMs writes the marker arguments it received. A
gate with no report fails, and so does one with any JVM that does not read as a gate, naming how
many arguments that JVM reported and their values, so a `-Dwarden.enforcementGate=false` from
`JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS` or `_JAVA_OPTIONS` beside the gate's own `true` fails it
rather than leaving its kernel classes unrun. And a gate that ran nothing of a kernel class due on
this platform fails naming the class, due meaning a class that declares `@KernelTest`, carries the
gate's tag, `session-sweep`, `own-address-setup` or neither, and whose OS condition admits the
platform, read from the class files by `GateVerdict`'s own reading. The tag is read as JUnit reads a
class's tags: a `@Tag` repeated or in `@Tags`, on an annotation the class carries at any depth, on a
superclass or on an interface, each looked up on the gate's classpath. A tag on a method alone makes
no class a sweep class. A gate with nothing due, a project without kernel classes or a class enabled
on no guest platform, passes as before.

The third is a test filter. A gate run with one, `:warden-core:kernelEnforcementGate --tests X`, counts as
due only the classes the filter selects, read with Gradle's own matcher against each class's name and the
names of its test methods, its nested classes' and its supertypes', from the test classes, the main sources or
a jar. A test method is one carrying `@Test`, `@TestFactory` or `@TestTemplate`, directly or through a composed
annotation, so `@ParameterizedTest` and `@RepeatedTest` count, and a constructor, a helper, `@BeforeEach`, `@AfterAll`,
`@Deprecated` or `@Timeout` count for nothing. A filter excluding every test method of a class leaves it not due. Qualify the project: an unqualified `kernelEnforcementGate --tests X` runs in every
project and fails in one where X selects nothing. A filter that selects no class due on this platform fails
naming the filter and runs no test, because a green run of it would prove nothing. No JVM starts there to report
its markers, so the check reads the task's own JVM arguments and the three option variables first, quoted or not, and
a marker beside the gate's fails with the marker reason. A marker inside an argument file is not read that way and reads
as the filter reason, which fails all the same. A marker set through `jvmArgs` in an init script ends as the gate's
single value, and that JVM does read as a gate, so nothing fails. Gradle's own `No tests found for given includes` is off in the
gates, so a filter that does select a class in a JVM that does not read as a gate fails with the marker reason too.

The matcher is Gradle's internal API, `DefaultTestFilter` and `TestSelectionMatcher` from
`org.gradle.api.internal.tasks.testing.filter`, because no public type answers whether a filter selects a
method. A removed class stops the plugin compiling or loading, so every build fails at once. A changed reading
of a class, a method or an exclude does not fail loudly on its own, and these rows are what show it:
`passes a gate whose test filter selects one due class and runs it, leaving the others it does not select`,
`fails a gate whose excludes leave no class due, naming them` and `leaves a class not due when a filter
excludes every test method it has, its constructor and helpers counting for nothing`.

> `KernelTestsPluginFunctionalTest`: `fails a gate whose JVM does not read as a gate, naming the marker arguments it
> reported`, `passes a gate whose JVM reads as a gate and runs its kernel classes`, `fails a gate that runs nothing
> of a kernel class due on this platform, naming the class`, `passes a gate whose only kernel class is disabled on
> this platform`, `passes a gate in a project that has no kernel class`, `passes a gate whose test filter selects
> one due class and runs it, leaving the others it does not select`, `fails a gate whose test filter selects no
> class due on this platform, naming the filter, before any test runs`, `fails a filtered gate whose JVM does not
> read as a gate with the marker reason, not as a filter that matched nothing`, `fails a kernel class that leaves an
> entry in the gate's own temporary directory, naming the entry`, `fails the gate naming every entry left once its
> test JVM ended, whatever made it and whatever became of the JVM`, `keeps naming the failing tests beside the entries
> a failing gate left`, `passes a gate whose BeforeAll takes a TempDir parameter, a static File TempDir and a per-class
> TempDir field`, `blames only the class that left an entry, not the class after it`, `gives each gate an owner-only
> directory of its own`, `fails a kernel class whose build moved java io tmpdir away from the gate's directory`, `fails
> a kernel class whose JVM reads java io tmpdir from _JAVA_OPTIONS`, `fails a kernel class that sets java io tmpdir
> itself, naming what it left`, `leaves java io tmpdir with the gate when the build or the environment only tries a
> system property`, `removes every gate's directory it can and names what it could not, after both gates`, `passes a gate
> whose test filter selects a method inherited from the main sources or a jar`, `reads the sweep gate's own classes when
> it checks a filter`, `fails a filter selecting nothing with the marker reason when the JVM does not read as a gate`,
> `fails a filter selecting nothing with the marker reason when the build adds a marker to the JVM`,
> `fails the gate when java io tmpdir moved together with the property naming the gate's directory`,
> `fails the gate when a class clears the property naming the gate's directory and moves java io tmpdir`,
> `fails the gate naming a moved java io tmpdir when the JVM halts before its class ends`,
> `fails the gate saying what became of its directory and keeps naming the failing test`,
> `leaves a class not due when a filter excludes every test method, whatever else it annotates`,
> `counts every kind of test method a filter can select`, `fails a filter naming only a setup method with the filter reason`,
> `reads a marker quoted in an option variable when a filter selects nothing`,
> `runs a filter qualified by its project, and an unqualified one fails in a project with no kernel class`, `passes a kernel class while an entry appears in the
> per-user temporary directory, and removes the gate's own after it`, `runs a sweep class in the sweep gate
> alone and passes both gates, whichever way JUnit reads its tag`, `fails each gate that runs nothing of a class whose
> tag JUnit reads through a composed annotation`, `fails a gate whose JVM wrote its marker report somewhere else,
> after a run that left a report behind`, `fails a gate one of whose forked JVMs reports marker arguments that do not
> read as a gate, the first one passing`, `fails a gate that runs nothing of a kernel class enabled only on this
> platform, and passes one enabled only on the other`, `passes a gate whose kernel class runs only nested tests, read
> through their nest host`.

Past that, a gate that runs nothing passes on its own. The verdict belongs to `GateVerdict` in
`build-logic/kernel-guard`, which every verify script and the CI job run after the gates. It reads every
compiled top-level class that declares `@KernelTest` and every gate's result XML, and refuses a kernel
class that no gate reported on that machine. It reads the annotation from the class files rather than
the tag from the sources, because the class file is what the filter checks too, and no spelling of the
source, a qualified name, a comment, a Unicode escape, can then hide a class from it. A class file it
cannot read fails the verdict. The CI job uploads every project's reports, gate results and class
files with the verdict's own jar and `gate-platform.txt`, so running
`java -cp build-logic/kernel-guard/build/libs/kernel-guard.jar dev.marcinromanowski.warden.kernelguard.GateVerdict . "$(cat gate-platform.txt)"`
inside the downloaded artifact gives the job's verdict again, on any machine. The platform is an
argument, `LINUX` or `MAC`, rather than read from the machine the verdict runs on, because re-deriving
the Linux job's verdict on a Mac would otherwise judge Linux results as if they came from macOS.
`run-gates.sh` passes the one `uname` names.

Every kernel class meant for the platform the verdict runs on has to execute at least one of its tests
there. Which platforms a class is meant for comes from its class-level `@EnabledOnOs` and
`@DisabledOnOs`, read from the same class files, and a class with neither is meant for every platform.
An `@EnabledOnOs` that names only architectures counts as every platform. A class meant for this
platform whose tests all came back skipped, by `@Disabled`, by an assumption or for any other reason,
or whose report holds no test, fails the verdict by name. So does a class whose condition admits
neither guest platform, `LINUX` nor `MAC`, such as `@EnabledOnOs(OS.FREEBSD)`, because no guest would
ever run it, and that one fails on every machine. A class that an OS
condition keeps off this platform may come back with every test skipped, so a Linux-only class passes
on the macOS guest. The verdict reads the condition rather than the report, because Gradle writes the
same bare `<skipped/>` for `@Disabled` as for an OS condition. A machine on which nothing executed at
all fails, whatever its classes report.

What will bite you: the verdict reads only `@EnabledOnOs` and `@DisabledOnOs` on the class itself, and
only their platforms. It cannot see a condition on a method, an OS condition expressed another way,
such as an assumption on `os.name` or `@EnabledIf`, one inherited from a superclass or composed into
another annotation, or an `EnabledOnOs.architectures` list, and in each case it expects the class to run. That
fails a correct class rather than passing a wrong one. It asks for one executed test per class, so a
class whose other tests a condition or an assumption skipped passes on that one.

## The guest marker

The provisioning scripts write `/etc/warden-guest` with `sudo install -o root -m 0644`. The verify
scripts check the same four things the gate's decision does, a regular file, root, `0644` and the exact
token, before they copy anything, and exit `2` asking for a re-provision when one does not hold. A
guest provisioned before the marker existed has none. Running `./scripts/provision-linux-vm.sh` and
`./scripts/provision-macos-vm.sh` once more adds it, and is safe on a guest that is already provisioned.

## Running it

```
./scripts/verify-both-kernels.sh        # what check calls, both halves
./scripts/verify-on-linux.sh            # AppArmor and bwrap only
./scripts/verify-on-macos-vm.sh         # Seatbelt only
```

Exit codes:

| code | meaning                                                                                  |
|------|------------------------------------------------------------------------------------------|
| 0    | every executed case passed and no gate leaked                                            |
| 1    | a case failed, Gradle failed with no failing case recorded, or a gate left a warden profile, session, helper work directory or origin behind |
| 2    | a guest is absent, stopped or unprovisioned, its marker does not hold, the Linux guest holds warden profiles, sessions, helper work directories or orphan origins from an earlier run or cannot count them, the macOS test payloads could not be installed, the machine is no guest platform, the verdict is given no guest platform, or `WARDEN_GATE_NATIVE=1` off a GitHub-hosted runner |
| 3    | a kernel class was reported by no gate on that machine, a kernel class meant for that platform executed none of its tests, a kernel class is meant for no guest platform, or nothing executed at all |
| 4    | `limactl` or `tart` is not installed                                                     |

Both halves copy the tree into a wiped guest directory and run `scripts/run-gates.sh` there. It runs
the gate tasks one at a time in the order Gradle lists them, and on Linux prints `leaked-profiles=`,
`sessions=`, `work-directories=` and `origins=` after each, because a later gate's sweep reclaims what an earlier gate leaked and a single
count at the end would hide it. Then `GateVerdict` prints `ran=`, `skipped=` and `failures=` for every
project, the total, every failing case and every absent class.

On Linux it takes the same four counts once before the first gate too, and refuses to start, with
exit `2`, while any is not zero, because a leftover would read as a leak of this run. A count it cannot take, an
`aa-status` that gives no profile list or a session directory it cannot list, refuses the same way
rather than reading as zero, and after a gate counts as a leak. Nothing removes a session
directory afterwards. A directory removed with its profile still loaded leaves a profile nothing can
reclaim, so a leak stays where the next run finds it.

## What cannot be faked

- an unreachable guest is a failure, not a skip
- a kernel class no gate reported fails the verdict, because a gate that runs nothing reads as green
- a kernel class meant for the platform that executed nothing fails it, however its tests were
  skipped, and a machine that executed nothing fails it whatever it reports
- a guest whose marker does not hold is refused before anything is copied into it

## Troubleshooting

- **`EHOSTUNREACH` is not `ECONNREFUSED`.** `nc -z` reports both as closed. Read the errno text. *No
  route to host* is a host networking problem, *Connection refused* means the guest is reachable and
  nothing listens. Probing the same port from a second guest separates the two in one command.
- **Guest readiness is `tart exec <vm> true` in a loop, never a port.** The macOS guest opens no
  listening port of its own, not even 22, so a port probe waits forever on a healthy guest.
- **`tart ip` resolves from `/var/db/dhcpd_leases` by MAC and returns stale addresses.** A clone keeps
  its MAC, so a deleted guest's lease answers for its replacement.
- **Comparing APFS clone block counts proves nothing.** A fresh clone can report fewer blocks than the
  image it came from, so a block count is not evidence that a pull or a clone was truncated.
- **The macOS guest's disk can be read offline** without sudo, with
  `hdiutil attach -nomount -readonly -imagekey diskimage-class=CRawDiskImage` followed by
  `diskutil mount readOnly <data volume>`. Stop the guest first.
- **A background shell's exit code belongs to the last command in the line.** Write the code into the
  log and grep the log. Gradle prints its `BUILD` line to stderr under `--console=plain`, so a reader
  of stdout alone cannot tell a failure from a build that never ran.
- **Lima provisioning failures** are in the guest's `/var/log/cloud-init-output.log`.
- **A Linux guest with leftovers** makes `run-gates.sh` exit `2` before any gate. It lists each warden
  profile and session entry it found and prints one command per entry, each name quoted for the
  shell, so a name such as `x ~` or `$(id)` stays one literal path when pasted: for a session directory
  `sudo /usr/local/sbin/warden-apparmor-policy unload <id> && sudo rm -rf /var/lib/warden/sessions/<id>`,
  for its `<id>.lock` and any other entry a removal by name, and for a profile whose directory is gone
  the helper's `unload <id>` alone. It lists the helper's leftover `session.*` work directories and
  each `<id>.origin` whose profiles are not loaded too, with a removal by name for the first and the
  helper's `unload <id>` for the second. Run those inside the guest, `limactl shell warden-linux`. The
  helper unloads the session's four profiles and succeeds when they are already gone, so a directory
  goes only after its profiles. An unload that answers 75 found a live task of that session: end the
  carrier first, then run it again.

A new script's first direct exec on macOS is slow. On the development host it took 130 ms to 3 s, while the same
file run again or read through `/bin/sh` took about 5 ms, on an idle JVM as much as
under the whole suite. A fake tool that must act inside a short timeout has to be run once first, which is what
`SandboxControlPlaneBindGuardTest` does with its fake `netstat`, and a row should not read what a process wrote to learn
that it started.

## Residuals and forced differences

What a path-based policy cannot do, what the two platforms do differently, and which claims nothing
holds, are in [limits.md](limits.md). The matrix states a disclosure only where the row itself shows
why the bytes come back, and `DenyEnforcementShape` refuses any other row that tries.

## A second path to one directory, with no link between the names

One directory can carry two paths that resolve to themselves. A `mount --bind` makes exactly that, and
`st_nlink` stays 1 while `toRealPath()` resolves each name to itself. A caller who declares a
`PathMount` over the second name hands the payload a route to bytes a deny covers, for reads and for
writes - measured end to end through the public API on a real kernel, with a live control proving the
deny was in force on the first name in the same run.

Reproducing it needs a privileged bind mount, which this gate has no way to make, so the behaviour is
recorded here rather than held by a row. The guard that was written for it, the five shapes it did not
see, and the mechanism that does answer it are in [decisions.md](decisions.md).
