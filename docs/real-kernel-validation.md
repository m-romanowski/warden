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
| CI          | native, `ubuntu-26.04` runner | native, `macos-14` runner |

Locally the tests never run on the development host. They unlink, rename, plant symlinks and rebuild
directories. The payload is caged by the profile under test, but the fixtures that set it up are plain
code, so a defect in a fixture spends its damage on whatever machine it runs on.

On CI the runner is a GitHub-hosted image, a fresh VM per job, so `WARDEN_GATE_NATIVE=1` makes the
runner the subject and no guest is involved. That is the only native case. A self-hosted runner can be
a persistent machine, and a Linux development host is a development machine, so the gate refuses both.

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
| discovery filter, in any JUnit launcher, Gradle's and an IDE's alike    | yes               | every `kernel` test outside a guest or runner, and anywhere a `kernel` tag the outermost class does not declare through `@KernelTest` |
| session listener, before any test class loads                          | yes               | sets `warden.processStart=refuse` outside a guest or runner        |
| `PrivilegedProcesses` and both launchers' `startProcess`               | through the property | every start while `warden.processStart` is `refuse`             |
| `TestProcesses`, for every process a test starts                       | yes               | an argument naming `sandbox-exec`, `bwrap`, `aa-exec`, `sudo` or `apparmor_parser` as a word, in any case, outside a guest or runner |
| `processStartPolicy<SourceSet>`, every source set but `main`           | no                | `new ProcessBuilder`, `ProcessBuilder::new`, an `exec` call and `startPipeline` outside the declared helper, everywhere |
| JFR `jdk.ProcessStart` recording, every test task but the gates        | no                | a recorded command naming one of the five tools the same way, and a recording that is missing, empty or unreadable, everywhere |

The two comparisons ignore case, because APFS resolves `/USR/BIN/SANDBOX-EXEC` to the tool, and read
each argument as text rather than as a path, because `sh -c 'sudo …'` starts the tool through a shell.
Both are `KernelTools` in `build-logic/kernel-guard`.

The filter and the listener sit in a library on the runtime classpath of every JVM test suite. A test
task whose classpath does not hold it refuses to start, so one given some other classpath cannot run a
kernel class unfiltered. The plugin acts on every project that applies `java-base`, so a project
without JVM test suites still gets that refusal for every test task it registers. The source rule exempts only the files a build lists in
`kernelTests.processStartHelpers`, which for warden-core is its `TestProcesses`. Every test task, the
gates included, depends on the rule of the source set whose classes it runs, so a start written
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
- a refused launch on Linux leaves its directory in `/var/lib/warden/sessions`, because the teardown
  unloads the profile through the same refused helper and keeps a session it cannot prove unloaded.
  This only happens to a kernel class run where kernel work is refused
- a test JVM that halts writes an empty recording, which fails its task, while one that exits normally
  writes a recording only of what it started through the JDK. A process forked by native code is not
  recorded

## The gate

`enforcementGate` exists in every project, the root included, and runs two test tasks for every JVM
test suite. Both include only `kernel` tests, are never up to date and never come from the build cache,
and refuse to start outside a guest or a runner with a message naming the provisioning scripts. A gate
of a suite with no test classes, the root project's, the `:examples` aggregate's or the opencode
example's, is skipped as `NO-SOURCE` before that refusal and passes anywhere, which is harmless because
it has nothing to run:

1. `sessionSweepEnforcementGate`, or `<suite>SessionSweepEnforcementGate` for another suite, the
   classes also tagged `session-sweep`, which is `BwrapSessionStoreTest`. It sweeps abandoned sessions,
   so every sweep gate of a project runs before its other gates and in its own JVM
2. `kernelEnforcementGate`, or `<suite>KernelEnforcementGate`, every other kernel class

Every project's `check` depends on its gate natively on CI and on `vmEnforcementGate` everywhere else,
so `./gradlew :warden-api:check` on a development machine runs both guests.

A gate that runs nothing passes on its own. The verdict belongs to `GateVerdict` in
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
another annotation, or an `architectures` list, and in each case it expects the class to run. That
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
| 1    | a case failed, Gradle failed with no failing case recorded, or a gate left a warden profile or session behind |
| 2    | a guest is absent, stopped or unprovisioned, its marker does not hold, the Linux guest holds warden profiles or sessions from an earlier run or cannot count them, the machine is no guest platform, the verdict is given no guest platform, or `WARDEN_GATE_NATIVE=1` off a GitHub-hosted runner |
| 3    | a kernel class was reported by no gate on that machine, a kernel class meant for that platform executed none of its tests, a kernel class is meant for no guest platform, or nothing executed at all |
| 4    | `limactl` or `tart` is not installed                                                     |

Both halves copy the tree into a wiped guest directory and run `scripts/run-gates.sh` there. It runs
the gate tasks one at a time in the order Gradle lists them, and on Linux prints `leaked-profiles=` and
`sessions=` after each, because a later gate's sweep reclaims what an earlier gate leaked and a single
count at the end would hide it. Then `GateVerdict` prints `ran=`, `skipped=` and `failures=` for every
project, the total, every failing case and every absent class.

On Linux it counts both once before the first gate too, and refuses to start, with exit `2`, while
either is not zero, because a leftover would read as a leak of this run. A count it cannot take, an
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
  the helper's `unload <id>` alone. Run those inside the guest, `limactl shell warden-linux`. The
  helper unloads the session's three profiles and succeeds when they are already gone, so a directory
  goes only after its profiles.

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
