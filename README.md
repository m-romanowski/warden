# warden

An OS-level process sandbox for JVM host applications: kernel-enforced filesystem and
network-egress confinement for a subprocess you launch, using each platform's own native
sandboxing primitive - Seatbelt (`sandbox-exec`) on macOS, AppArmor and `bwrap` on Linux.

## What it is

warden wraps `ProcessBuilder`-style process launches in a real, kernel-enforced sandbox. You give it
a filesystem allow/deny rule list and a network host allowlist, and it launches your command inside a
boundary the sandboxed process cannot see past, bypass or influence - not a convention the process is
expected to cooperate with.

Good fit: any JVM application that runs untrusted or semi-trusted subprocesses and needs real
isolation - agent tool execution, plugin sandboxes, CI job runners, anything that shells out to code
it does not fully trust.

Not a fit: multi-tenant container or VM-level isolation. warden confines one process tree on the
existing kernel. It does not virtualize one.

How it differs from the alternatives:

- it is a JVM library embedded in the host process, with Jetty, ICU4J and the `slf4j-api` Jetty
  brings as its runtime dependencies, where most tools in this space ship a separate CLI with its own
  language ecosystem
- it uses the OS primitives directly rather than a container runtime, so there is no daemon and the
  confinement is per process rather than per container
- on Linux it does genuine per-session AppArmor profile stacking rather than globally unconfining the
  namespace-creation binary, which is the shortcut that reopens the gap for every process on the
  machine - see [docs/decisions.md](docs/decisions.md)
- **name every host tool by its absolute path.** warden searches no `PATH`. Each tool and every
  directory on the way must be root-owned with no group or world write, and every symbolic link it
  passes through must be root-owned, its mode not read, checked at every launch. A root-owned sticky
  directory such as `/tmp` passes before an entry that root or the launching user owns. On Linux
  `bwrap`, `socat`, `sleep` and the shell may instead come from a tree the launching user owns when
  the embedder gives their sha256, which warden checks on the bytes it copies. There too neither the
  file nor a directory on the way may have group or world write, which Ubuntu's umask of 0002 gives to both. On macOS every hop of
  both tools and of the fixed `/usr/bin/getconf` must lie on the read-only volume mounted at `/`, and
  warden starts the file each one resolves to -
  [docs/linux-apparmor.md](docs/linux-apparmor.md#the-host-tools) and
  [docs/macos-seatbelt.md](docs/macos-seatbelt.md#the-host-tools-and-the-profile)
- its egress control leaves no route out except its own proxy, so a subprocess that ignores
  `HTTP_PROXY` still reaches nothing: on Linux a network namespace whose only way out is the relay
  warden builds, on macOS a profile that lets outbound traffic reach the proxy's loopback port alone -
  see [docs/network-egress.md](docs/network-egress.md)
- a payload can use a service without holding its credential: it sends plain http to a sentinel host, and
  a hook of yours outside the sandbox adds the credential and answers -
  [docs/network-egress.md](docs/network-egress.md#a-brokered-upstream)

## Requirements

- JDK 25. Building warden also runs Gradle itself on JDK 25, pinned in
  `gradle/gradle-daemon-jvm.properties`, because the build's kernel guard loads in Gradle's own JVM
- macOS, or Linux on amd64 or arm64 with AppArmor and `bwrap`. warden starts a Linux sandbox through a static
  program it carries for those two architectures only, so on any other the launch refuses, naming `os.arch` - see
  [docs/network-egress.md](docs/network-egress.md)
- building warden-core needs zig 0.17.1 for the build host, as `zig-<arch>-<os>-0.17.1.tar.xz` in
  `<Gradle user home>/caches/warden-toolchains/zig/0.17.1/`. It is pinned by sha256 for aarch64-macos, aarch64-linux
  and x86_64-linux, the build refuses any other archive and downloads nothing
- on macOS a payload starts under a session monitor that the system `/usr/bin/perl` runs through `/usr/bin/env`. Both,
  with `/usr/bin/true`, `/bin/ls` and `/bin/chmod`, are checked at every launch like `/usr/bin/getconf`, and a missing
  one refuses the launch before anything starts
- on Linux, one root-owned install step per machine before any session can launch:
  `sudo ./scripts/install-apparmor-policy.sh "$(whoami)"` - see
  [docs/linux-apparmor-policy.md](docs/linux-apparmor-policy.md). It needs `/usr/bin/perl`, and
  `/usr/bin/systemd-run` for an unload from outside the host's initial pid namespace
- upgrading to helper contract 7: an older release refuses to launch until it is upgraded too, and a session still
  live from a release before contract 5 is reclaimed only by an unload from the host's initial pid namespace, so upgrade with no
  live session. Every holder of a warden helper grant on the host is trusted like the user warden runs as
- a container that cannot reach the host's systemd keeps the sessions it did not launch until an unload from the host
  reclaims them. A restarted container keeps the sessions of its previous pid namespace the same way, and no host sweep
  lists a container's private store
- on Linux and macOS, native access for warden: start the JVM with `--enable-native-access=ALL-UNNAMED`, or
  `--enable-native-access=dev.marcinromanowski.warden.core` with warden on the module path. warden ends a Linux
  sandbox through a pidfd of its init, and `OsSandboxedProcessLauncher` refuses at construction without it. On macOS
  the launch reads its uid for the session directory and the proxy holds its port on the wildcard addresses through
  the foreign function API, and each refuses without it before it links anything. Both platforms refuse under
  `--illegal-native-access=allow` too

## Using it

```java
Path workspace = Files.createTempDirectory("warden-")
    .toRealPath();
Files.writeString(workspace.resolve("allowed.txt"), "readable");

SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "cat allowed.txt")
    .sandboxRoot(workspace)
    .workingDirectory(workspace.toFile())
    .logFile(workspace.resolve("out.log").toFile())
    .allowFilesystem(RulePath.tree(workspace), "the workspace", AccessKind.READ, AccessKind.WRITE)
    .denyFilesystem(RulePath.glob("**/.env"), "credential material", AccessKind.READ)
    .allowNetwork("api.example.com", "the one host this payload may reach")
    .build();

HostTools tools = LinuxHostTools.builder()
    .sudo(Path.of("/usr/bin/sudo"))
    .bwrap(Path.of("/usr/bin/bwrap"))
    .socat(Path.of("/usr/bin/socat"))
    .sleep(Path.of("/usr/bin/sleep"))
    .shell(Path.of("/bin/sh"))
    .build();
// on macOS: MacOsHostTools.builder().sandboxExec(Path.of("/usr/bin/sandbox-exec")).netstat(Path.of("/usr/sbin/netstat")).build()

try (SandboxedProcess process = new OsSandboxedProcessLauncher(tools).launch(request)) {
  process.waitFor(Duration.ofSeconds(20));
}
```

What bites callers, each covered where it belongs:

- **resolve your paths** with `toRealPath()`. Both kernels match the one name they resolve a path to,
  so a rule written in another spelling of the same object mediates nothing. On macOS an `ALLOW`
  written through a link grants nothing at all, and the data-volume prefix is a shape
  `toRealPath()` cannot resolve away - [docs/limits.md](docs/limits.md)
- **every path the process touches needs a grant**. The log file is the launching JVM's to open, and
  on Linux a test holds that output reaches one in the host's temp directory, outside the sandbox root
  and every rule. No macOS test holds the same
- **a path outside the sandbox root needs a mount on Linux**, where the sandbox starts from an empty
  filesystem - [docs/rule-model.md](docs/rule-model.md)
- **a brokered upstream does not deny the real host.** Put `denyNetwork` for the host your hook talks to
  ahead of every rule that would allow it, and return no answer that holds the credential -
  [docs/network-egress.md](docs/network-egress.md#a-brokered-upstream)
- **say whether you mean a glob or a path.** `RulePath.glob`, `RulePath.literal` and `RulePath.tree`
  are separate because only you know which - [docs/rule-model.md](docs/rule-model.md)
- **a payload inherits only the listed variables.** A payload gets none of the launching JVM's
  environment beyond the names in `SandboxLaunchRequest.DEFAULT_INHERITED_ENVIRONMENT_VARIABLES`.
  Name anything else it needs with `SandboxLaunchRequestBuilder.inheritEnvironment`, a key, a
  toolchain home or `TMPDIR` among them -
  [docs/network-egress.md](docs/network-egress.md#what-a-payloads-environment-holds)

A deny beats every allow it overlaps wherever either is written. A deny and an exception each cost more
than the path they name: they also lock the directories their pattern or path pins against being renamed
or removed. What that costs, and how a write deny over a common directory name avoids it, is in
[docs/rule-model.md](docs/rule-model.md#what-a-deny-or-exception-costs-above-its-target).

Runnable samples live in `examples/warden-example-simple`, `examples/warden-example-opencode` and
`examples/warden-example-broker`, whose hook is the one to copy for a brokered upstream.

## Terminal modes

Requests default to `TerminalMode.NONE`. That mode starts a detached session with pipe stdin
and the required stdout/stderr log. It does not borrow the embedder's terminal.

Select `.terminalMode(TerminalMode.INHERIT)` for a terminal application such as Vim or less.
On macOS the command inherits descriptors 0–2, and `logFile` is optional and unused. The launch
refuses without a controlling terminal. The embedder must not read, write or change that terminal
while the payload uses it. The [terminal contract](docs/macos-seatbelt.md#interactive-terminals)
describes stop pass-through and its TOSTOP and external STOP limits. Linux currently refuses
INHERIT because its shared foreground group can deliver Ctrl-C to the launcher JVM.

Use `.embeddedTerminal(starter)` for an embedder-owned PTY. The public `EmbeddedTerminalStarter`
receives an immutable `EmbeddedTerminalLaunch` containing the fully prepared command, complete
environment and working directory. Start those with your PTY backend and return its `Process`
with its native `pid()`. Warden does not require the backend to implement `toHandle()`.
A pty4j backend can pass those fields to its process builder and retain the resulting PTY's
streams and resize API. On macOS the backend must create a session leader and attach terminal
standard streams. Warden keeps the proxy in the embedding JVM. The
[Linux terminal contract](docs/linux-terminal-measurements.md#public-terminal-api) records the
same public backend route and its terminal-state and continue-delivery limits. On Linux warden's
payload loader makes the payload's own process group and gives it the terminal's foreground once the
launch lets it go, then execs the shell named by `LinuxHostTools.shell`, any POSIX shell, which execs
the command. That shell runs with `-c`, not interactive, so it reads no interactive startup file,
though bash still sources a `BASH_ENV` that the caller put into the payload's environment. No shell
remains around the application, and Ctrl-Z stops it. On Linux an EMBEDDED session ends with the JVM
only when the backend's fork ends with it, as `EmbeddedTerminalStarter` describes.

An interrupt of the thread that calls `launch` before the payload is handed over refuses the launch
with `SandboxLaunchInterruptedException` and leaves nothing behind. On Linux no payload has run by
then. On macOS the payload starts under its profile once the session's monitor enrolled its root,
before the handover, so a payload that already started is stopped. One that arrives after the
handover changes nothing. A `Future.cancel(true)` that lands after the handover drops the process
the launch returned, and `CompletableFuture.cancel(true)` never interrupts its worker at all, so an
embedder that cancels a launch task closes what that task's launch returned, from inside the task.

Payload-created PTYs require the separate, default-off option
`.allowOwnPtyReadingUsersTerminals(true)`, accepted with every terminal mode. On macOS its price
includes access to other terminals of this user opened after launch, including consuming their
input. Existing terminal names are excluded except the terminal supplied to an attached launch.
This option has [outstanding kernel release conditions](docs/macos-terminal-verification.md);
the implementation is ready for verification, not cleared for release. See also the
[major-version compatibility notes](docs/major-version-notes.md).

## Running the tests

```
./gradlew build
./gradlew check
```

`check` additionally runs every real-kernel enforcement test, because clause text is not evidence
that a rule enforces. Those tests load real profiles and run attack payloads against them, so locally
they run in two guests and never on the development host:

```
brew install lima
brew install openai/tools/tart
./scripts/provision-linux-vm.sh
./scripts/provision-macos-vm.sh
./scripts/verify-both-kernels.sh
```

Prerequisites, guest contents, exit codes and troubleshooting are in
[docs/real-kernel-validation.md](docs/real-kernel-validation.md). `./gradlew :warden-core:benchmark`
runs the cost measurements.

## Limitations

Each one is a case where a rule list that looks enforced is not. The full list, with the test that
holds each and the ones nothing holds, is in [docs/limits.md](docs/limits.md).

- a second hard link to a denied file reads it out, on both platforms
- an `ALLOW` written through a symbolic link grants nothing on macOS
- a declared mount can reach a denied region under a second name
- AppArmor cannot mediate metadata, so a read deny there hides bytes and names and not `stat`
- no claim about file locking on macOS is held by the test suite
- the set of primitives a deny has to lock is discovered rather than enumerated

## Modules

- `warden-api` - the public contract: `SandboxedProcessLauncher`, `SandboxedProcess`,
  `SandboxLaunchRequest`, `FilesystemRule`, `RulePath`, `NetworkRule`, `PathMount`,
  `NetworkAskHandler`, `BrokeredUpstream` with `BrokeredRoute`, `BrokeredRequestHandler`, `BrokeredRequest`
  and `BrokeredResponse` with `BrokeredWriter`, and the host tool types `LinuxHostTools` and `MacOsHostTools`. Its one
  platform rule is the request's refusal on macOS of `DYLD_` and `MallocStackLogging` names, both
  inherited and in the caller's own environment map, held by `SandboxLaunchRequestHostRefusalTest`.
- `warden-core` - the implementation: `OsSandboxedProcessLauncher`, profile generation, the loopback
  forward proxy, network-namespace bridging.
- `examples/warden-example-simple` - a minimal runnable sample, also exercised as a regression test.
- `examples/warden-example-opencode` - a heavier sample sandboxing a real third-party CLI.
- `examples/warden-example-broker` - a hook that holds the credential, with a local fake service.

## Dependencies

**Jetty** (`org.eclipse.jetty`) - the loopback forward proxy and the Linux Unix-domain-socket bridge
are built on `jetty-server`, `jetty-proxy` and `jetty-unixdomain-server` rather than hand-rolled
socket relays. Apache-2.0 and EPL-2.0 dual-licensed.

**ICU4J** (`com.ibm.icu:icu4j`) - warden-api turns a host name into its ASCII form through ICU's
UTS 46 processing (`CanonicalHost`), so a rule and a request meet in one spelling, held by
`CanonicalHostTest`. warden-core turns ASCII labels back into Unicode to fold the spellings a network
deny covers (`NetworkDenySpellings`), held by `NetworkRuleResolverTest`. Unicode License.

**SLF4J** (`org.slf4j:slf4j-api` 2.0.17) - Jetty brings it, and warden declares no logging
dependency of its own. An embedder with no SLF4J provider on its class path gets three `SLF4J(W):`
lines on standard error the first time Jetty asks for a logger, and Jetty's own log lines are then
dropped. An embedder who wants them supplies a provider. No test holds this. MIT License.

[OpenCode](https://opencode.ai) is not a dependency. It is the third-party CLI
`examples/warden-example-opencode` targets.

## Documentation

- [docs/rule-model.md](docs/rule-model.md) - the one document a caller has to read
- [docs/deny-spellings.md](docs/deny-spellings.md) - canonical names, and why a deny is carried in
  more than one spelling
- [docs/linux-apparmor.md](docs/linux-apparmor.md) - AppArmor and bwrap
- [docs/macos-seatbelt.md](docs/macos-seatbelt.md) - Seatbelt and SBPL
- [docs/network-egress.md](docs/network-egress.md) - the proxy, the bridges and the decision path
- [docs/limits.md](docs/limits.md) - what a path-based policy cannot do
- [docs/decisions.md](docs/decisions.md) - what was tried, what it cost, what was rejected
- [docs/linux-apparmor-policy.md](docs/linux-apparmor-policy.md) - the privileged install step
- [docs/real-kernel-validation.md](docs/real-kernel-validation.md) - how the gate runs
- [docs/comment-policy.md](docs/comment-policy.md) - why the code carries no comments

## Contributing

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).

```
git config core.hooksPath .githooks
```

Both the hook and the CI check run `scripts/validate-commit-message.sh`, so there is nothing to keep
in sync between local and CI enforcement.

## License

Apache-2.0. See [LICENSE](LICENSE).

macOS consumers must enable JDK native access for warden-core (on the classpath:
`--enable-native-access=ALL-UNNAMED`). Launch refuses before payload exec if native identity and
sandbox inspection are unavailable. See [macOS session ownership and recovery](docs/macos-session-ownership.md)
for process lifetime, recovery after JVM death, the probabilistic membership bound and measured ABI.
The Gradle example applications include this JVM setting.
