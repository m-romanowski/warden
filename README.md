# warden

An OS-level process sandbox for JVM host applications: kernel-enforced filesystem and
network-egress confinement for a subprocess you launch, using each platform's own native
sandboxing primitive - Seatbelt (`sandbox-exec`) on macOS, AppArmor and `bwrap` on Linux.

You give warden a list of filesystem rules and a list of network hosts, and it launches your command
under them. The kernel enforces the rules, so the process does not have to cooperate.

**Coming from 4.0.0?** Start with [Moving from 4.0.0 to 5.0.0](docs/major-version-notes.md).

## Is it for you

Good fit: any JVM application that runs untrusted or semi-trusted subprocesses and needs real
isolation - agent tool execution, plugin sandboxes, CI job runners, anything that shells out to code
it does not fully trust.

Not a fit: multi-tenant container or VM-level isolation. warden confines one process tree on the
existing kernel. It does not virtualize one.

What it does not hold, to know before you rely on it. [docs/limits.md](docs/limits.md) has the full list.

- The payload runs as your user, on both systems. The rules hold it, not an account of its own.
- On macOS `close()` can miss a process that execs or ends as warden looks at it. It keeps its profile.
- On macOS every program on the machine can use the session's proxy port while the session lives.
- On Linux a Unix socket in a path you grant, `/run/docker.sock` for example, is a way out past the proxy.
- A second hard link to a denied file reads it out, on both systems.

How it differs from the alternatives:

- it is a JVM library embedded in the host process, where most tools in this space ship a separate CLI with
  its own language ecosystem
- it uses the OS primitives directly rather than a container runtime, so there is no daemon and the
  confinement is per process rather than per container
- on Linux every session gets AppArmor profiles of its own, rather than a globally unconfined
  namespace-creation binary, which reopens the gap for every process on the machine - see
  [docs/decisions.md](docs/decisions.md)
- network traffic has one route out, warden's own proxy, so a subprocess that ignores `HTTP_PROXY` still
  reaches no host - see [docs/network-egress.md](docs/network-egress.md)
- a payload can use a service without holding its credential: it sends plain http to a sentinel host, and
  a hook of yours outside the sandbox adds the credential and answers -
  [docs/network-egress.md](docs/network-egress.md#a-brokered-upstream)

## What you need

| | |
| --- | --- |
| JDK | 25 |
| macOS | tested on macOS 26 on arm64. Nothing to install, warden uses the system's own tools |
| Linux | tested on Ubuntu 26.04. amd64 or arm64, with AppArmor and the packages below. An exception to a deny needs `apparmor_parser` 4.1 or newer, which Ubuntu 24.04 does not have |

Another release may work. The launch refuses what it can tell it does not support, and nothing runs unconfined.

## Get it

The jars are attached to the [releases](https://github.com/m-romanowski/warden/releases) on GitHub, there is no Maven
repository. A release carries no dependency metadata, so your build names what warden needs at run time too:

```kotlin
repositories {
  mavenCentral()
  ivy {
    url = uri("https://github.com/m-romanowski/warden/releases/download")
    patternLayout { artifact("v[revision]/[module]-[revision](-[classifier]).[ext]") }
    metadataSources { artifact() }
    content { includeGroup("dev.marcinromanowski") }
  }
}

dependencies {
  implementation("dev.marcinromanowski:warden-api:5.0.0")
  implementation("dev.marcinromanowski:warden-core:5.0.0")
  runtimeOnly("com.ibm.icu:icu4j:79.1")
  runtimeOnly("org.eclipse.jetty:jetty-server:12.1.12")
  runtimeOnly("org.eclipse.jetty:jetty-proxy:12.1.12")
  runtimeOnly("org.eclipse.jetty:jetty-unixdomain-server:12.1.12")
}
```

Without Gradle, put both jars and every library the four last lines bring, their own dependencies too, into one directory.
Then JDK 25 runs a source file against them: `java --enable-native-access=ALL-UNNAMED --class-path 'lib/*' FirstLaunch.java`.

Both modules always have the same version. Without one of the last four the build compiles and the first rule or the
first launch fails with a `NoClassDefFoundError`.

> `DocumentedVersionsTest` holds that these are the versions warden is built with

## Set up a Linux machine

Once for each machine, and again whenever you raise warden's version. macOS needs no such step.

1. Install the tools:

   ```
   sudo apt install bubblewrap socat apparmor
   ```

2. Fetch the install script **of the version you use**, or take it from `scripts/` of a checkout of that tag:

   ```
   curl -fsSLO https://raw.githubusercontent.com/m-romanowski/warden/v5.0.0/scripts/install-apparmor-policy.sh
   ```

3. Read it, then run it with the name of the user your JVM runs as. That is not always you, and not root:

   ```
   sudo sh install-apparmor-policy.sh "$(whoami)"
   ```

It creates warden's directories under `/var/lib/warden`, installs one root-owned helper that loads a session's AppArmor
profiles, and lets that user run this one command through sudo without a password. It needs `/usr/bin/perl`, and
`/usr/bin/systemd-run` for sessions started in containers, both of which Ubuntu has. A machine is set up for one user
and one version: another user, or a warden that needs another version of the helper, is refused with a message that says
so. Upgrade with no session open. Containers, and what the helper may do, are in
[docs/linux-apparmor-policy.md](docs/linux-apparmor-policy.md).

## A first launch

The JVM needs native access, on both systems: `--enable-native-access=ALL-UNNAMED`, or
`--enable-native-access=dev.marcinromanowski.warden.core` with warden on the module path. In a Gradle application:

```kotlin
application {
  mainClass = "FirstLaunch"
  applicationDefaultJvmArgs = listOf("--enable-native-access=ALL-UNNAMED")
}
```

```java
import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.HostTools;
import dev.marcinromanowski.warden.api.LinuxHostTools;
import dev.marcinromanowski.warden.api.MacOsHostTools;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.core.OsSandboxedProcessLauncher;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

public final class FirstLaunch {

  public static void main(String[] args) throws Exception {
    Path workspace = Files.createTempDirectory("warden-").toRealPath();
    Files.writeString(workspace.resolve("allowed.txt"), "readable\n");
    Files.writeString(workspace.resolve(".env"), "TOKEN=secret\n");
    Path log = workspace.resolve("out.log");

    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "cat allowed.txt; cat .env")
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .logFile(log.toFile())
        .allowFilesystem(RulePath.tree(workspace), "the workspace", AccessKind.READ, AccessKind.WRITE)
        .denyFilesystem(RulePath.glob("**/.env"), "credential material", AccessKind.READ)
        .allowNetwork("api.example.com", "the one host this payload may reach")
        .build();

    try (SandboxedProcess process = new OsSandboxedProcessLauncher(hostTools()).launch(request)) {
      process.waitFor(Duration.ofSeconds(20));
    }
    System.out.print(Files.readString(log));
  }

  static HostTools hostTools() {
    if (System.getProperty("os.name").startsWith("Mac")) {
      return MacOsHostTools.builder()
          .sandboxExec(Path.of("/usr/bin/sandbox-exec"))
          .netstat(Path.of("/usr/sbin/netstat"))
          .build();
    }
    return LinuxHostTools.builder()
        .sudo(Path.of("/usr/bin/sudo"))
        .bwrap(Path.of("/usr/bin/bwrap"))
        .socat(Path.of("/usr/bin/socat"))
        .sleep(Path.of("/usr/bin/sleep"))
        .shell(Path.of("/bin/sh"))
        .build();
  }
}
```

It works when the output has `readable` and, in place of the token, a refusal of `cat`: `Permission denied` on Linux,
`Operation not permitted` on macOS. Three lines that start with `SLF4J(W):` come from Jetty where no logging provider is
present, and are harmless.

If the launch throws instead, the message says what is missing. `SandboxHostNotReadyException.reason()` and
`SandboxRuleRejectedException.reason()` say it to a program, and
[the table of refusals](docs/major-version-notes.md#what-refuses-your-launch-and-what-to-do) what to do.

The host tools are named by you, because warden searches no `PATH`. It checks each one at every launch: nobody but root
may be able to change it or a directory on the way. On Linux `bwrap`, `socat`, `sleep` and the shell may instead come
from a tree of your own user when you give their sha256 with `LinuxHostToolsBuilder.copied` - see
[docs/linux-apparmor.md](docs/linux-apparmor.md#the-host-tools) and
[docs/macos-seatbelt.md](docs/macos-seatbelt.md#the-host-tools-and-the-profile).

## Your own payload: what bites

- **a program outside `/bin` and `/usr/bin` needs `EXECUTE`.** Add
  `.allowFilesystem(RulePath.literal(program), "the payload", AccessKind.READ, AccessKind.EXECUTE)`, and the same for
  every tool it starts. On Linux the library trees run too
- **a path outside the sandbox root needs a mount on Linux**, `mountReadOnly` or `mountReadWrite`, beside its rule. The
  sandbox starts from an empty filesystem there - [docs/rule-model.md](docs/rule-model.md#mounts)
- **a payload inherits sixteen variables and no more**, `PATH` and `HOME` among them. Name a key, `JAVA_HOME` or `TMPDIR`
  with `inheritEnvironment` - [docs/network-egress.md](docs/network-egress.md#what-a-payloads-environment-holds)
- **a deny beats every allow it overlaps**, wherever either is written. Only `exceptFilesystem`, over one exact path, gets
  a file out of a deny. A deny and an exception also lock directories above their target against being moved -
  [docs/rule-model.md](docs/rule-model.md#what-a-deny-or-exception-costs-above-its-target)
- **resolve your paths** with `toRealPath()`. On macOS an allow written through a symbolic link opens nothing, and the
  prefix `/System/Volumes/Data` is a shape `toRealPath()` cannot take away - [docs/limits.md](docs/limits.md)
- **say whether you mean a glob or a path.** `RulePath.glob`, `RulePath.literal` and `RulePath.tree` are separate because
  only you know which - [docs/rule-model.md](docs/rule-model.md)
- **a JVM as the payload has no network on macOS** unless it prefers IPv4 -
  [docs/limits.md](docs/limits.md#a-jvm-on-its-default-dual-stack-has-no-network-on-macos)
- **setuid programs such as `ps` do not run in a macOS sandbox**
- **a brokered upstream does not deny the real host.** Put `denyNetwork` for the host your hook talks to ahead of every
  rule that would allow it, and return no answer that holds the credential -
  [docs/network-egress.md](docs/network-egress.md#a-brokered-upstream)
- **close every session.** `close()` ends the payload and releases the ports and profiles, and throws when it could not

The log file is the launching JVM's to open. On Linux a test holds that output reaches one outside the sandbox root and
every rule, and no macOS test holds the same.

## Terminals

By default a payload has no terminal: `TerminalMode.NONE` starts it detached, with its output in the log file.

- **`.terminalMode(TerminalMode.INHERIT)`** hands your terminal to a program such as Vim or less, on macOS only. The log
  file is not used, and your JVM must not touch the terminal meanwhile. Linux refuses it, because Ctrl-C would reach the
  JVM too - [docs/macos-seatbelt.md](docs/macos-seatbelt.md#interactive-terminals)
- **`.embeddedTerminal(starter)`** starts the payload on a PTY of yours, pty4j for example. Your starter gets the prepared
  command, environment and working directory and returns the `Process`. On Linux it needs kernel 6.9 -
  [docs/embedded-terminal-control.md](docs/embedded-terminal-control.md)
- **`.allowOwnPtyReadingUsersTerminals(true)`** lets a payload make PTYs of its own, on Linux only and beside a
  `READ` and `WRITE` grant over `/dev`. macOS refuses the launch in every mode

An interrupt of the thread that calls `launch` refuses the launch until the payload is handed over and changes nothing
after that. So a task that you cancel closes what its own launch returned.

## Building from the source

- Gradle itself runs on JDK 25 too, pinned in `gradle/gradle-daemon-jvm.properties`
- warden-core needs zig 0.17.1 for its Linux loader, on macOS as well, and the build downloads nothing. Place the archive
  for your machine, `aarch64-macos`, `aarch64-linux` or `x86_64-linux`, into your Gradle user home once:

  ```
  mkdir -p ~/.gradle/caches/warden-toolchains/zig/0.17.1
  curl -fsSL -o ~/.gradle/caches/warden-toolchains/zig/0.17.1/zig-aarch64-macos-0.17.1.tar.xz \
    https://ziglang.org/download/0.17.1/zig-aarch64-macos-0.17.1.tar.xz
  ```

  The build checks its sha256 and refuses any other archive.

Then the samples run with `./gradlew :examples:<name>:run`, on Linux after the set-up above:

- [`warden-example-simple`](examples/warden-example-simple/README.md) - the smallest one, also a regression test
- [`warden-example-broker`](examples/warden-example-broker/README.md) - a hook that holds the credential, the one to copy
- [`warden-example-opencode`](examples/warden-example-opencode/README.md) - a real third-party CLI

### Running the tests

`./gradlew test` runs what needs no sandbox. `./gradlew build` and `./gradlew check` also run every real-kernel
enforcement test, because clause text is not evidence that a rule enforces. Those load real profiles and run attack
payloads against them, so locally they run in two guests and never on the development host:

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

## Modules and dependencies

- `warden-api` - the public contract: `SandboxedProcessLauncher`, `SandboxedProcess`, `SandboxLaunchRequest`, the rules
  `FilesystemRule`, `RulePath`, `NetworkRule` and `PathMount`, `NetworkAskHandler`, `BrokeredUpstream` and its types, and
  the host tool sets. Its one platform rule is the request's refusal on macOS of `DYLD_` and `MallocStackLogging` names,
  held by `SandboxLaunchRequestHostRefusalTest`
- `warden-core` - the implementation, `OsSandboxedProcessLauncher`: profile generation, the loopback forward proxy, the
  bridge into the Linux network namespace

**Jetty** (`org.eclipse.jetty`) - the forward proxy and the Linux Unix-domain-socket bridge are built on `jetty-server`,
`jetty-proxy` and `jetty-unixdomain-server` rather than hand-rolled socket relays. Apache-2.0 and EPL-2.0 dual-licensed.

**ICU4J** (`com.ibm.icu:icu4j`) - warden-api turns a host name into its ASCII form through ICU's
UTS 46 processing (`CanonicalHost`), so a rule and a request meet in one spelling, held by
`CanonicalHostTest`. warden-core turns ASCII labels back into Unicode to fold the spellings a network
deny covers (`NetworkDenySpellings`), held by `NetworkRuleResolverTest`. Unicode License.

**SLF4J** (`org.slf4j:slf4j-api`) - Jetty brings it, and warden declares no logging dependency of its own. Without a
provider on your class path Jetty's own log lines are dropped. No test holds this. MIT License.

## Documentation

To use warden:

- [docs/rule-model.md](docs/rule-model.md) - the one document a caller has to read
- [docs/limits.md](docs/limits.md) - what the sandbox and a path-based policy do not hold
- [docs/major-version-notes.md](docs/major-version-notes.md) - from 4.0.0 to 5.0.0, and every refusal
- [docs/network-egress.md](docs/network-egress.md) - the proxy, the bridges, the environment and the broker
- [docs/embedded-terminal-control.md](docs/embedded-terminal-control.md) - a payload on your own PTY
- [docs/linux-apparmor-policy.md](docs/linux-apparmor-policy.md) - the privileged install step

How it works:

- [docs/linux-apparmor.md](docs/linux-apparmor.md) - AppArmor and bwrap
- [docs/macos-seatbelt.md](docs/macos-seatbelt.md) - Seatbelt and SBPL
- [docs/macos-session-ownership.md](docs/macos-session-ownership.md) - how macOS finds and ends a session's processes
- [docs/deny-spellings.md](docs/deny-spellings.md) - canonical names, and why a deny is carried in
  more than one spelling
- [docs/decisions.md](docs/decisions.md) - what was tried, what it cost, what was rejected
- [docs/real-kernel-validation.md](docs/real-kernel-validation.md) - how the gate runs
- [docs/comment-policy.md](docs/comment-policy.md) - why the code carries no comments

## Contributing

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).

```
git config core.hooksPath .githooks
```

Both the hook and the CI check run `scripts/validate-commit-message.sh`, so there is nothing to keep
in sync between local and CI enforcement.

The notes of a release are written from these headers by `scripts/release-notes.sh`, so a header says what a
user gets.

## License

Apache-2.0. See [LICENSE](LICENSE).
