package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.EmbeddedTerminalLaunch;
import dev.marcinromanowski.warden.api.EmbeddedTerminalState;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class LinuxEmbeddedGateEnforcementTest {

  private static final Duration END_LIMIT = Duration.ofSeconds(20);
  private static final Duration STEP_LIMIT = Duration.ofSeconds(10);
  private static final Path SHELL = Path.of("/bin/sh");
  private static final Path BASH = Path.of("/bin/bash");
  private static final long JOB_CONTROL_SIGNALS = (1L << 19) | (1L << 20) | (1L << 21);

  @TempDir
  private Path scratch;

  private LeftSessions left;

  @BeforeEach
  void recordTheSessionsLoadedBeforeTheRow() throws IOException {
    left = LeftSessions.now();
  }

  @AfterEach
  void failTheRowThatLeftaSessionOnceItIsReclaimed() throws IOException {
    left.requireNothingLeft(false);
  }

  @Test
  void bytesTypedOnTheTerminalBeforeTheReleaseLetNothingGoAndReachThePayloadAfterIt() throws Exception {
    Path root = root("typed");
    Optional<Integer> exit;
    try (SandboxedProcess process = launch(root, "typed", List.of(SHELL.toString(), "-c",
        "echo ran > \"$0\"; read -r line; printf '%s' \"$line\" > \"$1\"", root.resolve("ran")
            .toString(), root.resolve("got")
            .toString()))) {
      process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }
    System.out.println("OBSERVED exit " + exit + " ran before the release " + Files.readString(root.resolve("ran-before-release"))
        + " terminal " + terminalOutput(root));

    assertThat(Files.readString(root.resolve("ran-before-release")))
        .isEqualTo("false");
    assertThat(exit)
        .contains(0);
    assertThat(root.resolve("got"))
        .hasContent("ab");
  }

  @Test
  void payloadOnTheTerminalHoldsNeitherTheGatesDescriptorNorTheEnvironmentsWhileItHoldsItsOwnStandardOnes() throws Exception {
    Path root = root("descriptors");
    Path held = root.resolve("held");
    Optional<Integer> exit;
    try (SandboxedProcess process = launch(root, "plain", List.of(SHELL.toString(), "-c", "for fd in 0 1 2 3 4; do if [ -e"
        + " /proc/self/fd/$fd ]; then echo \"$fd held\"; else echo \"$fd free\"; fi; done > \"$0\"", held.toString()))) {
      process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }

    assertThat(exit)
        .contains(0);
    assertThat(held)
        .hasContent("0 held\n1 held\n2 held\n3 free\n4 free");
  }

  @Test
  void payloadOnTheTerminalLeadsItsOwnGroupAndHoldsTheTerminalsForegroundUnderaPosixShell() throws Exception {
    Path root = root("group");
    Path stat = root.resolve("stat");
    Optional<Integer> exit;
    try (SandboxedProcess process = launch(root, "plain", List.of(SHELL.toString(), "-c", "exec /bin/cat /proc/self/stat > \"$0\"",
        stat.toString()), builder -> builder.filesystemRule(FilesystemRule.allow(RulePath.glob("/proc/*/stat"),
        "the payload's own process status", AccessKind.READ)))) {
      process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }
    System.out.println("OBSERVED exit " + exit + " terminal " + terminalOutput(root));
    assertThat(exit)
        .contains(0);
    String[] fields = Files.readString(stat)
        .substring(Files.readString(stat)
            .lastIndexOf(')') + 2)
        .split(" ");
    String pid = Files.readString(stat)
        .substring(0, Files.readString(stat)
            .indexOf(' '));
    System.out.println("OBSERVED pid " + pid + " group " + fields[2] + " session " + fields[3] + " foreground " + fields[5]);

    assertThat(List.of(fields[2], fields[5]))
        .containsExactly(pid, pid);
    assertThat(fields[3])
        .isNotEqualTo(pid);
  }

  @Test
  void payloadOnTheTerminalIsStoppedByControlZedAndGoesOnOnceResumedUnderaPosixShell() throws Exception {
    assertStoppedByControlZedAndResumed("stop", "plain");
  }

  @Test
  void payloadOnTheTerminalIsStoppedByControlZedThoughItsAncestorIgnoredTheStopSignal() throws Exception {
    assertStoppedByControlZedAndResumed("stop-ignored", "ignoring");
  }

  @Test
  void payloadOnTheTerminalGetsTheJobControlSignalsAtTheirDefaultsThoughItsAncestorIgnoredThem() throws Exception {
    Path root = root("dispositions");
    Path status = root.resolve("payload-status");
    Optional<Integer> exit;
    Optional<Long> ignoredByTheOuter;
    Optional<Long> ignoredByThePayload;
    try (SandboxedProcess process = launch(root, "ignoring", List.of(SHELL.toString(), "-c",
        "/bin/cat /proc/self/status > \"$0.next\"; /bin/mv \"$0.next\" \"$0\"; read -r line", status.toString()),
        builder -> builder.filesystemRule(FilesystemRule.allow(RulePath.glob("/proc/*/status"), "the payload's own process status",
            AccessKind.READ)))) {
      await(() -> Files.exists(status));
      ignoredByTheOuter = ignoredOf(Files.readString(Path.of("/proc", String.valueOf(process.pid()), "status")));
      ignoredByThePayload = ignoredOf(status);
      publish(root, "send-line", "after\n".getBytes(StandardCharsets.UTF_8));
      process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }
    System.out.println("OBSERVED exit " + exit + " ignored by the outer " + ignoredByTheOuter.map(Long::toHexString) + " by the payload "
        + ignoredByThePayload.map(Long::toHexString));

    assertThat(ignoredByTheOuter.map(ignored -> ignored & JOB_CONTROL_SIGNALS))
        .contains(JOB_CONTROL_SIGNALS);
    assertThat(ignoredByThePayload.map(ignored -> ignored & JOB_CONTROL_SIGNALS))
        .contains(0L);
    assertThat(exit)
        .contains(0);
  }

  private void assertStoppedByControlZedAndResumed(String name, String mode) throws Exception {
    Path root = root(name);
    Path got = root.resolve("got");
    List<String> states = new ArrayList<>();
    Optional<Integer> exit;
    try (SandboxedProcess process = launch(root, mode, List.of(SHELL.toString(), "-c",
        "echo ready > \"$0\"; read -r line; printf '%s' \"$line\" > \"$1\"", root.resolve("ready")
            .toString(), got.toString()))) {
      var terminal = process.embeddedTerminalControl()
          .orElseThrow();
      await(() -> Files.exists(root.resolve("ready")));
      publish(root, "send-ctrl-z", new byte[] {0x1A});
      await(() -> terminal.state() == EmbeddedTerminalState.STOPPED);
      states.add(terminal.state()
          .name());
      terminal.resume();
      await(() -> terminal.state() == EmbeddedTerminalState.RUNNING);
      states.add(terminal.state()
          .name());
      publish(root, "send-line", "after\n".getBytes(StandardCharsets.UTF_8));
      process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }
    System.out.println("OBSERVED states " + states + " exit " + exit + " terminal " + terminalOutput(root));

    assertThat(states)
        .containsExactly("STOPPED", "RUNNING");
    assertThat(exit)
        .contains(0);
    assertThat(got)
        .hasContent("after");
  }

  @Test
  void payloadOnTheTerminalReadsNoInteractiveStartupFileUnderaPosixShell() throws Exception {
    Path root = root("startup");
    Optional<Integer> exit;
    try (SandboxedProcess process = launch(root, "plain", List.of(SHELL.toString(), "-c", "echo done > \"$0\"", root.resolve("done")
        .toString()), builder -> withStartupFiles(builder, root))) {
      process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }

    assertThat(exit)
        .contains(0);
    assertThat(root.resolve("done"))
        .hasContent("done\n");
    assertThat(root.resolve("read"))
        .doesNotExist();
  }

  @Test
  void payloadOnTheTerminalReadsNoInteractiveStartupFileButTheBashEnvItsCallerGaveUnderBash() throws Exception {
    Path root = root("startup-bash");
    Path bashEnv = startupFile(root, "bash-env");
    OsSandboxedProcessLauncher underBash = new OsSandboxedProcessLauncher(TestHostTools.withPath(TestHostTools.linux(), "shell", BASH));
    Optional<Integer> exit;
    try (SandboxedProcess process = launch(root, "plain", List.of(SHELL.toString(), "-c", "echo done > \"$0\"", root.resolve("done")
        .toString()), builder -> withStartupFiles(builder, root)
        .environment("BASH_ENV", bashEnv.toString()), underBash::launch)) {
      process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }

    assertThat(exit)
        .contains(0);
    assertThat(root.resolve("done"))
        .hasContent("done\n");
    assertThat(root.resolve("read"))
        .hasContent("bash-env\n");
  }

  @Test
  void embeddedLaunchWhoseRootEndedBeforeItsInitWasCapturedIsRefusedAndLetsNoPayloadGo() throws Exception {
    Path root = root("ended");
    Path ran = root.resolve("ran");
    Throwable refused = catchThrowable(() -> launch(root, "killed", List.of(SHELL.toString(), "-c", "echo ran > \"$0\"",
        ran.toString()))
        .close());
    System.out.println("OBSERVED " + refused + " killed state " + Files.readString(root.resolve("killed-state")));

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(ran)
        .doesNotExist();
  }

  @Test
  void embeddedLaunchWhoseRootEndedAfterItsInitWasCapturedIsRefusedNamingThatEndAndLetsNoPayloadGo() throws Exception {
    Path root = root("ended-after-capture");
    Path ran = root.resolve("ran");
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.after(LinuxEmbeddedGateEnforcementTest::endTheRootAndItsBackend);
    Throwable refused = catchThrowable(() -> launch(root, "plain", List.of(SHELL.toString(), "-c", "echo ran > \"$0\"",
        ran.toString()), builder -> builder, new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host)::launch)
        .close());
    System.out.println("OBSERVED " + refused + " terminal " + terminalOutput(root));

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("ended after warden captured its init and before warden let the payload go");
    assertThat(ran)
        .doesNotExist();
  }

  @Test
  void closeCalledByTheEmbeddedProcessInsideItsOwnCloseThrowsAndTheOuterCloseStillEndsTheSession() throws Exception {
    Path root = root("reentrant");
    AtomicReference<SandboxedProcess> self = new AtomicReference<>();
    List<Throwable> inner = new CopyOnWriteArrayList<>();
    Path trapped = root.resolve("trapped");
    SandboxedProcess process = launch(root, "plain", List.of(SHELL.toString(), "-c",
            "trap '' TERM; echo trapped > \"$0\"; while :; do sleep 1; done", trapped.toString()),
        builder -> builder.embeddedTerminal(launch -> new ForcedDestroyRefusedOnce(backend(root, "plain", launch),
            () -> inner.add(catchThrowable(() -> self.get()
                .close())))));
    self.set(process);
    await(() -> Files.exists(trapped));
    assertThat(trapped)
        .exists();

    Throwable outer = catchThrowable(process::close);
    System.out.println("OBSERVED inner " + inner + " outer " + outer);

    assertThat(inner)
        .singleElement()
        .isInstanceOfSatisfying(IllegalStateException.class, refused -> assertThat(refused)
            .hasMessageStartingWith("warden cannot close sandboxed process pid=" + process.pid() + " from inside its own close"));
    assertThat(outer)
        .isNull();
    assertThat(process.isAlive())
        .isFalse();
  }

  private static void endTheRootAndItsBackend(Process outer) {
    SandboxedPayloadRows.pause(Duration.ofMillis(500));
    ProcessHandle.of(outer.pid())
        .ifPresent(ProcessHandle::destroyForcibly);
    await(() -> !outer.isAlive());
  }

  private SandboxedProcess launch(Path root, String mode, List<String> command) throws IOException {
    return launch(root, mode, command, builder -> builder);
  }

  private SandboxedProcess launch(Path root, String mode, List<String> command, UnaryOperator<SandboxLaunchRequestBuilder> more)
      throws IOException {
    return launch(root, mode, command, more, new OsSandboxedProcessLauncher(TestHostTools.forThisHost())::launch);
  }

  private SandboxedProcess launch(Path root, String mode, List<String> command, UnaryOperator<SandboxLaunchRequestBuilder> more,
      Function<SandboxLaunchRequest, SandboxedProcess> launcher) throws IOException {
    return launcher.apply(more.apply(embeddedRequest(root, mode, command))
        .build());
  }

  static SandboxLaunchRequestBuilder embeddedRequest(Path root, String mode, List<String> command) throws IOException {
    try (InputStream script = LinuxEmbeddedGateEnforcementTest.class.getResourceAsStream("/unix-sockets/embedded-gate-backend.py")) {
      Files.copy(script, root.resolve("embedded-gate-backend.py"));
    }
    return SandboxLaunchRequest.command(command)
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .embeddedTerminal(launch -> backend(root, mode, launch))
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the row's own directory", AccessKind.READ, AccessKind.WRITE));
  }

  private static Optional<Long> ignoredOf(Path status) {
    try {
      return ignoredOf(Files.readString(status));
    } catch (IOException unread) {
      return Optional.empty();
    }
  }

  private static Optional<Long> ignoredOf(String status) {
    return status.lines()
        .filter(line -> line.startsWith("SigIgn:"))
        .map(line -> Long.parseUnsignedLong(line.substring("SigIgn:".length())
            .strip(), 16))
        .findFirst();
  }

  private static SandboxLaunchRequestBuilder withStartupFiles(SandboxLaunchRequestBuilder builder, Path root) {
    try {
      for (String name : List.of(".shrc", ".profile", ".bashrc", ".bash_profile", ".bash_login")) {
        startupFile(root, name);
      }
      return builder.environment("ENV", startupFile(root, "env")
              .toString())
          .environment("HOME", root.toString());
    } catch (IOException unwritten) {
      throw new java.io.UncheckedIOException(unwritten);
    }
  }

  private static Path startupFile(Path root, String name) throws IOException {
    return Files.writeString(root.resolve(name.startsWith(".") ? name : name + ".sh"), "echo " + name + " >> '" + root.resolve("read")
        + "'\n");
  }

  private static Process backend(Path root, String mode, EmbeddedTerminalLaunch launch) throws IOException {
    List<String> command = new ArrayList<>(List.of("/usr/bin/python3", "-I", root.resolve("embedded-gate-backend.py")
        .toString(), root.toString(), mode));
    command.addAll(launch.command());
    var builder = TestProcesses.builder(command)
        .directory(launch.workingDirectory())
        .redirectErrorStream(true)
        .redirectOutput(root.resolve("backend.log")
            .toFile());
    builder.environment()
        .clear();
    builder.environment()
        .putAll(launch.environment());
    Process driver = TestProcesses.startBuilder(builder);
    Path pid = root.resolve("pty.pid");
    long deadline = System.nanoTime() + STEP_LIMIT.toNanos();
    while (!Files.exists(pid) && driver.isAlive() && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(2));
    }
    if (!Files.exists(pid)) {
      driver.destroyForcibly();
      throw new IOException("the PTY backend named no root: " + Files.readString(root.resolve("backend.log")));
    }
    Process process = new EmbeddedTerminalProcess(driver, Long.parseLong(Files.readString(pid)));
    Files.writeString(root.resolve("backend-observed"), "ready");
    return process;
  }

  private static void publish(Path root, String name, byte[] content) throws IOException {
    Path pending = Files.write(root.resolve(name + ".next"), content);
    Files.move(pending, root.resolve(name), StandardCopyOption.ATOMIC_MOVE);
  }

  private static void await(BooleanSupplier done) {
    long deadline = System.nanoTime() + STEP_LIMIT.toNanos();
    while (!done.getAsBoolean() && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(10));
    }
  }

  private Path root(String name) throws IOException {
    return Files.createDirectories(scratch.resolve(name))
        .toRealPath();
  }

  private static String terminalOutput(Path root) throws IOException {
    Path output = root.resolve("pty.out");
    return Files.exists(output) ? new String(Files.readAllBytes(output), StandardCharsets.UTF_8) : "";
  }
}
