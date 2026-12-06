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
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.BooleanSupplier;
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
        stat.toString()))) {
      process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }
    String[] fields = Files.readString(stat)
        .substring(Files.readString(stat)
            .lastIndexOf(')') + 2)
        .split(" ");
    String pid = Files.readString(stat)
        .substring(0, Files.readString(stat)
            .indexOf(' '));
    System.out.println("OBSERVED pid " + pid + " group " + fields[2] + " session " + fields[3] + " foreground " + fields[5]);

    assertThat(exit)
        .contains(0);
    assertThat(List.of(fields[2], fields[5]))
        .containsExactly(pid, pid);
    assertThat(fields[3])
        .isNotEqualTo(pid);
  }

  @Test
  void payloadOnTheTerminalIsStoppedByControlZedAndGoesOnOnceResumedUnderaPosixShell() throws Exception {
    Path root = root("stop");
    Path got = root.resolve("got");
    List<String> states = new ArrayList<>();
    Optional<Integer> exit;
    try (SandboxedProcess process = launch(root, "plain", List.of(SHELL.toString(), "-c",
        "echo ready > \"$0\"; read -r line; printf '%s' \"$line\" > \"$1\"", root.resolve("ready")
            .toString(), got.toString()))) {
      var terminal = process.embeddedTerminalControl()
          .orElseThrow();
      await(() -> Files.exists(root.resolve("ready")));
      Files.write(root.resolve("send-ctrl-z"), new byte[] {0x1A});
      await(() -> terminal.state() == EmbeddedTerminalState.STOPPED);
      states.add(terminal.state()
          .name());
      terminal.resume();
      await(() -> terminal.state() == EmbeddedTerminalState.RUNNING);
      states.add(terminal.state()
          .name());
      Files.writeString(root.resolve("send-line"), "after\n");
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
  void payloadOnTheTerminalReadsNoStartupFileUnderaPosixShell() throws Exception {
    Path root = root("startup");
    Path marker = root.resolve("startup-was-read");
    Path startup = Files.writeString(root.resolve(".shrc"), "echo read > '" + marker + "'\n");
    Files.writeString(root.resolve(".profile"), "echo read > '" + marker + "'\n");
    Optional<Integer> exit;
    try (SandboxedProcess process = launch(root, "plain", List.of(SHELL.toString(), "-c", "echo done > \"$0\"", root.resolve("done")
        .toString()), builder -> builder.environment("ENV", startup.toString())
        .environment("BASH_ENV", startup.toString())
        .environment("HOME", root.toString()))) {
      process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }

    assertThat(exit)
        .contains(0);
    assertThat(root.resolve("done"))
        .hasContent("done\n");
    assertThat(marker)
        .doesNotExist();
  }

  @Test
  void embeddedLaunchWhoseOuterEndedBeforeTheReleaseIsRefusedAndLetsNoPayloadGo() throws Exception {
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

  private SandboxedProcess launch(Path root, String mode, List<String> command) throws IOException {
    return launch(root, mode, command, builder -> builder);
  }

  private SandboxedProcess launch(Path root, String mode, List<String> command,
      java.util.function.UnaryOperator<dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder> more) throws IOException {
    try (InputStream script = LinuxEmbeddedGateEnforcementTest.class.getResourceAsStream("/unix-sockets/embedded-gate-backend.py")) {
      Files.copy(script, root.resolve("embedded-gate-backend.py"));
    }
    var builder = SandboxLaunchRequest.command(command)
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .embeddedTerminal(launch -> backend(root, mode, launch))
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the row's own directory", AccessKind.READ, AccessKind.WRITE));
    return new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(more.apply(builder)
            .build());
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
