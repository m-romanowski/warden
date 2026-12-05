package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.File;
import java.io.IOException;
import java.nio.charset.UnmappableCharacterException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.LockSupport;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class TestProcessesTest {

  private static final String UNREACHABLE = "/nonexistent-warden-test-processes-probe/";
  private static final int CONCURRENT_STARTERS = 12;
  private static final Duration RECORDING_WAIT = Duration.ofSeconds(3);
  private static final Duration REAP_WAIT = Duration.ofSeconds(5);
  private static final Duration OLDER_THAN_THE_CASE = Duration.ofSeconds(2);
  private static final boolean MAC = System.getProperty("os.name")
      .startsWith("Mac");
  private static final int WRAPPER_ARGUMENT_BYTES = 1898;
  private static final String ENVIRONMENT_FROM_FORMATS =
      """
      count=$1; shift
      rest=$(($# - count))
      i=0
      while [ $i -lt $count ]; do value=$(printf "$1"); shift; set -- "$@" "$value"; i=$((i + 1)); done
      i=0
      while [ $i -lt $rest ]; do value=$1; shift; set -- "$@" "$value"; i=$((i + 1)); done
      exec /usr/bin/env -i "$@"
      """;
  private static final int POINTER_BYTES = 8;

  private final long startsBeforeTheCase = TestProcesses.startCount();

  @AfterEach
  void killEveryProcessTheCaseStarted() {
    TestProcesses.startedSince(startsBeforeTheCase)
        .forEach(TestProcesses::killProcessGroup);
  }

  static Stream<Arguments> commandsNamingKernelTools() {
    return Stream.of("sandbox-exec", "bwrap", "aa-exec", "sudo", "apparmor_parser")
        .flatMap(tool -> Stream.of(
            Arguments.of(tool, List.of(tool)),
            Arguments.of(tool, List.of("/usr/bin/" + tool, "-f", "secret-profile.sb")),
            Arguments.of(tool, List.of("/usr/bin/script", "-q", "/dev/null", "/opt/tools/" + tool, "/bin/true")),
            Arguments.of(tool, List.of("/usr/bin/env", "./" + tool)),
            Arguments.of(tool, List.of("/USR/BIN/" + tool.toUpperCase(Locale.ROOT), "-f", "secret-profile.sb")),
            Arguments.of(tool, List.of("/bin/sh", "-c", "exec " + tool + " -f secret-profile.sb /bin/true"))
        ));
  }

  @ParameterizedTest
  @MethodSource("commandsNamingKernelTools")
  void refusesCommandsWithKernelToolArgumentsOutsideKernelEnvironments(String tool, List<String> command) {
    assertThatThrownBy(() -> TestProcesses.refuseKernelToolsOutsideKernelEnvironment(command, false))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("TestProcesses refuses " + tool + " started from TestProcessesTest."
            + "refusesCommandsWithKernelToolArgumentsOutsideKernelEnvironments:")
        .hasMessageNotContaining("secret-profile.sb")
        .hasMessageNotContaining("/opt/tools")
        .hasMessageNotContaining("/dev/null");
  }

  @ParameterizedTest
  @MethodSource("commandsNamingKernelTools")
  void startsCommandsNamingKernelToolsInKernelEnvironments(String tool, List<String> command) {
    assertThatNoException()
        .isThrownBy(() -> TestProcesses.refuseKernelToolsOutsideKernelEnvironment(command, true));
  }

  @ParameterizedTest
  @ValueSource(strings = {"/bin/sh", "sudoers", "visudo", "pseudo", "bwrap2", "my-sudo", "sandbox-exec.sb",
      "/x/sudo.sh", "cc"})
  void startsCommandsWithNoKernelToolArgument(String argument) {
    List<String> command = List.of("/usr/bin/env", argument);

    assertThatNoException()
        .isThrownBy(() -> TestProcesses.refuseKernelToolsOutsideKernelEnvironment(command, false));
  }

  @Test
  void refusesKernelToolsBeforeAnythingStartsInEveryTaskThatIsNotAnEnforcementGate() {
    List<String> sudo = List.of(UNREACHABLE + "sudo");
    List<String> bwrap = List.of(UNREACHABLE + "bwrap");
    List<String> sandboxExec = List.of(UNREACHABLE + "sandbox-exec");
    File input = new File(UNREACHABLE + "input");
    final long before = TestProcesses.startCount();

    assertThatThrownBy(() -> TestProcesses.run(sudo))
        .isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> TestProcesses.start(bwrap))
        .isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> TestProcesses.start(sandboxExec, input))
        .isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> TestProcesses.start(sudo, Path.of("/"), Map.of()))
        .isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> TestProcesses.startWithoutTheWrapper(bwrap, Path.of("/"), Map.of()))
        .isInstanceOf(IllegalStateException.class);
    assertThat(TestProcesses.startedSince(before))
        .isEmpty();
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void returnsOutputLargerThanThePipeBufferFromCommandWhoseArgumentsItCannotRead() throws IOException {
    Process holder = TestProcesses.start(List.of("/usr/bin/perl", "-e", "sleep 20", "x".repeat(100_000), "x".repeat(100_000)));
    try {
      long started = System.nanoTime();

      SandboxExecResult listed = TestProcesses.run(List.of("/bin/ps", "-ww", "-o", "command=", "-p", Long.toString(holder.pid())));

      assertThat(listed.output())
          .hasSizeGreaterThan(200_000);
      assertThat(Duration.ofNanos(System.nanoTime() - started))
          .isLessThan(Duration.ofSeconds(5));
    } finally {
      holder.destroyForcibly();
    }
  }

  @Test
  void completesCommandThatExitsWithoutReadingItsInput() throws IOException {
    SandboxExecResult result = TestProcesses.run(List.of("/bin/sh", "-c", "exit 3"), "unread input\n");

    assertThat(result)
        .isEqualTo(new SandboxExecResult(3, ""));
  }

  @Test
  void passesInputLargerThanThePipeBufferToTheCommand() throws IOException {
    String input = "x".repeat(1_000_000);

    SandboxExecResult result = TestProcesses.run(List.of("/usr/bin/wc", "-c"), input);

    assertThat(result.output()
        .trim())
        .isEqualTo("1000000");
  }

  @Test
  void returnsOutputLargerThanThePipeBufferWithinTheCommandTimeout() throws IOException {
    SandboxExecResult result = TestProcesses.run(List.of("/bin/sh", "-c", "head -c 1000000 /dev/zero | tr '\\0' x"));

    assertThat(result.exitCode())
        .isZero();
    assertThat(result.output())
        .hasSize(1_000_000);
  }

  @Test
  void killsTheDescendantsOfCommandThatOutlivesTheTimeout(@TempDir Path scratch) throws IOException {
    Path pidFile = scratch.resolve("descendant.pid");
    List<String> command = List.of("/bin/sh", "-c", "/bin/sleep 777 & echo $! > " + pidFile + "; wait");
    try {
      assertThatThrownBy(() -> TestProcesses.run(command))
          .isInstanceOf(AssertionError.class);
      assertThat(survivorOf(pidFile))
          .isEmpty();
    } finally {
      killRecorded(pidFile);
    }
  }

  @Test
  void killsWhatTheCommandLeftInItsGroupOnceItExits(@TempDir Path scratch) throws IOException {
    Path pidFile = scratch.resolve("orphan.pid");
    List<String> command = List.of("/bin/sh", "-c", "/bin/sleep 60 & echo $! > " + pidFile + "; /bin/sleep 1; echo done");
    try {
      long started = System.nanoTime();

      SandboxExecResult result = TestProcesses.run(command);

      assertThat(result)
          .isEqualTo(new SandboxExecResult(0, "done\n"));
      assertThat(Duration.ofNanos(System.nanoTime() - started))
          .isLessThan(Duration.ofSeconds(8));
      assertThat(survivorOf(pidFile))
          .isEmpty();
    } finally {
      killRecorded(pidFile);
    }
  }

  @Test
  void killsDescendantThatLeftTheGroupWhileTheCommandOutlivesTheTimeout(@TempDir Path scratch) throws IOException {
    Path pidFile = scratch.resolve("escaped.pid");
    List<String> command = List.of(
        "/bin/sh",
        "-c",
        "/usr/bin/perl -MPOSIX -e 'POSIX::setsid(); exec q{/bin/sleep}, q{45}' > /dev/null 2>&1 & echo $! > " + pidFile
            + "; /bin/sleep 30"
    );
    try {
      assertThatThrownBy(() -> TestProcesses.run(command))
          .isInstanceOf(AssertionError.class);
      assertThat(survivorOf(pidFile))
          .isEmpty();
    } finally {
      killRecorded(pidFile);
    }
  }

  @Test
  void leavesDescendantThatLeftTheGroupAliveOnceItsParentExited(@TempDir Path scratch) throws IOException {
    Path pidFile = scratch.resolve("orphaned.pid");
    List<String> command = List.of(
        "/bin/sh",
        "-c",
        "(/usr/bin/perl -MPOSIX -e 'POSIX::setsid(); exec q{/bin/sleep}, q{25}' > /dev/null 2>&1 & echo $! > " + pidFile
            + "); /bin/sleep 30"
    );
    try {
      assertThatThrownBy(() -> TestProcesses.run(command))
          .isInstanceOf(AssertionError.class);
      Optional<ProcessHandle> orphaned = ProcessHandle.of(Long.parseLong(Files.readString(pidFile)
              .trim()))
          .filter(ProcessHandle::isAlive);
      orphaned.ifPresent(ProcessHandle::destroyForcibly);

      assertThat(orphaned)
          .isPresent();
    } finally {
      killRecorded(pidFile);
    }
  }

  @Test
  void failsWithinTheCommandTimeoutWhenTheCommandNeverExits() {
    long started = System.nanoTime();

    assertThatThrownBy(() -> TestProcesses.run(List.of("/bin/sleep", "30")))
        .isInstanceOf(AssertionError.class);
    assertThat(Duration.ofNanos(System.nanoTime() - started))
        .isLessThan(Duration.ofSeconds(14));
  }

  @Test
  void boundsTheOutputReadByTheDeadlineSetWhenTheCommandStarted(@TempDir Path scratch) throws IOException {
    Path pidFile = scratch.resolve("escaped.pid");
    List<String> command = List.of(
        "/bin/sh",
        "-c",
        "(/usr/bin/perl -MPOSIX -e 'POSIX::setsid(); exec q{/bin/sleep}, q{40}' & echo $! > " + pidFile + "); /bin/sleep 6"
    );
    try {
      long started = System.nanoTime();

      assertThatThrownBy(() -> TestProcesses.run(command))
          .isInstanceOf(AssertionError.class);
      final Duration taken = Duration.ofNanos(System.nanoTime() - started);
      Optional<ProcessHandle> escaped = ProcessHandle.of(Long.parseLong(Files.readString(pidFile)
              .trim()))
          .filter(ProcessHandle::isAlive);
      escaped.ifPresent(ProcessHandle::destroyForcibly);

      assertThat(taken)
          .isLessThan(Duration.ofSeconds(14));
      assertThat(escaped)
          .isPresent();
    } finally {
      killRecorded(pidFile);
    }
  }

  @Test
  void reportsMissingExecutableAsIoExceptionWithItsErrno(@TempDir Path scratch) {
    List<String> command = List.of(scratch.resolve("missing")
        .toString());

    assertThatThrownBy(() -> TestProcesses.run(command))
        .isInstanceOf(IOException.class)
        .hasMessageContaining("error: 2");
  }

  @Test
  void reportsAnExecutableWhoseInterpreterIsMissingAsIoExceptionWithItsErrno(@TempDir Path scratch) throws IOException {
    Path script = Files.writeString(scratch.resolve("orphaned-interpreter"), "#!/nonexistent/interpreter\n");
    Files.setPosixFilePermissions(script, PosixFilePermissions.fromString("rwxr-xr-x"));

    assertThatThrownBy(() -> TestProcesses.run(List.of(script.toString())))
        .isInstanceOf(IOException.class)
        .hasMessageContaining("error: 2");
  }

  @Test
  void reportsDirectoryAsIoExceptionWithItsErrno(@TempDir Path scratch) {
    List<String> command = List.of(scratch.toString());

    assertThatThrownBy(() -> TestProcesses.run(command))
        .isInstanceOf(IOException.class)
        .hasMessageContaining("error: 13");
  }

  @Test
  void refusesAnEmptyCommandAsProcessBuilderDoes() {
    List<String> command = List.of();

    assertThatThrownBy(() -> TestProcesses.run(command))
        .isInstanceOf(IndexOutOfBoundsException.class);
  }

  @Test
  void resolvesBareExecutableOnTheTestsPathNotTheCommandsPath(@TempDir Path scratch) throws IOException {
    List<String> command = List.of("sh", "-c", "echo found");
    Process process = TestProcesses.start(command, scratch, Map.of("PATH", "/nonexistent"));

    SandboxExecResult result = TestProcesses.completed(process, Duration.ofSeconds(10), command);

    assertThat(result)
        .isEqualTo(new SandboxExecResult(0, "found\n"));
  }

  @Test
  void passesPerlVariablesToTheCommandWithoutApplyingThemToTheWrapper(@TempDir Path scratch) throws IOException {
    List<String> command = List.of("/usr/bin/env");
    Process process = TestProcesses.start(command, scratch, Map.of("PERL5OPT", "-MNo::Such::Module"));

    SandboxExecResult result = TestProcesses.completed(process, Duration.ofSeconds(10), command);

    assertThat(result.exitCode())
        .isZero();
    assertThat(result.output())
        .contains("PERL5OPT=-MNo::Such::Module\n")
        .doesNotContain("WARDEN_TEST_")
        .doesNotContain("PERL_BADLANG");
  }

  @Test
  void needsPerlForTheProcessGroupWrapper() {
    assertThat(Path.of("/usr/bin/perl"))
        .isExecutable();
  }

  @Test
  void reportsAnUnexecutableCommandAsIoExceptionUnderConcurrentStarts(@TempDir Path scratch) throws IOException {
    Path plain = Files.writeString(scratch.resolve("plain.txt"), "not a program\n");
    List<String> command = List.of(plain.toString());

    List<Integer> returned;
    try (ExecutorService starters = Executors.newFixedThreadPool(CONCURRENT_STARTERS)) {
      List<CompletableFuture<List<Integer>>> rounds = IntStream.range(0, CONCURRENT_STARTERS)
          .mapToObj(_ -> CompletableFuture.supplyAsync(() -> exitCodesReturnedFor(command, 150), starters))
          .toList();
      returned = rounds.stream()
          .flatMap(round -> round.join()
              .stream())
          .toList();
    }

    assertThat(returned)
        .isEmpty();
  }

  @Test
  void returnsOnlyTheCommandsOutputWhenItsLocaleIsNotInstalled(@TempDir Path scratch) throws IOException {
    List<String> command = List.of("/bin/echo", "only-this");
    Process process = TestProcesses.start(command, scratch, Map.of("LC_ALL", "xx_XX.UTF-8"));

    SandboxExecResult result = TestProcesses.completed(process, Duration.ofSeconds(10), command);

    assertThat(result)
        .isEqualTo(new SandboxExecResult(0, "only-this\n"));
  }

  @Test
  void passesPerlVariablesBeyondPerl5ToTheCommand(@TempDir Path scratch) throws IOException {
    List<String> command = List.of("/usr/bin/env");
    Process process = TestProcesses.start(command, scratch, Map.of("PERL_BADLANG", "caller"));

    SandboxExecResult result = TestProcesses.completed(process, Duration.ofSeconds(10), command);

    assertThat(result.output())
        .contains("PERL_BADLANG=caller\n");
  }

  @Test
  void startReturnsWhileTheCommandIsStillRunning(@TempDir Path scratch) throws IOException {
    List<String> command = List.of("/bin/sleep", "2");
    Process process = TestProcesses.start(command, scratch, Map.of());

    boolean running = process.isAlive();
    SandboxExecResult result = TestProcesses.completed(process, Duration.ofSeconds(10), command);

    assertThat(running)
        .isTrue();
    assertThat(result)
        .isEqualTo(new SandboxExecResult(0, ""));
  }

  @Test
  void startReturnsWhileTheCommandWaitsOnFileTheTestCreatesAfterwards(@TempDir Path scratch) throws IOException {
    Path signal = scratch.resolve("signal");
    List<String> command = List.of(
        "/bin/sh",
        "-c",
        "head -c 200000 /dev/zero | tr '\\0' x; i=0; while [ ! -e " + signal + " ] && [ $i -lt 200 ]; do /bin/sleep 0.05;"
            + " i=$((i + 1)); done; [ -e " + signal + " ] && echo seen"
    );
    Process process = TestProcesses.start(command, scratch, Map.of());

    boolean waiting = process.isAlive();
    Files.writeString(signal, "");
    SandboxExecResult result = TestProcesses.completed(process, Duration.ofSeconds(10), command);

    assertThat(waiting)
        .isTrue();
    assertThat(result)
        .isEqualTo(new SandboxExecResult(0, "x".repeat(200_000) + "seen\n"));
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void startReturnsWhileSetUserIdCommandIsStillRunning(@TempDir Path scratch) throws IOException {
    Path top = Path.of("/usr/bin/top");
    List<String> command = List.of(top.toString(), "-l", "5", "-s", "1", "-n", "1");
    Process process = TestProcesses.start(command, scratch, Map.of());

    boolean running = process.isAlive();
    SandboxExecResult result = TestProcesses.completed(process, Duration.ofSeconds(20), command);

    assertThat((int) Files.getAttribute(top, "unix:mode") & 04000)
        .isNotZero();
    assertThat(running)
        .isTrue();
    assertThat(result.exitCode())
        .isZero();
  }

  @Test
  void runMergesTheCommandsStandardErrorIntoItsOutput() throws IOException {
    SandboxExecResult result = TestProcesses.run(List.of("/bin/sh", "-c", "echo out; echo err 1>&2"));

    assertThat(result)
        .isEqualTo(new SandboxExecResult(0, "out\nerr\n"));
  }

  @Test
  void startMergesTheCommandsStandardErrorIntoItsOutput(@TempDir Path scratch) throws IOException {
    List<String> command = List.of("/bin/sh", "-c", "echo out; echo err 1>&2");
    Process process = TestProcesses.start(command, scratch, Map.of());

    SandboxExecResult result = TestProcesses.completed(process, Duration.ofSeconds(10), command);

    assertThat(result)
        .isEqualTo(new SandboxExecResult(0, "out\nerr\n"));
  }

  @Test
  void killsWhatLeftTheCommandsTreeButStayedInItsGroupWhenTheCommandOutlivesItsLimit(@TempDir Path scratch)
      throws IOException {
    Path pidFile = scratch.resolve("orphan.pid");
    List<String> command = List.of("/bin/sh", "-c", "(/bin/sleep 777 & echo $! > " + pidFile + "); /bin/sleep 30");
    Process process = TestProcesses.start(command, scratch, Map.of());
    try {
      assertThatThrownBy(() -> TestProcesses.completed(process, Duration.ofSeconds(2), command))
          .isInstanceOf(AssertionError.class);
      assertThat(survivorOf(pidFile))
          .isEmpty();
    } finally {
      killRecorded(pidFile);
    }
  }

  @Test
  void killsWhatTheCommandLeftInItsGroupEvenWhenItIgnoresTermination(@TempDir Path scratch) throws IOException {
    Path pidFile = scratch.resolve("ignoring.pid");
    List<String> command = List.of(
        "/bin/sh",
        "-c",
        "(trap '' TERM; exec /bin/sleep 60) & echo $! > " + pidFile + "; /bin/sleep 1; echo done"
    );
    try {
      SandboxExecResult result = TestProcesses.run(command);

      assertThat(result)
          .isEqualTo(new SandboxExecResult(0, "done\n"));
      assertThat(survivorOf(pidFile))
          .isEmpty();
    } finally {
      killRecorded(pidFile);
    }
  }

  @Test
  void awaitExitKillsTheCommandThatOutlivesItsLimit(@TempDir Path scratch) throws Exception {
    List<String> command = List.of("/bin/sleep", "30");
    Process process = TestProcesses.start(command, scratch, Map.of());

    assertThatThrownBy(() -> TestProcesses.awaitExit(process, Duration.ofSeconds(1), command))
        .isInstanceOf(AssertionError.class);
    assertThat(process.waitFor(10, TimeUnit.SECONDS))
        .isTrue();
  }

  @Test
  void completedFailsOnceItsOwnLimitPasses(@TempDir Path scratch) throws IOException {
    List<String> command = List.of("/bin/sh", "-c", "/bin/sleep 3; echo late");
    Process process = TestProcesses.start(command, scratch, Map.of());

    assertThatThrownBy(() -> TestProcesses.completed(process, Duration.ofSeconds(1), command))
        .isInstanceOf(AssertionError.class);
  }

  @Test
  void runRemovesTheFileItHandedTheCommandAsInput() throws IOException {
    String marker = "warden-test-input-marker-" + UUID.randomUUID();

    SandboxExecResult result = TestProcesses.run(List.of("/bin/cat"), marker);

    assertThat(result)
        .isEqualTo(new SandboxExecResult(0, marker));
    try (Stream<Path> temporary = Files.list(Path.of(System.getProperty("java.io.tmpdir")))) {
      assertThat(temporary.filter(entry -> String.valueOf(entry.getFileName())
              .startsWith("warden-test-input-"))
          .filter(entry -> holds(entry, marker)))
          .isEmpty();
    }
  }

  @Test
  void runRefusesInputHoldingLoneSurrogateAndLeavesNoInputFile() throws IOException {
    Set<String> before = inputFilesInTheTemporaryDirectory();

    Throwable refused = catchThrowable(() -> TestProcesses.run(List.of("/bin/cat"), "before-" + (char) 0xD800 + "-after"));

    assertThat(refused)
        .isInstanceOf(UnmappableCharacterException.class);
    assertThat(inputFilesInTheTemporaryDirectory())
        .isEqualTo(before);
  }

  @Test
  void runHandsTheCommandItsInputAsFileOnlyItsOwnerCanReadOrWrite() throws IOException {
    SandboxExecResult result = TestProcesses.run(List.of("/usr/bin/perl", "-e", "printf qq(%o\\n), (stat STDIN)[2] & 0777"), "input");

    assertThat(result)
        .isEqualTo(new SandboxExecResult(0, "600\n"));
  }

  @Test
  void runHandsTheCommandItsInputAsRegularFile() throws IOException {
    SandboxExecResult result = TestProcesses.run(List.of("/bin/sh", "-c",
        "if [ -p /dev/stdin ]; then echo pipe; elif [ -f /dev/stdin ]; then echo file; else echo other; fi"), "input");

    assertThat(result)
        .isEqualTo(new SandboxExecResult(0, "file\n"));
  }

  @Test
  void startedProcessHasItsErrorStreamClosed(@TempDir Path scratch) throws Exception {
    List<String> command = List.of("/bin/echo", "x");
    Process process = TestProcesses.start(command, scratch, Map.of());
    TestProcesses.completed(process, Duration.ofSeconds(10), command);

    Throwable read = catchThrowable(() -> process.getErrorStream()
        .read());

    assertThat(read)
        .isInstanceOf(IOException.class)
        .hasMessage("Stream closed");
  }

  private static Set<String> inputFilesInTheTemporaryDirectory() throws IOException {
    try (Stream<Path> temporary = Files.list(Path.of(System.getProperty("java.io.tmpdir")))) {
      return temporary.map(entry -> String.valueOf(entry.getFileName()))
          .filter(name -> name.startsWith("warden-test-input-"))
          .collect(Collectors.toSet());
    }
  }

  @Test
  void afterEachSparesWhatProcessFromBeforeTheCaseStartsDuringIt(@TempDir Path scratch) throws IOException {
    List<String> command = List.of("/bin/sh", "-c", "/bin/sleep 1; /bin/sleep 30; :");
    Process before = TestProcesses.startWithoutTheWrapper(command, scratch, Map.of());
    TestProcessesTest laterCase = new TestProcessesTest();
    ServiceRoutes.sleep(Duration.ofSeconds(2));
    List<ProcessHandle> startedDuringTheCase = before.children()
        .toList();

    laterCase.killEveryProcessTheCaseStarted();

    assertThat(startedDuringTheCase)
        .isNotEmpty()
        .allSatisfy(child -> assertThat(child.isAlive())
            .isTrue());
  }

  @Test
  void afterEachKillsTheGroupAndDescendantsOfWhatTheCaseStarted(@TempDir Path scratch) throws IOException {
    Path pidFile = scratch.resolve("left-the-tree.pid");
    TestProcessesTest laterCase = new TestProcessesTest();
    List<String> command = List.of("/bin/sh", "-c", "(/bin/sleep 30 & echo $! > " + pidFile + "); /bin/sleep 30");
    Process started = TestProcesses.start(command, scratch, Map.of());
    Process plain = TestProcesses.startWithoutTheWrapper(List.of("/bin/sleep", "30"), scratch, Map.of());
    try {
      ServiceRoutes.sleep(Duration.ofSeconds(1));

      laterCase.killEveryProcessTheCaseStarted();

      assertThat(survivorOf(pidFile))
          .isEmpty();
      assertThat(Stream.of(started, plain)
          .map(Process::toHandle)
          .filter(TestProcessesTest::outlivesTheReapWait))
          .isEmpty();
    } finally {
      killRecorded(pidFile);
    }
  }

  @Test
  void killRecordedSparesProcessThatDidNotWriteThePidFile(@TempDir Path scratch) throws IOException {
    Process holder = TestProcesses.startWithoutTheWrapper(List.of("/bin/sleep", "30"), scratch, Map.of());
    ServiceRoutes.sleep(OLDER_THAN_THE_CASE);
    TestProcessesTest laterCase = new TestProcessesTest();
    Path pidFile = Files.writeString(scratch.resolve("recorded.pid"), holder.pid() + "\n");

    laterCase.killRecorded(pidFile);

    assertThat(Optional.of(holder.toHandle())
        .filter(TestProcessesTest::outlivesTheReapWait))
        .isPresent();
  }

  @Test
  void killRecordedKillsTheOrphanTheCaseLeftOutsideTheTestJvmsTree(@TempDir Path scratch) throws IOException {
    Path pidFile = scratch.resolve("orphan.pid");
    TestProcessesTest laterCase = new TestProcessesTest();
    List<String> command = List.of("/bin/sh", "-c",
        "/usr/bin/perl -MPOSIX -e 'POSIX::setsid(); exec q{/bin/sleep}, q{30}' > /dev/null 2>&1 & echo $! > " + pidFile
            + "; /bin/sleep 1");
    TestProcesses.run(command);

    laterCase.killRecorded(pidFile);

    assertThat(survivorOf(pidFile))
        .isEmpty();
  }

  @Test
  void killRecordedSparesOlderProcessThatLeftTheTestJvmsTree(@TempDir Path scratch) throws IOException {
    Path pidFile = scratch.resolve("older.pid");
    List<String> command = List.of("/bin/sh", "-c",
        "/usr/bin/perl -MPOSIX -e 'POSIX::setsid(); exec q{/bin/sleep}, q{30}' > /dev/null 2>&1 & echo $! > " + pidFile
            + "; /bin/sleep 1");
    TestProcesses.run(command);
    ProcessHandle older = ProcessHandle.of(Long.parseLong(Files.readString(pidFile)
            .trim()))
        .orElseThrow();
    ServiceRoutes.sleep(OLDER_THAN_THE_CASE);
    TestProcessesTest laterCase = new TestProcessesTest();
    try {
      laterCase.killRecorded(pidFile);

      assertThat(Optional.of(older)
          .filter(TestProcessesTest::outlivesTheReapWait))
          .isPresent();
    } finally {
      older.destroyForcibly();
    }
  }

  @Test
  void killRecordedSparesProcessFromBeforeTheCaseStartedDuringIt(@TempDir Path scratch) throws IOException {
    List<String> command = List.of("/bin/sh", "-c", "/bin/sleep 2; /bin/sleep 30; :");
    Process before = TestProcesses.startWithoutTheWrapper(command, scratch, Map.of());
    TestProcessesTest laterCase = new TestProcessesTest();
    ServiceRoutes.sleep(Duration.ofSeconds(3));
    ProcessHandle startedDuringTheCase = before.children()
        .findFirst()
        .orElseThrow();
    Path pidFile = Files.writeString(scratch.resolve("recorded.pid"), startedDuringTheCase.pid() + "\n");

    laterCase.killRecorded(pidFile);

    assertThat(Optional.of(startedDuringTheCase)
        .filter(TestProcessesTest::outlivesTheReapWait))
        .isPresent();
  }

  @Test
  void killRecordedKillsTheOrphanOfTheCasesFirstStartAfterLaterStarts(@TempDir Path scratch) throws IOException {
    Path pidFile = scratch.resolve("orphan.pid");
    TestProcessesTest laterCase = new TestProcessesTest();
    TestProcesses.run(List.of("/bin/sh", "-c",
        "/usr/bin/perl -MPOSIX -e 'POSIX::setsid(); exec q{/bin/sleep}, q{30}' > /dev/null 2>&1 & echo $! > " + pidFile
            + "; /bin/sleep 1"));
    TestProcesses.start(List.of("/bin/sleep", "5"), scratch, Map.of());

    laterCase.killRecorded(pidFile);

    assertThat(survivorOf(pidFile))
        .isEmpty();
  }

  @Test
  void killRecordedKillsTheDescendantsOfTheOrphanTheCaseLeft(@TempDir Path scratch) throws IOException {
    Path pidFile = scratch.resolve("orphan.pid");
    Path childFile = scratch.resolve("child.pid");
    TestProcessesTest laterCase = new TestProcessesTest();
    TestProcesses.run(List.of("/bin/sh", "-c",
        "/usr/bin/perl -MPOSIX -e 'POSIX::setsid(); exec q{/bin/sh}, q{-c}, q{/bin/sleep 30 & echo $! > " + childFile
            + "; wait}' > /dev/null 2>&1 & echo $! > " + pidFile + "; /bin/sleep 1"));

    laterCase.killRecorded(pidFile);

    assertThat(survivorOf(childFile))
        .isEmpty();
  }

  @Test
  void killRecordedKillsTheCasesOwnFirstStartThatThePidFileNames(@TempDir Path scratch) throws IOException {
    Path pidFile = scratch.resolve("self.pid");
    TestProcessesTest laterCase = new TestProcessesTest();
    Process first = TestProcesses.start(List.of("/bin/sh", "-c", "echo $$ > " + pidFile + "; exec /bin/sleep 30"), scratch, Map.of());

    laterCase.killRecorded(pidFile);

    assertThat(Optional.of(first.toHandle())
        .filter(TestProcessesTest::outlivesTheReapWait))
        .isEmpty();
  }

  @Test
  void killRecordedSparesProcessFromBeforeTheCaseStartedAfterTheCasesFirstStart(@TempDir Path scratch) throws IOException {
    List<String> command = List.of("/bin/sh", "-c", "/bin/sleep 2; /bin/sleep 30; :");
    Process before = TestProcesses.startWithoutTheWrapper(command, scratch, Map.of());
    TestProcessesTest laterCase = new TestProcessesTest();
    TestProcesses.start(List.of("/bin/sleep", "5"), scratch, Map.of());
    ServiceRoutes.sleep(Duration.ofSeconds(3));
    ProcessHandle startedDuringTheCase = before.children()
        .findFirst()
        .orElseThrow();
    Path pidFile = Files.writeString(scratch.resolve("recorded.pid"), startedDuringTheCase.pid() + "\n");

    laterCase.killRecorded(pidFile);

    assertThat(Optional.of(startedDuringTheCase)
        .filter(TestProcessesTest::outlivesTheReapWait))
        .isPresent();
  }

  @Test
  void missingProgramWithNulInAnArgumentGetsThePlainStartsText(@TempDir Path scratch) {
    List<String> command = List.of(scratch.resolve("missing")
        .toString(), "a\0b");

    Throwable wrapped = catchThrowable(() -> TestProcesses.start(command, scratch, Map.of()));
    Throwable plain = catchThrowable(() -> TestProcesses.startWithoutTheWrapper(command, scratch, Map.of()));

    assertThat(wrapped)
        .hasMessage(plain.getMessage());
  }

  @ParameterizedTest(name = "older by {0} ms")
  @ValueSource(longs = {326, 1300, 2000})
  void killRecordedSparesOrphanThatStartedBeforeTheCasesFirstStart(long olderBy, @TempDir Path scratch) throws IOException {
    Path pidFile = scratch.resolve("older.pid");
    TestProcesses.run(List.of("/bin/sh", "-c",
        "/usr/bin/perl -MPOSIX -e 'POSIX::setsid(); exec q{/bin/sleep}, q{30}' > /dev/null 2>&1 & echo $! > " + pidFile
            + "; /bin/sleep 0.3"));
    ProcessHandle older = ProcessHandle.of(Long.parseLong(Files.readString(pidFile)
            .trim()))
        .orElseThrow();
    ServiceRoutes.sleep(Duration.ofMillis(olderBy - 300));
    TestProcessesTest laterCase = new TestProcessesTest();
    try {
      TestProcesses.start(List.of("/bin/sleep", "5"), scratch, Map.of());

      laterCase.killRecorded(pidFile);

      assertThat(Optional.of(older)
          .filter(TestProcessesTest::outlivesTheReapWait))
          .isPresent();
    } finally {
      older.destroyForcibly();
      laterCase.killEveryProcessTheCaseStarted();
    }
  }

  @Test
  void killProcessGroupSparesGroupOfProcessThatNowHoldsTheReapedPid(@TempDir Path scratch) throws Exception {
    Process holder = TestProcesses.startWithoutTheWrapper(List.of("/usr/bin/perl", "-e",
        "setpgrp(0, 0); exec q{/bin/sh}, q{-c}, q{/bin/sleep 30 & wait}"), scratch, Map.of());
    List<ProcessHandle> children = List.of();
    try {
      ServiceRoutes.sleep(Duration.ofMillis(300));
      children = holder.children()
          .toList();
      Process reaped = new ReapedProcess(holder.pid());

      TestProcesses.killProcessGroup(reaped);

      assertThat(children)
          .isNotEmpty();
      assertThat(Stream.concat(Stream.of(holder.toHandle()), children.stream())
          .filter(TestProcessesTest::outlivesTheReapWait))
          .hasSize(children.size() + 1);
    } finally {
      children.forEach(ProcessHandle::destroyForcibly);
      holder.destroyForcibly();
    }
  }

  @Test
  void afterEachKillsWhatThePlainStartsWithAndWithoutInputFileStarted() throws IOException {
    TestProcessesTest laterCase = new TestProcessesTest();
    Process piped = TestProcesses.start(List.of("/bin/sleep", "30"));
    Process redirected = TestProcesses.start(List.of("/bin/sleep", "30"), new File("/dev/null"));
    try {
      laterCase.killEveryProcessTheCaseStarted();

      assertThat(Stream.of(piped, redirected)
          .map(Process::toHandle)
          .filter(TestProcessesTest::outlivesTheReapWait))
          .isEmpty();
    } finally {
      piped.destroyForcibly();
      redirected.destroyForcibly();
    }
  }

  @Test
  void afterEachLeavesWhatTheCaseStartedBeforeItsMark(@TempDir Path scratch) throws IOException {
    Process beforeTheMark = TestProcesses.start(List.of("/bin/sleep", "30"), scratch, Map.of());
    TestProcessesTest laterCase = new TestProcessesTest();
    try {
      laterCase.killEveryProcessTheCaseStarted();

      assertThat(Optional.of(beforeTheMark.toHandle())
          .filter(TestProcessesTest::outlivesTheReapWait))
          .isPresent();
    } finally {
      TestProcesses.killProcessGroup(beforeTheMark);
    }
  }

  @Test
  void afterEachLeavesSessionLeaderTheCaseStartedOnceItsParentExited(@TempDir Path scratch) throws IOException {
    Path pidFile = scratch.resolve("leader.pid");
    TestProcessesTest laterCase = new TestProcessesTest();
    TestProcesses.run(List.of("/bin/sh", "-c",
        "/usr/bin/perl -MPOSIX -e 'POSIX::setsid(); exec q{/bin/sleep}, q{30}' > /dev/null 2>&1 & echo $! > " + pidFile
            + "; /bin/sleep 1"));
    ProcessHandle leader = ProcessHandle.of(Long.parseLong(Files.readString(pidFile)
            .trim()))
        .orElseThrow();
    try {
      laterCase.killEveryProcessTheCaseStarted();

      assertThat(Optional.of(leader)
          .filter(TestProcessesTest::outlivesTheReapWait))
          .isPresent();
    } finally {
      leader.destroyForcibly();
    }
  }

  @Test
  void afterEachLeavesChildOfPlainStartOnceThatStartExited(@TempDir Path scratch) throws Exception {
    Path pidFile = scratch.resolve("child.pid");
    TestProcessesTest laterCase = new TestProcessesTest();
    Process parent = TestProcesses.startWithoutTheWrapper(
        List.of("/bin/sh", "-c", "/bin/sleep 30 > /dev/null 2>&1 & echo $! > " + pidFile), scratch, Map.of());
    TestProcesses.awaitExit(parent, Duration.ofSeconds(5), List.of("/bin/sh"));
    ProcessHandle child = ProcessHandle.of(Long.parseLong(Files.readString(pidFile)
            .trim()))
        .orElseThrow();
    try {
      laterCase.killEveryProcessTheCaseStarted();

      assertThat(Optional.of(child)
          .filter(TestProcessesTest::outlivesTheReapWait))
          .isPresent();
    } finally {
      child.destroyForcibly();
    }
  }

  @Test
  void bareScriptFoundThroughAnEmptyPathEntrySeesTheSameDollarZeroAsThePlainStart(@TempDir Path scratch) throws IOException {
    printingItsDollarZero(scratch.resolve("warden-test-dollar-zero"));

    List<String> outcomes = searchedThrough(":/usr/bin:/bin", scratch, "warden-test-dollar-zero");

    assertThat(outcomes)
        .containsExactly("name-0 wrapped=[ran ./warden-test-dollar-zero] plain=[ran ./warden-test-dollar-zero]");
  }

  @Test
  void bareScriptFoundThroughRelativePathEntriesSeesTheSameDollarZeroAsThePlainStart(@TempDir Path scratch)
      throws IOException {
    printingItsDollarZero(Files.createDirectories(scratch.resolve("relative"))
        .resolve("warden-test-dollar-zero"));

    List<String> outcomes = searchedThrough("missing/:./relative//:relative:/usr/bin", scratch, "warden-test-dollar-zero");

    assertThat(outcomes)
        .containsExactly("name-0 wrapped=[ran ./relative//warden-test-dollar-zero] plain=[ran ./relative//warden-test-dollar-zero]");
  }

  @Test
  void bareNameOnlyBehindAnUnsearchableDirectoryOnThePathGetsThePlainStartsErrno(@TempDir Path scratch) throws IOException {
    Path locked = Files.createDirectories(scratch.resolve("locked"));
    printingItsDollarZero(locked.resolve("warden-test-locked-tool"));
    Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("---------"));
    try {
      List<String> outcomes = searchedThrough(locked + ":/usr/bin", scratch, "warden-test-locked-tool");

      assertThat(outcomes)
          .singleElement()
          .satisfies(outcome -> assertThat(wrappedOf(outcome))
              .isEqualTo(plainOf(outcome))
              .startsWith("refused "));
    } finally {
      Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("rwx------"));
    }
  }

  @Test
  void bareNameOverTheNameLimitGetsThePlainStartsErrno(@TempDir Path scratch) throws IOException {
    List<String> outcomes = searchedThrough("/usr/bin", scratch, "n".repeat(300));

    assertThat(outcomes)
        .singleElement()
        .satisfies(outcome -> assertThat(wrappedOf(outcome))
            .isEqualTo(plainOf(outcome))
            .startsWith("refused "));
  }

  @Test
  void startsWithoutWorkingDirectoryRunInTheTestJvmsProcessGroupWhileTheWrappedStartLeadsItsOwn(@TempDir Path scratch)
      throws IOException {
    List<String> command = List.of("/bin/sh", "-c", "/bin/ps -o pgid= -p $$");
    String jvmGroup = TestProcesses.run(List.of("/bin/ps", "-o", "pgid=", "-p", String.valueOf(ProcessHandle.current()
            .pid())))
        .output()
        .strip();
    Process piped = TestProcesses.start(command);
    Process withInput = TestProcesses.start(command, new File("/dev/null"));
    Process wrapped = TestProcesses.start(command, scratch, Map.of());

    List<String> groups = Stream.of(piped, withInput, wrapped)
        .map(process -> TestProcesses.completed(process, Duration.ofSeconds(10), command)
            .output()
            .strip())
        .toList();

    assertThat(groups)
        .containsExactly(jvmGroup, jvmGroup, String.valueOf(wrapped.pid()));
  }

  @Test
  void bareNameIsRefusedAtTheFirstEntryWhoseExecStopsTheSearchAsThePlainStartRefusesIt(@TempDir Path scratch)
      throws IOException {
    Path real = Files.createDirectories(scratch.resolve("real"));
    printingItsDollarZero(real.resolve("warden-test-after-long"));

    List<String> outcomes = searchedThrough(scratch.resolve("d".repeat(300)) + ":" + real, scratch, "warden-test-after-long");

    assertThat(outcomes)
        .singleElement()
        .satisfies(outcome -> assertThat(wrappedOf(outcome))
            .isEqualTo(plainOf(outcome))
            .startsWith("refused "));
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"loop", "regular"})
  void bareNameOnlyBehindEntryThatCannotBeSearchedGetsThePlainStartsErrno(String entry, @TempDir Path scratch)
      throws IOException {
    Path loop = scratch.resolve("loop");
    Files.createSymbolicLink(loop, loop);
    Files.writeString(scratch.resolve("regular"), "x");

    List<String> outcomes = searchedThrough(scratch.resolve(entry)
        .toString(), scratch, "warden-test-nowhere");

    assertThat(outcomes)
        .singleElement()
        .satisfies(outcome -> assertThat(wrappedOf(outcome))
            .isEqualTo(plainOf(outcome))
            .startsWith("refused ")
            .doesNotContain("error: 2 "));
  }

  @Test
  void bareNameWithoutSearchPathIsSearchedOnTheDefaultPathAsThePlainStartDoes(@TempDir Path scratch) throws IOException {
    List<String> outcomes = searchedWithout(scratch, "true");

    assertThat(outcomes)
        .containsExactly("name-0 wrapped=[ran ] plain=[ran ]");
  }

  @Test
  void runHandsTheEnvironmentInTheOrderAnEnvironmentHandingPlainStartHandsIt(@TempDir Path scratch) throws IOException {
    Path probe = ServiceRoutes.compile(scratch, "environment-names", EnvironmentOrderProbe.NAMES_SOURCE);
    List<String> command = new ArrayList<>(List.of("/usr/bin/env", "-i", "PATH=/usr/bin:/bin"));
    IntStream.range(0, 40)
        .mapToObj(index -> "WARDEN_TEST_ORDER_" + Integer.toString(index * 7919, 36) + "=fake-" + index)
        .forEach(command::add);
    command.addAll(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "-cp", System.getProperty("java.class.path"), EnvironmentOrderProbe.class.getName(), probe.toString()));

    List<String> orders = TestProcesses.completed(TestProcesses.start(command, scratch, Map.of()), Duration.ofSeconds(60), command)
        .output()
        .lines()
        .filter(line -> line.startsWith("run=") || line.startsWith("handing="))
        .map(line -> line.substring(line.indexOf('=') + 1))
        .toList();

    assertThat(orders)
        .hasSize(2)
        .allSatisfy(order -> assertThat(order)
            .contains("WARDEN_TEST_ORDER_"));
    assertThat(orders.getFirst())
        .isEqualTo(orders.getLast());
  }

  static Stream<Arguments> pathsThatCannotBeExecuted() {
    return Stream.of(
        Arguments.of("through a regular file", "REGULAR/tool"),
        Arguments.of("inside a directory it cannot search", "LOCKED/tool"),
        Arguments.of("a link that leads to itself", "LOOP"),
        Arguments.of("a component over the name limit", "n".repeat(300)),
        Arguments.of("missing", "missing")
    );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("pathsThatCannotBeExecuted")
  void everyPathThatCannotBeExecutedGetsThePlainStartsErrno(String name, String shape, @TempDir Path scratch)
      throws IOException {
    Path locked = Files.createDirectories(scratch.resolve("locked"));
    printingItsDollarZero(locked.resolve("tool"));
    Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("---------"));
    Path loop = scratch.resolve("loop");
    Files.createSymbolicLink(loop, loop);
    Files.writeString(scratch.resolve("regular"), "x");
    List<String> command = List.of(scratch + "/" + shape.replace("REGULAR", "regular")
        .replace("LOCKED", "locked")
        .replace("LOOP", "loop"));
    try {
      String wrapped = refusalOf(() -> TestProcesses.start(command, scratch, Map.of()));
      String plain = refusalOf(() -> TestProcesses.startWithoutTheWrapper(command, scratch, Map.of()));

      assertThat(wrapped)
          .isEqualTo(plain)
          .contains("Exec failed, error: ");
    } finally {
      Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("rwx------"));
    }
  }

  private static void printingItsDollarZero(Path script) throws IOException {
    Files.writeString(script, "#!/bin/sh\nprintf '%s' \"$0\"\n");
    Files.setPosixFilePermissions(script, PosixFilePermissions.fromString("rwx------"));
  }

  private static List<String> searchedThrough(String searchPath, Path scratch, String... names) throws IOException {
    return probed(List.of("PATH=" + searchPath), scratch, names);
  }

  private static List<String> searchedWithout(Path scratch, String... names) throws IOException {
    return probed(List.of(), scratch, names);
  }

  private static List<String> probed(List<String> searchPath, Path scratch, String... names) throws IOException {
    List<String> command = new ArrayList<>(List.of("/usr/bin/env", "-i"));
    command.addAll(searchPath);
    command.addAll(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "-cp", System.getProperty("java.class.path"), PathSearchProbe.class.getName()));
    command.addAll(List.of(names));
    SandboxExecResult probed = TestProcesses.completed(TestProcesses.start(command, scratch, Map.of()), Duration.ofSeconds(60),
        command);
    return probed.output()
        .replace(scratch.toString(), "<scratch>")
        .lines()
        .filter(line -> line.startsWith("name-"))
        .toList();
  }

  private static String wrappedOf(String outcome) {
    return outcome.replaceFirst("^name-\\d+ wrapped=\\[(.*)\\] plain=\\[.*\\]$", "$1");
  }

  private static String plainOf(String outcome) {
    return outcome.replaceFirst("^name-\\d+ wrapped=\\[.*\\] plain=\\[(.*)\\]$", "$1");
  }

  @Test
  void bareDotIsRefusedWithThePlainStartsText(@TempDir Path scratch) {
    List<String> command = List.of(".");

    String wrapped = refusalOf(() -> TestProcesses.start(command, scratch, Map.of()));
    String plain = refusalOf(() -> TestProcesses.startWithoutTheWrapper(command, scratch, Map.of()));

    assertThat(wrapped)
        .isEqualTo(plain)
        .endsWith("Exec failed, error: 13 (Permission denied) ");
  }

  @Test
  void emptyProgramNameIsRefusedWithThePlainStartsText(@TempDir Path scratch) {
    List<String> command = List.of("");

    String wrapped = refusalOf(() -> TestProcesses.start(command, scratch, Map.of()));
    String plain = refusalOf(() -> TestProcesses.startWithoutTheWrapper(command, scratch, Map.of()));

    assertThat(wrapped)
        .isEqualTo(plain)
        .endsWith("Exec failed, error: 2 (No such file or directory) ");
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"program", "argument"})
  void nulInTheCommandIsRefusedWithThePlainStartsExceptionAndText(String where, @TempDir Path scratch) {
    List<String> command = where.equals("program") ? List.of("/bin/ech\0o", "x") : List.of("/bin/echo", "a\0b");

    Throwable wrapped = catchThrowable(() -> TestProcesses.start(command, scratch, Map.of()));
    Throwable plain = catchThrowable(() -> TestProcesses.startWithoutTheWrapper(command, scratch, Map.of()));

    assertThat(List.of(wrapped.getClass(), wrapped.getMessage()))
        .isEqualTo(List.of(plain.getClass(), plain.getMessage()))
        .containsExactly(IOException.class, "invalid null character in command");
  }

  @Test
  void refusedStartsLeaveNothingInTheStartRecordWhileTheStartThatRunsIsRecorded(@TempDir Path scratch) throws IOException {
    final long before = TestProcesses.startCount();
    List<String> missing = List.of("warden-test-missing-" + UUID.randomUUID());
    assertThatThrownBy(() -> TestProcesses.run(List.of(UNREACHABLE + "absolute")))
        .isInstanceOf(IOException.class);
    assertThatThrownBy(() -> TestProcesses.start(List.of("./relative-" + UUID.randomUUID()), scratch, Map.of()))
        .isInstanceOf(IOException.class);
    assertThatThrownBy(() -> TestProcesses.start(missing, scratch, Map.of()))
        .isInstanceOf(IOException.class);
    List<String> command = List.of("/bin/echo", "recorded");
    Process ran = TestProcesses.start(command, scratch, Map.of());
    TestProcesses.completed(ran, Duration.ofSeconds(10), command);

    List<Process> recorded = TestProcesses.startedSince(before);

    assertThat(recorded)
        .containsExactly(ran);
  }

  @Test
  void startReturnsTheCommandWhenLibmallocWritesAtLaunch(@TempDir Path scratch) throws IOException {
    Path stackLogs = Files.createDirectories(scratch.resolve("stack-logs"));
    List<String> command = List.of("/usr/bin/env");
    Map<String, String> environment = Map.of("MallocStackLogging", "1", "MallocStackLoggingDirectory", stackLogs.toString());
    Process process = TestProcesses.start(command, scratch, environment);

    SandboxExecResult result = TestProcesses.completed(process, Duration.ofSeconds(10), command);

    assertThat(result.exitCode())
        .isZero();
    assertThat(result.output())
        .contains("\nMallocStackLogging=1\n")
        .contains("\nMallocStackLoggingDirectory=" + stackLogs + "\n")
        .doesNotContain("WARDEN_TEST_");
  }

  @Test
  void relativeProgramWhoseNameStartsWithDashRuns(@TempDir Path scratch) throws IOException {
    Path tool = Files.writeString(Files.createDirectories(scratch.resolve("-l"))
        .resolve("tool"), "#!/bin/sh --\necho \"$@\"\n");
    Files.setPosixFilePermissions(tool, PosixFilePermissions.fromString("rwxr-xr-x"));
    List<String> command = List.of("-l/tool", "ran");
    Process process = TestProcesses.start(command, scratch, Map.of());

    SandboxExecResult result = TestProcesses.completed(process, Duration.ofSeconds(10), command);

    assertThat(result)
        .isEqualTo(new SandboxExecResult(0, "ran\n"));
  }

  @Test
  void startOnAnInterruptedThreadReturnsTheCommandAndKeepsTheInterrupt(@TempDir Path scratch) throws IOException {
    List<String> command = List.of("/bin/echo", "started");
    Process process;
    boolean interrupted;
    Thread.currentThread()
        .interrupt();
    try {
      process = TestProcesses.start(command, scratch, Map.of());
    } finally {
      interrupted = Thread.interrupted();
    }

    SandboxExecResult result = TestProcesses.completed(process, Duration.ofSeconds(10), command);

    assertThat(interrupted)
        .isTrue();
    assertThat(result)
        .isEqualTo(new SandboxExecResult(0, "started\n"));
  }

  @Test
  void runOnAnInterruptedThreadFailsItsWaitAndKeepsTheInterrupt() {
    List<String> command = List.of("/bin/sleep", "5");
    Throwable failed;
    boolean interrupted;
    Thread.currentThread()
        .interrupt();
    try {
      failed = catchThrowable(() -> TestProcesses.run(command));
    } finally {
      interrupted = Thread.interrupted();
    }

    assertThat(interrupted)
        .isTrue();
    assertThat(failed)
        .isInstanceOf(AssertionError.class)
        .hasMessageContaining("\"/bin/sleep\", \"5\"");
  }

  @Test
  void startFailureNamesTheCommandNotTheWrapper(@TempDir Path scratch) {
    Path absent = scratch.resolve("absent");
    List<String> command = List.of("/bin/echo", "unreached");

    assertThatThrownBy(() -> TestProcesses.start(command, absent, Map.of()))
        .isInstanceOf(IOException.class)
        .hasMessageStartingWith("Cannot run program \"/bin/echo\" (in directory \"" + absent + "\"): ")
        .hasMessageNotContaining("/usr/bin/perl")
        .satisfies(refused -> assertThat(refused.getMessage())
            .isEqualTo(refused.getCause()
                .getMessage()
                .replace("\"/usr/bin/perl\"", "\"/bin/echo\"")))
        .cause()
        .isInstanceOf(IOException.class)
        .hasMessageStartingWith("Cannot run program \"/usr/bin/perl\"");
  }

  @Test
  void runsArgumentsUpToThePlainLimitAndRefusesOneByteMoreNamingTheCommand(@TempDir Path scratch) throws IOException {
    Map<String, String> environment = Map.of("WARDEN_TEST_PADDING", "x".repeat(2048));
    int largest = largestArgumentsPlainStartAccepts(scratch, environment);
    List<String> atTheLimit = trueWithArguments(largest);

    assertThat(TestProcesses.completed(TestProcesses.start(atTheLimit, scratch, environment), Duration.ofSeconds(10), atTheLimit))
        .isEqualTo(new SandboxExecResult(0, ""));
    assertThatThrownBy(() -> TestProcesses.start(trueWithArguments(largest + 1), scratch, environment))
        .isInstanceOf(IOException.class)
        .hasMessageStartingWith("Cannot run program \"/usr/bin/true\" (in directory \"" + scratch + "\"): Exec failed, error: 7 ")
        .hasMessageNotContaining("/usr/bin/perl");
  }

  static Stream<Arguments> variablesSystemLibrariesReadAtLaunch() {
    return Stream.of(
        Arguments.of(Map.of("OBJC_HELP", "1")),
        Arguments.of(Map.of("OBJC_PRINT_IMAGES", "YES")),
        Arguments.of(Map.of("MallocStackLogging", "1")),
        Arguments.of(Map.of("LD_DEBUG", "all"))
    );
  }

  @ParameterizedTest
  @MethodSource("variablesSystemLibrariesReadAtLaunch")
  void variableSystemLibraryReadsAtLaunchReachesTheCommandAndAddsNothingToItsOutput(
      Map<String, String> variable,
      @TempDir Path scratch
  ) throws IOException {
    Map<String, String> environment = new HashMap<>(variable);
    environment.put("MallocStackLoggingDirectory", Files.createDirectories(scratch.resolve("stack-logs"))
        .toString());
    List<String> command = List.of("/bin/sh", "-c", "printf 'value=%s\\n' \"$" + variable.keySet()
        .iterator()
        .next() + "\"");

    SandboxExecResult wrapped = TestProcesses.completed(TestProcesses.start(command, scratch, environment), Duration.ofSeconds(10),
        command);
    SandboxExecResult plain = TestProcesses.completed(TestProcesses.startWithoutTheWrapper(command, scratch, environment),
        Duration.ofSeconds(10), command);

    assertThat(wrapped.output())
        .contains("value=" + variable.values()
            .iterator()
            .next() + "\n");
    assertThat(withoutNumbers(wrapped))
        .isEqualTo(withoutNumbers(plain));
  }

  @Test
  void passesValueHoldingNewlineEqualsSignAndBytesOutsideAsciiAsPlainStartDoes(@TempDir Path scratch) throws IOException {
    Map<String, String> environment = Map.of("WARDEN_TEST_VALUE", "first line\nsecond=line=éü " + Character.toString(0xD800) + " "
        + Character.toString(0x1F600) + " end");
    List<String> command = List.of("/bin/sh", "-c", "printf %s \"$WARDEN_TEST_VALUE\" | /usr/bin/od -An -tx1");

    SandboxExecResult wrapped = TestProcesses.completed(TestProcesses.start(command, scratch, environment), Duration.ofSeconds(10),
        command);
    SandboxExecResult plain = TestProcesses.completed(TestProcesses.startWithoutTheWrapper(command, scratch, environment),
        Duration.ofSeconds(10), command);

    assertThat(wrapped)
        .isEqualTo(plain);
    assertThat(plain.output()
        .strip()
        .split("\\s+"))
        .contains("0a", "3d", "c3", "a9", "3f", "f0");
  }

  @Test
  void startWritesNothingUnderTheTemporaryDirectoryWhileStartsRunAndGetKilled(@TempDir Path scratch) throws Exception {
    String marker = "warden-test-start-" + UUID.randomUUID();
    Map<String, String> environment = Map.of("WARDEN_TEST_MARK", marker, "WARDEN_TEST_FILL", "f".repeat(100_000));
    List<String> written;
    try (TemporaryEntries watched = TemporaryEntries.watchingFor(marker); PerlKiller _ = PerlKiller.of(marker)) {
      try (ExecutorService starters = Executors.newFixedThreadPool(CONCURRENT_STARTERS)) {
        List<CompletableFuture<Void>> rounds = IntStream.range(0, CONCURRENT_STARTERS)
            .mapToObj(_ -> CompletableFuture.runAsync(() -> startedRepeatedly(marker, scratch, environment, 15), starters))
            .toList();
        rounds.forEach(CompletableFuture::join);
      }
      written = watched.seen();
    }

    assertThat(written)
        .isEmpty();
  }

  @Test
  void runHandsItsInputFileOnlyTheInput() throws Exception {
    String inheritedValue = System.getenv("PATH");
    List<String> carrying;
    try (TemporaryEntries watched = TemporaryEntries.watchingFor(inheritedValue)) {
      for (int attempt = 0; attempt < 20; attempt++) {
        TestProcesses.run(List.of("/bin/cat"), "only-the-input");
      }
      carrying = watched.seen();
    }

    assertThat(carrying)
        .isEmpty();
  }

  static Stream<Arguments> environmentsPlainStartHandsOver() {
    Map<String, String> many = new HashMap<>();
    IntStream.range(0, 3000)
        .forEach(index -> many.put("WARDEN_TEST_MANY_" + index, "value-" + index));
    return Stream.of(
        Arguments.of("empty value", Map.of("WARDEN_TEST_EMPTY", "")),
        Arguments.of("equals sign and newline", Map.of("WARDEN_TEST_SPLIT", "a=b\nc=d\n")),
        Arguments.of("key outside ASCII", Map.of("WARDEN_TEST_KLUCZ_ŻÓŁW", "wartość")),
        Arguments.of("perl variables", Map.of("PERL5OPT", "-MNo::Such::Module", "PERL5LIB", "/nonexistent", "PERLIO", ":bogus")),
        Arguments.of("objc variable", Map.of("OBJC_DISABLE_INITIALIZE_FORK_SAFETY", "YES")),
        Arguments.of("locale", Map.of("LC_ALL", "xx_XX.UTF-8", "LANG", "xx_XX.UTF-8")),
        Arguments.of("200 KB value", Map.of("WARDEN_TEST_LARGE", "v".repeat(200_000))),
        Arguments.of("3000 variables", many),
        Arguments.of("empty key", Map.of("", "empty-key"))
    );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("environmentsPlainStartHandsOver")
  void handsTheCommandExactlyTheEnvironmentPlainStartHandsIt(String name, Map<String, String> environment, @TempDir Path scratch)
      throws IOException {
    List<String> command = List.of("/usr/bin/env", "-0");

    List<String> wrapped = handedOver(() -> TestProcesses.start(command, scratch, environment), command);
    List<String> plain = handedOver(() -> TestProcesses.startWithoutTheWrapper(command, scratch, environment), command);

    assertThat(wrapped)
        .isEqualTo(plain)
        .isNotEmpty();
  }

  private static List<String> handedOver(Callable<Process> start, List<String> command) {
    try {
      SandboxExecResult result = TestProcesses.completed(start.call(), Duration.ofSeconds(20), command);
      List<String> outcome = new ArrayList<>(entriesOf(result));
      outcome.add("exit=" + result.exitCode());
      return outcome;
    } catch (IOException refused) {
      return List.of("refused: " + refused.getMessage());
    } catch (Exception unexpected) {
      throw new IllegalStateException(unexpected);
    }
  }

  @Test
  void runsEnvironmentUpToThePlainLimitAndRefusesOneByteMoreNamingTheCommand(@TempDir Path scratch) throws IOException {
    List<String> command = List.of("/usr/bin/true");
    int largest = largestEnvironmentPlainStartAccepts(scratch);

    assertThat(TestProcesses.completed(TestProcesses.start(command, scratch, filledTo(largest)), Duration.ofSeconds(10), command))
        .isEqualTo(new SandboxExecResult(0, ""));
    assertThatThrownBy(() -> TestProcesses.start(command, scratch, filledTo(largest + 1)))
        .isInstanceOf(IOException.class)
        .hasMessageStartingWith("Cannot run program \"/usr/bin/true\" (in directory \"" + scratch + "\"): Exec failed, error: 7 ");
  }

  static Stream<Arguments> commandsThatCannotBeExecuted() {
    return Stream.of(
        Arguments.of("missing absolute path", "MISSING"),
        Arguments.of("missing relative path", "./missing"),
        Arguments.of("missing bare name", "warden-test-no-such-program"),
        Arguments.of("directory", "SCRATCH"),
        Arguments.of("plain file", "PLAIN"),
        Arguments.of("missing interpreter", "ORPHAN")
    );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("commandsThatCannotBeExecuted")
  void errnoTextInDirectoryEqualsThePlainStarts(String name, String program, @TempDir Path scratch) throws IOException {
    List<String> command = List.of(unexecutable(program, scratch));

    String wrapped = refusalOf(() -> TestProcesses.start(command, scratch, Map.of()));
    String plain = refusalOf(() -> TestProcesses.startWithoutTheWrapper(command, scratch, Map.of()));

    assertThat(wrapped)
        .isEqualTo(plain)
        .contains("(in directory \"" + scratch + "\"): Exec failed, error: ")
        .endsWith(") ");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("commandsThatCannotBeExecuted")
  void errnoTextWithoutDirectoryEqualsThePlainStarts(String name, String program, @TempDir Path scratch) throws IOException {
    List<String> command = List.of(unexecutable(program, scratch));
    assumeRelativeNameResolvesNowhere(program);

    String wrapped = refusalOf(() -> TestProcesses.run(command));
    String plain = refusalOf(() -> TestProcesses.start(command));

    assertThat(wrapped)
        .isEqualTo(plain)
        .doesNotContain("(in directory")
        .endsWith(") ");
  }

  @Test
  void startWhosePerlIsKilledBeforeItsExecRefusesNamingTheMissingReport(@TempDir Path scratch) throws Exception {
    String marker = "warden-test-killed-" + UUID.randomUUID();
    Map<String, String> environment = Map.of("WARDEN_TEST_MARK", marker, "WARDEN_TEST_FILL", "k".repeat(900_000));
    List<String> refusals = new ArrayList<>();
    List<String> written;
    try (TemporaryEntries watched = TemporaryEntries.watchingFor(marker); PerlKiller killer = PerlKiller.of(marker)) {
      for (int attempt = 0; attempt < 10 && refusals.isEmpty(); attempt++) {
        refusals.addAll(refusalsOf(List.of("/usr/bin/true", marker), scratch, environment));
      }
      written = watched.seen();
      assertThat(killer.killed())
          .isPositive();
    }

    assertThat(refusals)
        .isNotEmpty()
        .allSatisfy(refusal -> assertThat(refusal)
            .matches("Cannot run program \"/usr/bin/true\" \\(in directory \"[^\"]*\"\\): the process group wrapper (ended before it"
                + " reported the exec, so no errno came back|could not read the environment: .*)"));
    assertThat(written)
        .isEmpty();
  }

  @Test
  @Timeout(value = 90, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void perlStoppedBeforeItsExecIsKilledAndTheStartRefusedWithinTheBound(@TempDir Path scratch) throws Exception {
    String marker = "warden-test-stopped-" + UUID.randomUUID();
    Map<String, String> environment = Map.of("WARDEN_TEST_MARK", marker, "WARDEN_TEST_FILL", "s".repeat(20_000_000));
    Optional<String> refusal = Optional.empty();
    Duration took = Duration.ZERO;
    List<Long> stoppedAndAlive;
    List<String> written;
    try (TemporaryEntries watched = TemporaryEntries.watchingFor(marker); PerlStopper stopper = PerlStopper.of(marker)) {
      for (int attempt = 0; attempt < 10 && refusal.isEmpty(); attempt++) {
        long started = System.nanoTime();
        List<String> refused = refusalsOf(List.of("/usr/bin/true", marker), scratch, environment);
        if (!stopper.stopped()
            .isEmpty()) {
          refusal = refused.stream()
              .findFirst();
          took = Duration.ofNanos(System.nanoTime() - started);
        }
      }
      stoppedAndAlive = stopper.stopped()
          .stream()
          .filter(pid -> ProcessHandle.of(pid)
              .filter(TestProcessesTest::outlivesTheReapWait)
              .isPresent())
          .toList();
      written = watched.seen();
    }

    assertThat(refusal)
        .hasValueSatisfying(message -> assertThat(message)
            .contains("the process group wrapper reported no exec within PT10S"));
    assertThat(took)
        .isBetween(Duration.ofSeconds(9), Duration.ofSeconds(13));
    assertThat(stoppedAndAlive)
        .isEmpty();
    assertThat(written)
        .isEmpty();
  }

  private static Optional<ProcessHandle> survivorOf(Path pidFile) throws IOException {
    return ProcessHandle.of(Long.parseLong(Files.readString(pidFile)
            .trim()))
        .filter(TestProcessesTest::outlivesTheReapWait);
  }

  private static boolean outlivesTheReapWait(ProcessHandle process) {
    try {
      process.onExit()
          .get(REAP_WAIT.toMillis(), TimeUnit.MILLISECONDS);
      return false;
    } catch (TimeoutException _) {
      return true;
    } catch (InterruptedException | ExecutionException unexpected) {
      throw new IllegalStateException(unexpected);
    }
  }

  private void killRecorded(Path pidFile) throws IOException {
    Instant deadline = Instant.now()
        .plus(RECORDING_WAIT);
    String pid = "";
    while (pid.isEmpty() && Instant.now()
        .isBefore(deadline)) {
      pid = Files.exists(pidFile) ? Files.readString(pidFile)
          .trim() : "";
      LockSupport.parkNanos(Duration.ofMillis(50)
          .toNanos());
    }
    if (!pid.isEmpty()) {
      ProcessHandle.of(Long.parseLong(pid))
          .filter(this::startedByTheCase)
          .ifPresent(TestProcessesTest::killTree);
    }
  }

  private boolean startedByTheCase(ProcessHandle process) {
    Set<Long> caseProcesses = TestProcesses.startedSince(startsBeforeTheCase)
        .stream()
        .map(Process::pid)
        .collect(Collectors.toSet());
    Optional<Instant> firstStart = TestProcesses.earliestStartSince(startsBeforeTheCase);
    boolean startedDuringTheCase = process.info()
        .startInstant()
        .filter(started -> firstStart.filter(first -> !started.isBefore(first))
            .isPresent())
        .isPresent();
    return startedDuringTheCase && (outsideTheTestJvmsTree(process) || Stream.iterate(Optional.of(process), Optional::isPresent,
            ancestor -> ancestor.flatMap(ProcessHandle::parent))
        .flatMap(Optional::stream)
        .anyMatch(ancestor -> caseProcesses.contains(ancestor.pid())));
  }

  private static boolean outsideTheTestJvmsTree(ProcessHandle process) {
    return ProcessHandle.current()
        .descendants()
        .noneMatch(descendant -> descendant.pid() == process.pid());
  }

  private static void killTree(ProcessHandle process) {
    process.descendants()
        .forEach(ProcessHandle::destroyForcibly);
    process.destroyForcibly();
  }

  private static void startedRepeatedly(String marker, Path scratch, Map<String, String> environment, int starts) {
    for (int attempt = 0; attempt < starts; attempt++) {
      List<String> command = List.of("/bin/sh", "-c", "printf %s \"$WARDEN_TEST_MARK\"", marker);
      try {
        TestProcesses.completed(TestProcesses.start(command, scratch, environment), Duration.ofSeconds(20), command);
      } catch (IOException _) {
        continue;
      }
    }
  }

  private static List<String> refusalsOf(List<String> command, Path scratch, Map<String, String> environment) {
    try {
      TestProcesses.completed(TestProcesses.start(command, scratch, environment), Duration.ofSeconds(20), command);
      return List.of();
    } catch (IOException refused) {
      return List.of(refused.getMessage());
    }
  }

  private static List<String> entriesOf(SandboxExecResult result) {
    return Stream.of(result.output()
            .split("\0"))
        .filter(entry -> !entry.isEmpty())
        .sorted()
        .toList();
  }

  private static int largestEnvironmentPlainStartAccepts(Path scratch) {
    List<String> command = List.of("/usr/bin/true");
    int accepted = 0;
    int refused = 8 << 20;
    while (refused - accepted > 1) {
      int middle = accepted + (refused - accepted) / 2;
      if (plainStartAccepts(command, scratch, filledTo(middle))) {
        accepted = middle;
      } else {
        refused = middle;
      }
    }
    return accepted;
  }

  private static Map<String, String> filledTo(int bytes) {
    Map<String, String> environment = new HashMap<>();
    for (int written = 0; written < bytes; written += 100_000) {
      environment.put("WARDEN_TEST_FILL_" + written, "e".repeat(Math.min(100_000, bytes - written)));
    }
    return environment;
  }

  private static String unexecutable(String program, Path scratch) throws IOException {
    return switch (program) {
      case "MISSING" -> scratch.resolve("missing")
          .toString();
      case "SCRATCH" -> scratch.toString();
      case "PLAIN" -> Files.writeString(scratch.resolve("plain.txt"), "not a program\n")
          .toString();
      case "ORPHAN" -> {
        Path script = Files.writeString(scratch.resolve("orphan"), "#!/nonexistent/interpreter\n");
        Files.setPosixFilePermissions(script, PosixFilePermissions.fromString("rwxr-xr-x"));
        yield script.toString();
      }
      default -> program;
    };
  }

  private static void assumeRelativeNameResolvesNowhere(String program) {
    assertThat(Path.of("")
        .toAbsolutePath()
        .resolve(program))
        .doesNotExist();
  }

  private static String refusalOf(Callable<?> attempt) {
    try {
      if (attempt.call() instanceof Process process) {
        killTree(process.toHandle());
      }
      return "returned";
    } catch (IOException refused) {
      return refused.getMessage();
    } catch (Exception unexpected) {
      throw new IllegalStateException(unexpected);
    }
  }

  private static String withoutNumbers(SandboxExecResult result) {
    return result.exitCode() + " " + result.output()
        .replaceAll("0x[0-9a-fA-F]+|[0-9]+", "N");
  }

  private static int largestArgumentsPlainStartAccepts(Path scratch, Map<String, String> environment) {
    int accepted = 0;
    int refused = 8 << 20;
    assertThat(plainStartAccepts(refused, scratch, environment))
        .isFalse();
    while (refused - accepted > 1) {
      int middle = accepted + (refused - accepted) / 2;
      if (plainStartAccepts(middle, scratch, environment)) {
        accepted = middle;
      } else {
        refused = middle;
      }
    }
    return accepted;
  }

  private static boolean plainStartAccepts(int bytes, Path scratch, Map<String, String> environment) {
    return plainStartAccepts(trueWithArguments(bytes), scratch, environment);
  }

  private static boolean plainStartAccepts(List<String> command, Path scratch, Map<String, String> environment) {
    Process process;
    try {
      process = TestProcesses.startWithoutTheWrapper(command, scratch, environment);
    } catch (IOException _) {
      return false;
    }
    return TestProcesses.awaitExit(process, Duration.ofSeconds(10), command) == 0;
  }

  private static List<String> trueWithArguments(int bytes) {
    List<String> command = new ArrayList<>(List.of("/usr/bin/true"));
    for (int written = 0; written < bytes; written += 100_000) {
      command.add("x".repeat(Math.min(100_000, bytes - written)));
    }
    return command;
  }

  private static List<Integer> exitCodesReturnedFor(List<String> command, int attempts) {
    List<Integer> returned = new ArrayList<>();
    for (int attempt = 0; attempt < attempts; attempt++) {
      try {
        returned.add(TestProcesses.run(command)
            .exitCode());
      } catch (IOException refused) {
        assertThat(refused)
            .hasMessageContaining("error: 13");
      }
    }
    return returned;
  }

  private static boolean holds(Path file, String content) {
    try {
      return Files.readString(file)
          .equals(content);
    } catch (IOException _) {
      return false;
    }
  }

  static Stream<Arguments> variableBytes() {
    return Stream.of(
        Arguments.of("UTF-8 value", "FAKE-DECOY-NOT-REAL-aaaa\\303\\251", MAC ? "none" : "C.UTF-8", true),
        Arguments.of("value holding a byte that is no UTF-8", "FAKE-DECOY-NOT-REAL-aaaa\\377", MAC ? "none" : "C.UTF-8", false),
        Arguments.of("UTF-8 value under the C locale", "FAKE-DECOY-NOT-REAL-aaaa\\303\\251", "C", MAC)
    );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("variableBytes")
  void inheritedVariableReachesTheCommandAsThePlainStartHandsItOnlyWhenItsBytesAreValidInTheJvmsEncoding(
      String shape,
      String format,
      String locale,
      boolean valid,
      @TempDir Path scratchParameter
  ) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    List<String> command = List.of("/bin/sh", "-c", EncodingProbe.LAUNCH, "sh", "WARDEN_TEST_ENCODED", format, locale,
        Path.of(System.getProperty("java.home"), "bin", "java")
            .toString(), System.getProperty("java.class.path"), EncodingProbe.class.getName(), "variable", "WARDEN_TEST_ENCODED");

    List<String> lines = TestProcesses.completed(TestProcesses.start(command, scratch, Map.of()), Duration.ofSeconds(60), command)
        .output()
        .lines()
        .toList();
    String raw = valueOf(lines, "raw=");
    String decoded = valueOf(lines, "decoded=");

    assertThat(lines.stream()
        .filter(line -> line.startsWith("handed ") || line.startsWith("inherited "))
        .map(line -> line.replaceFirst("^\\w+ ", ""))
        .toList())
        .containsExactly("wrapped=[ran " + decoded + "] plain=[ran " + raw + "]", "wrapped=[ran " + decoded + "] plain=[ran " + raw
            + "]");
    assertThat(decoded.equals(raw))
        .isEqualTo(valid);
  }

  private static String valueOf(List<String> lines, String prefix) {
    return lines.stream()
        .filter(line -> line.startsWith(prefix))
        .findFirst()
        .orElseThrow()
        .substring(prefix.length());
  }

  static Stream<Arguments> argumentWindows() {
    List<String> path = List.of("PATH=/usr/bin:/bin");
    return Stream.of(
        Arguments.of("start", "/usr/bin/true", path, 0),
        Arguments.of("start", "/usr/bin/../bin/true", path, 0),
        Arguments.of("run", "/usr/bin/true", path, 0),
        Arguments.of("run", "/usr/bin/../bin/true", path, 0),
        Arguments.of("start", "/usr/bin/true", List.of("PATH=/usr/bin:/bin", "WARDEN_TEST_PADDING=xxxxxxxxxxxxxxxxxxxx"), 0),
        Arguments.of("start", "/usr/bin/true", List.of("PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/warden-test-entry"), 0),
        Arguments.of("start", "/usr/bin/true", List.of("PATH=/usr/bin:/bin", "LANG=" + (MAC ? "en_US.UTF-8" : "C.UTF-8"),
            "WARDEN_TEST_INVALID=FAKE-DECOY-NOT-REAL-aaaa\\377"), 2)
    );
  }

  @ParameterizedTest(name = "{0} {1} with {2}")
  @MethodSource("argumentWindows")
  void wrappedStartRefusesArgumentsByTheWrappersOwnArgumentsLessTheCommandsEnvironmentBelowThePlainLimit(
      String variant,
      String program,
      List<String> environment,
      int rawBytesShorterThanDecoded,
      @TempDir Path scratchParameter
  ) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    List<String> command = new ArrayList<>(List.of("/bin/sh", "-c", ENVIRONMENT_FROM_FORMATS, "sh",
        String.valueOf(environment.size())));
    command.addAll(environment);
    command.addAll(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "-cp", System.getProperty("java.class.path"), ArgumentWindowProbe.class.getName(), variant, program));

    List<String> lines = TestProcesses.completed(TestProcesses.start(command, scratch, Map.of()), Duration.ofSeconds(300), command)
        .output()
        .lines()
        .filter(line -> line.matches("^(window|environment|wrapper|beyond)=.*"))
        .toList();
    int[] variables = numbersAfter(lines.get(1), "environment=");
    int[] wrapper = numbersAfter(lines.get(2), "wrapper=");

    assertThat(lines)
        .hasSize(4)
        .endsWith("beyond=refused");
    assertThat(lines.getFirst())
        .isEqualTo("window=" + (WRAPPER_ARGUMENT_BYTES + (MAC ? wrapper[0] : "/usr/bin/true".length()) + wrapper[1] + wrapper[2]
            + wrapper[3] - variables[1] - POINTER_BYTES * variables[0] + rawBytesShorterThanDecoded));
  }

  private static int[] numbersAfter(String line, String prefix) {
    return Arrays.stream(line.substring(prefix.length())
            .split(" "))
        .mapToInt(Integer::parseInt)
        .toArray();
  }
}
