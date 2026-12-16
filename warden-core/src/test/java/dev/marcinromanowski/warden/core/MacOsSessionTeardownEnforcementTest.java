package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedReason;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsSessionTeardownEnforcementTest {

  private static final InetAddress LOOPBACK = InetAddress.ofLiteral("127.0.0.1");
  private static final int ADDRESS_IN_USE = -48;
  private static final Duration END_LIMIT = Duration.ofSeconds(10);
  private static final Duration PROTOCOL_LIMIT = Duration.ofSeconds(60);
  private static final long POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(5);
  private static final String OTHER_PROCESS_LOCK =
      "open(F,'+<',$ARGV[0]) or die; print flock(F,LOCK_EX|LOCK_NB) ? 'GOT' : 'BUSY '.($!+0)";
  private static final String STARTED = "sandboxed process started pid=";
  private static final String ENDED = "gone|Z.*";
  private static final SandboxTimeouts TIMEOUTS = SandboxTimeouts.defaults()
      .withGracefulShutdown(Duration.ofMillis(200));

  private final List<String> lines = new CopyOnWriteArrayList<>();
  private final FfmHoldSocketBinding binding = FfmHoldSocketBinding.link();

  @TempDir
  private Path temporary;

  @Test
  void endUnconfirmedOnceKeepsTheDirectoryTheLeaseAndThePortAndTheSecondCloseFreesThem() throws Exception {
    Path root = sessionRoot();
    SandboxedProcess process = MacOsLaunchers.withPayloadEnds(lines::add, root, end -> TestPayloadEnds.unconfirmedFor(end, 1))
        .launch(request("exec /bin/sleep 60"));
    try {
      Path directory = onlySession(root);
      int port = proxyPort();

      Throwable first = catchThrowable(process::close);

      assertThat(first)
          .isInstanceOfSatisfying(SandboxEndUnconfirmedException.class, unconfirmed -> assertThat(unconfirmed.reason())
              .isEqualTo(SandboxEndUnconfirmedReason.MEMBERS_NOT_ENDED));
      assertThat(directory)
          .isDirectory();
      assertThat(otherProcessLock(directory))
          .startsWith("BUSY");
      assertThat(bindOnce(port))
          .isEqualTo(ADDRESS_IN_USE);

      process.close();

      assertThat(bindOnce(port))
          .isZero();
      assertThat(directory)
          .doesNotExist();
    } finally {
      closeAndRemove(process, root);
    }
  }

  @Test
  void stopThatAlwaysFailsRestartsTheGuardUntilTheReapConfirmsAndThenReportsTheStopAsaLine() throws Exception {
    Path root = sessionRoot();
    SandboxedProcess launched = MacOsLaunchers.withPayloadEnds(lines::add, root, end -> new FailingStop(TestPayloadEnds.unconfirmedFor(end,
            1)))
        .launch(SandboxLaunchRequest.command("/bin/sh", "-c", "exec /bin/sleep 60")
            .sandboxRoot(temporary)
            .workingDirectory(temporary.toFile())
            .controlPlaneHint(java.net.URI.create("http://127.0.0.1:" + freePort() + "/"))
            .timeouts(TIMEOUTS)
            .logFile(temporary.resolve("guard.log")
                .toFile())
            .build());
    OsSandboxedProcess process = (OsSandboxedProcess) launched;
    try {
      final Path directory = onlySession(root);
      Optional<SandboxControlPlaneBindGuard> launchGuard = process.controlPlaneBindGuard();

      Throwable first = catchThrowable(process::close);
      Optional<SandboxControlPlaneBindGuard> restarted = process.controlPlaneBindGuard();

      assertThat(first)
          .isInstanceOf(SandboxEndUnconfirmedException.class);
      assertThat(launchGuard)
          .isPresent();
      assertThat(restarted)
          .isPresent()
          .isNotEqualTo(launchGuard);

      process.close();

      assertThat(lines)
          .filteredOn(line -> line.startsWith("the stop of macOS session"))
          .isNotEmpty();
      assertThat(awaitEnded(process.pid()))
          .matches(ENDED);
      assertThat(directory)
          .doesNotExist();
    } finally {
      closeAndRemove(process, root);
    }
  }

  @Test
  void throwAfterTheStartEndsThePayloadThroughTheReapAndDeletesTheDirectory() throws Exception {
    Path root = sessionRoot();
    Path pid = temporary.resolve("payload.pid");
    IllegalStateException failure = new IllegalStateException("thrown after host.start");
    MacOsProcessStarter throwing = (request, command, proxyUrl, directory, enroll) -> {
      OsSandboxedProcessLauncher.startProcess(request, command, proxyUrl, directory, enroll);
      awaitFile(pid);
      throw failure;
    };
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.throughServices(lines::add, throwing, new MacOsLaunchServices(
        SeatbeltProfileValidator::verify, new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open, Optional.of(root),
        UnaryOperator.identity())
        .portKeepers(TestPortKeepers::scripted));
    try {
      Throwable thrown = catchThrowable(() -> launcher.launch(request("echo $$ > payload.pid; exec /bin/sleep 60")));

      assertThat(thrown)
          .isSameAs(failure);
      long payload = Long.parseLong(Files.readString(pid)
          .strip());
      assertThat(awaitEnded(payload))
          .matches(ENDED);
      assertThat(sessionsUnder(root))
          .isEmpty();
    } finally {
      removeSessionsUnder(root);
    }
  }

  @Test
  void startedLineConsumerFailureAfterTheHandOverEndsThePayloadThroughTheHandedOverCloseAndLeavesNoSession() throws Exception {
    Path root = sessionRoot();
    IllegalStateException failure = new IllegalStateException("diagnostics failed on the started line");
    Consumer<String> failing = message -> {
      lines.add(message);
      if (message.startsWith(STARTED)) {
        throw failure;
      }
    };
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.withPayloadEnds(failing, root, UnaryOperator.identity());
    try {
      Throwable thrown = catchThrowable(() -> launcher.launch(request("exec /bin/sleep 60")));
      long payload = lines.stream()
          .filter(line -> line.startsWith(STARTED))
          .mapToLong(line -> Long.parseLong(line.substring(STARTED.length())))
          .findFirst()
          .orElse(0);

      assertThat(thrown)
          .isSameAs(failure);
      assertThat(payload)
          .isGreaterThan(1);
      assertThat(awaitEnded(payload))
          .matches(ENDED);
      assertThat(sessionsUnder(root))
          .isEmpty();
    } finally {
      removeSessionsUnder(root);
    }
  }

  @Test
  void secondLoaderSweepAnswersBusyOnTheFirstLoadersLiveRecordAndTheFlockStillRefusesAnotherProcess() throws Exception {
    Path root = sessionRoot();
    SandboxedProcess process = MacOsLaunchers.withPayloadEnds(lines::add, root, UnaryOperator.identity())
        .launch(request("exec /bin/sleep 60"));
    try {
      Path directory = onlySession(root);
      List<String> swept = new CopyOnWriteArrayList<>();
      try (URLClassLoader second = new URLClassLoader(classPath(), ClassLoader.getPlatformClassLoader())) {
        Class<?> loaded = second.loadClass(SecondLoaderSweepMain.class.getName());
        Method sweep = loaded.getDeclaredMethod("sweep", Path.class, Consumer.class);
        sweep.setAccessible(true);
        Consumer<String> collect = swept::add;
        sweep.invoke(null, root.resolve(LauncherSessionDirectory.NAME), collect);
        assertThat(loaded.getClassLoader())
            .isSameAs(second);
      }

      assertThat(directory.resolve(MacOsSessionMetadata.FILE_NAME))
          .exists();
      assertThat(swept)
          .noneMatch(line -> line.startsWith("Reclaimed abandoned macOS session"));
      assertThat(otherProcessLock(directory))
          .startsWith("BUSY");
    } finally {
      closeAndRemove(process, root);
    }
  }

  @Test
  void recoveredSweepAfterItsJvmIsKilledReleasesTheKeeperByNonceFreesThePortAndDeletesTheDirectory() throws Exception {
    Path parent = temporary.toRealPath();
    Path protocol = parent.resolve("protocol");
    Process holder = holder(parent, protocol);
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      final Path directory = Path.of(ready.get(1));
      int port = Integer.parseInt(ready.get(2));
      holder.destroyForcibly();
      assertThat(holder.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS))
          .isTrue();

      assertThat(bindOnce(port))
          .isEqualTo(ADDRESS_IN_USE);

      MacOsSessionStore.sweep(parent.resolve(LauncherSessionDirectory.NAME), new MacOsLaunchServices(
          SeatbeltProfileValidator::verify, new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open, Optional.of(parent),
          UnaryOperator.identity()), SandboxTimeouts.defaults(), lines::add);

      assertThat(bindOnce(port))
          .isZero();
      assertThat(directory)
          .doesNotExist();
      assertThat(lines)
          .contains("Reclaimed abandoned macOS session " + directory.getFileName());
    } finally {
      TestProcesses.killProcessGroup(holder);
      removeSessionsUnder(parent);
    }
  }

  private Path sessionRoot() throws IOException {
    return Files.createDirectory(temporary.toRealPath()
        .resolve("sessions"));
  }

  private SandboxLaunchRequest request(String script) throws IOException {
    Path workspace = temporary.toRealPath();
    return SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(workspace), "teardown rows", AccessKind.READ, AccessKind.WRITE,
            AccessKind.EXECUTE))
        .timeouts(TIMEOUTS)
        .logFile(workspace.resolve("teardown.log")
            .toFile())
        .build();
  }

  private static Path onlySession(Path root) throws IOException {
    List<Path> sessions = sessionsUnder(root);
    assertThat(sessions)
        .hasSize(1);
    return sessions.getFirst();
  }

  private static List<Path> sessionsUnder(Path root) throws IOException {
    Path parent = root.resolve(LauncherSessionDirectory.NAME);
    if (!Files.isDirectory(parent)) {
      return List.of();
    }
    try (Stream<Path> entries = Files.list(parent)) {
      return entries.filter(Files::isDirectory)
          .toList();
    }
  }

  private int proxyPort() {
    return lines.stream()
        .filter(line -> line.startsWith("proxy started port="))
        .map(line -> Integer.parseInt(line.substring("proxy started port=".length())
            .split(" ")[0]))
        .findFirst()
        .orElseThrow();
  }

  private int freePort() {
    int descriptor = binding.open(false);
    try {
      assertThat(binding.bindAddress(descriptor, LOOPBACK, 0))
          .isZero();
      return binding.socketOf(ProcessHandle.current()
          .pid(), descriptor)
          .facts()
          .orElseThrow()
          .localPort();
    } finally {
      binding.close(descriptor);
    }
  }

  private int bindOnce(int port) {
    int descriptor = binding.open(false);
    assertThat(descriptor)
        .isGreaterThan(2);
    try {
      return binding.bindAddress(descriptor, LOOPBACK, port);
    } finally {
      binding.close(descriptor);
    }
  }

  private static String otherProcessLock(Path directory) throws IOException {
    SandboxExecResult run = TestProcesses.run(List.of("/usr/bin/perl", "-MFcntl=:flock", "-e", OTHER_PROCESS_LOCK,
        directory.resolve(MacOsSessionMetadata.FILE_NAME)
            .toString()));
    return run.exitCode() == 0 ? run.output()
        .strip() : "exit " + run.exitCode() + ", printed " + run.output();
  }

  private static URL[] classPath() {
    return Arrays.stream(System.getProperty("java.class.path")
            .split(java.io.File.pathSeparator))
        .map(entry -> {
          try {
            return Path.of(entry)
                .toUri()
                .toURL();
          } catch (java.net.MalformedURLException malformed) {
            throw new IllegalStateException(malformed);
          }
        })
        .toArray(URL[]::new);
  }

  private Process holder(Path parent, Path protocol) throws IOException {
    List<String> command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        RecoveredSweepHolderMain.class.getName(), parent.toString(), protocol.toString()));
    Process holder = TestProcesses.start(command, parent, Map.of());
    if (holder.pid() <= 1) {
      throw new IllegalStateException("the holder JVM started with pid " + holder.pid());
    }
    return holder;
  }

  private static List<String> protocolLine(Process holder, Path protocol) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(PROTOCOL_LIMIT);
    while (holder.isAlive() && deadline.ahead()) {
      if (Files.exists(protocol)) {
        String written = Files.readString(protocol);
        if (written.endsWith("\n")) {
          return List.of(written.strip()
              .split(" "));
        }
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
    return List.of("no protocol line, holder alive " + holder.isAlive());
  }

  private static String awaitEnded(long pid) throws IOException {
    long begun = System.nanoTime();
    MonotonicDeadline deadline = MonotonicDeadline.after(END_LIMIT);
    String state = processState(pid);
    while (!state.matches(ENDED) && deadline.ahead()) {
      LockSupport.parkNanos(POLL_NANOS);
      state = processState(pid);
    }
    System.out.println("PAYLOAD pid " + pid + " state " + state + " after " + TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - begun)
        + " ms");
    return state;
  }

  private static String processState(long pid) throws IOException {
    SandboxExecResult read = TestProcesses.run(List.of("/bin/ps", "-o", "stat=", "-p", Long.toString(pid)));
    String state = read.output()
        .strip();
    return read.exitCode() != 0 && state.isEmpty() ? "gone" : state;
  }

  private static void closeAndRemove(SandboxedProcess process, Path root) throws IOException {
    try {
      catchThrowable(process::close);
    } finally {
      removeSessionsUnder(root);
    }
  }

  private static void removeSessionsUnder(Path root) throws IOException {
    Path parent = root.resolve(LauncherSessionDirectory.NAME);
    if (!Files.isDirectory(parent)) {
      return;
    }
    try (Stream<Path> entries = Files.walk(parent)) {
      for (Path entry : entries.sorted(Comparator.reverseOrder())
          .filter(path -> !path.equals(parent))
          .toList()) {
        Files.deleteIfExists(entry);
      }
    }
  }

  private static void awaitFile(Path file) {
    MonotonicDeadline deadline = MonotonicDeadline.after(END_LIMIT);
    while (!Files.exists(file) && deadline.ahead()) {
      LockSupport.parkNanos(POLL_NANOS);
    }
  }
}
