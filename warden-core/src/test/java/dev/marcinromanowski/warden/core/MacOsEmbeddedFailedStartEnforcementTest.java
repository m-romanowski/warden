package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.EmbeddedTerminalLaunch;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchInterruptedException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.api.TerminalMode;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsEmbeddedFailedStartEnforcementTest {

  private static final Duration BOUND = Duration.ofSeconds(10);
  private static final Duration CLOSE_BOUND = Duration.ofSeconds(60);

  @TempDir
  private Path scratch;

  @ParameterizedTest
  @ValueSource(strings = {"between-open-and-ready", "after-the-payload-ran"})
  void anEmbeddedStartThatFailsOnceTheExecGateOpenedEndsThePayloadAndLeavesNothingOfTheSession(String point) throws Exception {
    Path parent = Files.createDirectory(scratch.resolve("launcher"))
        .toRealPath();
    Path work = Files.createDirectory(scratch.resolve("work"))
        .toRealPath();
    Path backend = Files.createDirectory(scratch.resolve("backend"))
        .toRealPath();
    AtomicReference<Process> driver = new AtomicReference<>();
    Set<ProcessHandle> recorded = ConcurrentHashMap.newKeySet();
    Thread launching = Thread.currentThread();
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(_ -> {}, parent, UnaryOperator.identity(),
        SeatbeltProfileValidator::verify, (request, command, proxyUrl, directory, enroll) -> {
          Process process = OsSandboxedProcessLauncher.startProcess(request, command, proxyUrl, directory,
              point.equals("between-open-and-ready") ? root -> {
                enroll.accept(root);
                launching.interrupt();
              } : enroll);
          if (point.equals("after-the-payload-ran")) {
            try {
              awaitExists(work.resolve("ran"));
              awaitExists(work.resolve("child.pid"));
              record(backend, driver.get(), recorded);
            } catch (InterruptedException | IOException failure) {
              throw new IllegalStateException("the launch was interrupted before its payload ran", failure);
            }
            Thread.currentThread()
                .interrupt();
          }
          return process;
        }, new MacOsDirectoryAcl());
    try {
      Throwable refused = catchThrowable(() -> launcher.launch(embedded(work, backend, driver, List.of("/bin/sh", "-c",
          "echo ran > \"$0\"; /bin/sleep 30 & echo $! > \"$1.next\" && /bin/mv \"$1.next\" \"$1\"; wait",
          work.resolve("ran")
              .toString(), work.resolve("child.pid")
              .toString()))));
      final boolean kept = Thread.interrupted();
      record(backend, driver.get(), recorded);
      boolean ran = Files.exists(work.resolve("ran"));
      boolean payloadEnded = driver.get() == null || driver.get()
          .waitFor(BOUND.toSeconds(), TimeUnit.SECONDS);
      System.out.println("OBSERVED " + point + " " + refused + " tracked " + trackedPid(backend) + " ran " + ran
          + " payload ended " + payloadEnded + (driver.get() != null && payloadEnded ? " driver exit " + driver.get()
          .exitValue() : ""));

      assertThat(refused)
          .isInstanceOf(SandboxLaunchInterruptedException.class);
      assertThat(kept)
          .isTrue();
      assertThat(point.equals("between-open-and-ready") || ran)
          .isTrue();
      assertThat(payloadEnded)
          .isTrue();
      assertThat(children(parent.resolve(LauncherSessionDirectory.NAME)))
          .isEmpty();
      Path child = work.resolve("child.pid");
      if (Files.exists(child)) {
        assertThat(ProcessHandle.of(Long.parseLong(Files.readString(child)
                .strip()))
            .map(handle -> handle.onExit()
                .completeOnTimeout(handle, 5, TimeUnit.SECONDS)
                .join()
                .isAlive())
            .orElse(false))
            .isFalse();
      }
    } finally {
      Thread.interrupted();
      endDriver(backend, driver.get(), recorded);
    }
  }

  @Test
  void sandboxedPayloadThatExecsSetUidImageEndsByItsCloseOrTheCloseReportsIt() throws Exception {
    Path parent = Files.createDirectory(scratch.resolve("launcher"))
        .toRealPath();
    Path work = Files.createDirectory(scratch.resolve("work"))
        .toRealPath();
    Path backend = Files.createDirectory(scratch.resolve("backend"))
        .toRealPath();
    MacOsProcessAccess kernel = MacOsNativeProcessAccess.open();
    int launcherUid = kernel.identity(Math.toIntExact(ProcessHandle.current()
            .pid()))
        .uid();
    AtomicReference<Process> driver = new AtomicReference<>();
    Set<ProcessHandle> recorded = ConcurrentHashMap.newKeySet();
    try {
      SandboxedProcess process = MacOsLaunchers.of(_ -> {}, parent, UnaryOperator.identity())
          .launch(embedded(work, backend, driver, List.of("/usr/bin/top", "-l", "0", "-s", "5")));
      int pid = Math.toIntExact(process.pid());
      final Optional<ProcessHandle> payload = ProcessHandle.of(pid);
      record(backend, driver.get(), recorded);
      long deadline = System.nanoTime() + BOUND.toNanos();
      MacOsProcessRead read = kernel.read(pid);
      while (read.identity() != null && read.identity()
          .uid() == launcherUid && System.nanoTime() < deadline) {
        Thread.sleep(5);
        read = kernel.read(pid);
      }
      MacOsProcessSnapshot seen = read.identity();
      boolean uidChanged = seen != null && seen.uid() != launcherUid;
      String measured = "set-uid payload pid " + pid + ", launcher uid " + launcherUid + ", read " + (seen == null ? "gone"
          : "uid " + seen.uid() + " uniqueId " + seen.uniqueId() + " version " + seen.version() + " zombie " + seen.zombie())
          + ", same-user check refused " + read.sameUserRefused() + ", uid changed " + uidChanged;

      Throwable closed = catchThrowable(process::close);
      boolean ended = driver.get()
          .waitFor(BOUND.toSeconds(), TimeUnit.SECONDS);
      String output = Files.exists(backend.resolve("pty-hold-output"))
          ? Files.readString(backend.resolve("pty-hold-output"), StandardCharsets.UTF_8) : "";
      System.out.println(measured + ", close " + closed + ", payload ended " + ended + (ended ? " driver exit " + driver.get()
          .exitValue() : "") + ", output " + output.substring(0, Math.min(output.length(), 400)));

      if (seen == null || seen.zombie()) {
        assertThat(ended)
            .isTrue();
        assertThat(driver.get()
            .exitValue())
            .isNotZero();
        assertThat(output)
            .contains("sandbox-exec: execvp() of '/usr/bin/top' failed: Operation not permitted");
      } else {
        assertThat(ended || closed != null && String.valueOf(closed.getMessage())
            .contains("pid=" + pid))
            .isTrue();
        if (!ended) {
          assertThat(endedByItsDriver(payload, driver.get()))
              .isEmpty();
        }
      }
    } finally {
      endDriver(backend, driver.get(), recorded);
    }
  }

  private static SandboxLaunchRequest embedded(Path work, Path backend, AtomicReference<Process> driver, List<String> command) {
    return SandboxLaunchRequest.command(command)
        .sandboxRoot(work)
        .workingDirectory(work.toFile())
        .terminalMode(TerminalMode.EMBEDDED)
        .embeddedTerminal(prepared -> holdInPty(backend, prepared, driver))
        .filesystemRule(FilesystemRule.allow(RulePath.tree(work), "work", AccessKind.READ, AccessKind.WRITE))
        .timeouts(SandboxTimeouts.defaults()
            .withGracefulShutdown(Duration.ofMillis(500)))
        .build();
  }

  private static Process holdInPty(Path backend, EmbeddedTerminalLaunch prepared, AtomicReference<Process> driver)
      throws IOException {
    Path script = backend.resolve("pty-hold.py");
    try (var source = MacOsEmbeddedFailedStartEnforcementTest.class.getResourceAsStream("/exit-read/pty-hold.py")) {
      Files.copy(source, script);
    }
    List<String> command = new ArrayList<>(List.of(PayloadPtyTestSupport.python(), "-I", script.toString(), backend.toString()));
    command.addAll(prepared.command());
    ProcessBuilder builder = TestProcesses.builder(command)
        .directory(prepared.workingDirectory())
        .redirectErrorStream(true)
        .redirectOutput(backend.resolve("pty-hold.log")
            .toFile());
    builder.environment()
        .putAll(prepared.environment());
    Process started = TestProcesses.startBuilder(builder);
    driver.set(started);
    try {
      awaitExists(backend.resolve("pty-hold.pid"));
      return new EmbeddedTerminalProcess(started, trackedPid(backend));
    } catch (InterruptedException | RuntimeException | Error failure) {
      started.destroyForcibly();
      throw new IOException("the PTY driver did not start its child", failure);
    }
  }

  private static long trackedPid(Path backend) throws IOException {
    Path pid = backend.resolve("pty-hold.pid");
    return Files.exists(pid) ? Long.parseLong(Files.readString(pid)
        .strip()) : -1;
  }

  private static void record(Path backend, Process driver, Set<ProcessHandle> recorded) throws IOException {
    long tracked = trackedPid(backend);
    if (driver != null && driver.isAlive() && tracked > 0) {
      ProcessHandle.of(tracked)
          .ifPresent(root -> root.descendants()
              .forEach(recorded::add));
    }
  }

  private static Optional<ProcessHandle> endedByItsDriver(Optional<ProcessHandle> payload, Process driver)
      throws InterruptedException {
    payload.ifPresent(ProcessHandle::destroyForcibly);
    driver.destroyForcibly();
    driver.waitFor(CLOSE_BOUND.toSeconds(), TimeUnit.SECONDS);
    return payload.filter(MacOsEmbeddedFailedStartEnforcementTest::outlives);
  }

  private static void endDriver(Path backend, Process driver, Set<ProcessHandle> recorded) throws Exception {
    if (driver == null) {
      return;
    }
    record(backend, driver, recorded);
    long tracked = trackedPid(backend);
    if (driver.isAlive() && tracked > 0) {
      ProcessHandle.of(tracked)
          .ifPresent(recorded::add);
    }
    recorded.forEach(ProcessHandle::destroyForcibly);
    driver.destroyForcibly();
    assertThat(driver.waitFor(CLOSE_BOUND.toSeconds(), TimeUnit.SECONDS))
        .isTrue();
    assertThat(recorded.stream()
        .filter(MacOsEmbeddedFailedStartEnforcementTest::outlives)
        .toList())
        .isEmpty();
  }

  private static boolean outlives(ProcessHandle handle) {
    return handle.onExit()
        .completeOnTimeout(handle, BOUND.toSeconds(), TimeUnit.SECONDS)
        .join()
        .isAlive();
  }

  private static void awaitExists(Path path) throws InterruptedException {
    long deadline = System.nanoTime() + BOUND.toNanos();
    while (!Files.exists(path) && System.nanoTime() < deadline) {
      Thread.sleep(5);
    }
    if (!Files.exists(path)) {
      throw new IllegalStateException("no " + path + " within " + BOUND);
    }
  }

  private static List<Path> children(Path directory) throws IOException {
    if (!Files.isDirectory(directory)) {
      return List.of();
    }
    try (Stream<Path> listed = Files.list(directory)) {
      return listed.toList();
    }
  }
}
