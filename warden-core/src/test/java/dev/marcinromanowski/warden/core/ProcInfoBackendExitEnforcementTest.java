package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class ProcInfoBackendExitEnforcementTest {

  private static final Duration BOUND = Duration.ofSeconds(10);
  private static final Duration GRACE = Duration.ofSeconds(2);

  @TempDir
  Path temporary;

  @Test
  void zombieReadsEnded() throws Exception {
    try (ZombieParent parent = ZombieParent.start()) {
      BackendExit exit = ProcInfoBackendExit.at(parent.child(), MacOsNativeProcessAccess.open());
      boolean endedWhileRunning = exit.ended();

      exit.signal(BackendSignal.TERM);
      boolean endedAsZombie = exit.awaitEnded(BOUND);
      boolean handleSaysAlive = ProcessHandle.of(parent.child())
          .map(ProcessHandle::isAlive)
          .orElse(false);

      assertThat(endedWhileRunning)
          .isFalse();
      assertThat(endedAsZombie)
          .isTrue();
      assertThat(handleSaysAlive)
          .isTrue();
    }
  }

  @Test
  void stopCountsZombieEmbeddedBackendAsEndedAndReturnsBeforeTheGracefulDeadline() throws Exception {
    Duration graceful = Duration.ofSeconds(5);
    try (ZombieParent parent = ZombieParent.start()) {
      BackendExit exit = ProcInfoBackendExit.at(parent.child(), MacOsNativeProcessAccess.open());
      exit.signal(BackendSignal.TERM);
      assertThat(exit.awaitEnded(BOUND))
          .isTrue();

      long started = System.nanoTime();
      SessionProcessTermination.stop(exit, graceful);
      Duration took = Duration.ofNanos(System.nanoTime() - started);

      assertThat(took)
          .isLessThan(graceful);
    }
  }

  @Test
  void stopAfterTheReadBackendExecsEndsItBySignal() throws Exception {
    Path gate = temporary.resolve("gate");
    assertThat(TestProcesses.run(List.of("/usr/bin/mkfifo", gate.toString()))
        .exitCode())
        .isZero();
    MacOsProcessAccess kernel = MacOsNativeProcessAccess.open();
    Process backend = TestProcesses.start(List.of("/bin/sh", "-c", "read line < \"$0\"; exec /bin/sleep 600", gate.toString()));
    try {
      int pid = Math.toIntExact(backend.pid());
      final BackendExit exit = ProcInfoBackendExit.at(pid, kernel);
      OutputStream release = CompletableFuture.supplyAsync(() -> {
        try {
          return Files.newOutputStream(gate);
        } catch (java.io.IOException unopened) {
          throw new java.io.UncheckedIOException(unopened);
        }
      })
          .get(BOUND.toSeconds(), TimeUnit.SECONDS);
      int beforeTheExec = kernel.read(pid)
          .identity()
          .version();
      try (release) {
        release.write("go\n".getBytes(StandardCharsets.US_ASCII));
      }
      long deadline = System.nanoTime() + BOUND.toNanos();
      MacOsProcessSnapshot afterTheExec = kernel.read(pid)
          .identity();
      while (afterTheExec != null && afterTheExec.version() == beforeTheExec && System.nanoTime() < deadline) {
        Thread.sleep(2);
        afterTheExec = kernel.read(pid)
            .identity();
      }
      assertThat(afterTheExec)
          .isNotNull()
          .extracting(MacOsProcessSnapshot::version)
          .isNotEqualTo(beforeTheExec);

      long started = System.nanoTime();
      SessionProcessTermination.stop(exit, GRACE);
      Duration took = Duration.ofNanos(System.nanoTime() - started);
      boolean ended = backend.waitFor(GRACE.toSeconds(), TimeUnit.SECONDS);
      System.out.println("blocked version " + beforeTheExec + ", exec'd version " + afterTheExec.version() + ", stop took "
          + took.toMillis() + " ms, backend ended " + ended + (ended ? " with " + backend.exitValue() : ""));

      assertThat(ended)
          .isTrue();
      assertThat(backend.exitValue())
          .isEqualTo(128 + 15);
      assertThat(exit.ended())
          .isTrue();
    } finally {
      backend.destroyForcibly();
      backend.waitFor();
    }
  }
}
