package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

@KernelTest
@EnabledOnOs(OS.MAC)
class ProcInfoBackendExitEnforcementTest {

  private static final Duration BOUND = Duration.ofSeconds(10);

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
}
