package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

@KernelTest
@EnabledOnOs(OS.LINUX)
class PidfdBackendExitEnforcementTest {

  private static final Duration BOUND = Duration.ofSeconds(10);

  @Test
  void zombieReadsEndedAndSignalsGoThroughThePidfd() throws Exception {
    try (ZombieParent parent = ZombieParent.start()) {
      List<Integer> sent = new CopyOnWriteArrayList<>();
      PidfdBinding kernel = FfmPidfdBinding.link();
      PidfdBinding recording = new PidfdBinding() {
        @Override
        public long open(long pid) {
          return kernel.open(pid);
        }

        @Override
        public int sendSignal(int descriptor, int signal) {
          sent.add(signal);
          return kernel.sendSignal(descriptor, signal);
        }

        @Override
        public int poll(int descriptor, int timeoutMillis) {
          return kernel.poll(descriptor, timeoutMillis);
        }

        @Override
        public int close(int descriptor) {
          return kernel.close(descriptor);
        }
      };
      BackendExit exit = PidfdBackendExit.open(parent.child(), ProcessHandle.of(parent.child()), recording);
      try {
        boolean endedWhileRunning = exit.ended();

        exit.signal(BackendSignal.TERM);
        boolean endedAsZombie = exit.awaitEnded(BOUND);
        String state = Files.readString(Path.of("/proc/" + parent.child() + "/stat"))
            .replaceFirst("^.*\\) ", "")
            .substring(0, 1);
        boolean handleSaysAlive = ProcessHandle.of(parent.child())
            .map(ProcessHandle::isAlive)
            .orElse(false);

        assertThat(endedWhileRunning)
            .isFalse();
        assertThat(sent)
            .containsExactly(15);
        assertThat(endedAsZombie)
            .isTrue();
        assertThat(state)
            .isEqualTo("Z");
        assertThat(handleSaysAlive)
            .isTrue();
      } finally {
        exit.close();
      }
    }
  }

  @Test
  void pidReusedBeforeThePidfdOpensIsRefused() throws Exception {
    try (ZombieParent parent = ZombieParent.start()) {
      Optional<ProcessHandle> someoneElse = Optional.of(ProcessHandle.current());

      Throwable refused = org.assertj.core.api.Assertions.catchThrowable(
          () -> PidfdBackendExit.open(parent.child(), someoneElse, FfmPidfdBinding.link()));

      assertThat(refused)
          .isInstanceOf(dev.marcinromanowski.warden.api.SandboxEstablishmentException.class)
          .hasMessageContaining("is no longer the process its starter returned");
    }
  }
}
