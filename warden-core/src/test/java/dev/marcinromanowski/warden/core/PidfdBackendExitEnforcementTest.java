package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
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
        String state = stateOf(parent.child());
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
  void unreapedOuterReadThroughTheRetainedHandleFallbackPrintsWhetherTheHandleReadsItAlive() throws Exception {
    try (ZombieParent parent = ZombieParent.start()) {
      TerminalBackendProcess outer = new TerminalBackendProcess(parent.childProcess());
      ProcessHandle.of(parent.child())
          .ifPresent(ProcessHandle::destroy);
      String before = awaitState(parent.child(), "Z");

      BackendExit exit = BwrapSandboxedProcessLauncher.retainedExitOf(outer);
      boolean endedWithinTheBound = BwrapSandboxedProcessLauncher.endsWithin(exit, SessionEnd.END_BOUND);
      Optional<Boolean> handleAlive = outer.retainedHandle()
          .map(ProcessHandle::isAlive);
      String after = stateOf(parent.child());
      System.out.println("OBSERVED unreaped outer pid=" + parent.child() + " state " + before + ", handle alive " + handleAlive
          + ", ended within " + SessionEnd.END_BOUND.toMillis() + " ms " + endedWithinTheBound + ", state after " + after);

      assertThat(exit)
          .isInstanceOf(HandleBackendExit.class);
      assertThat(before)
          .isEqualTo("Z");
      assertThat(after)
          .isEqualTo("Z");
      assertThat(endedWithinTheBound)
          .isEqualTo(handleAlive.map(alive -> !alive)
              .orElse(true));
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

  @Test
  void signalZeroThroughThePidfdAnswersZeroForTheZombieAndEsrchForTheReapedChildAndPrintsWhatItSaw() throws Exception {
    PidfdBinding kernel = FfmPidfdBinding.link();
    String zombieState;
    int zombieAnswer;
    try (ZombieParent parent = ZombieParent.start()) {
      int descriptor = opened(kernel, parent.child());
      try {
        ProcessHandle.of(parent.child())
            .ifPresent(ProcessHandle::destroy);
        zombieState = awaitState(parent.child(), "Z");
        zombieAnswer = kernel.sendSignal(descriptor, 0);
      } finally {
        kernel.close(descriptor);
      }
    }
    Process child = TestProcesses.start(List.of("/bin/sleep", "60"));
    int reapedAnswer;
    int descriptor = opened(kernel, child.pid());
    try {
      child.destroyForcibly();
      child.waitFor();
      reapedAnswer = kernel.sendSignal(descriptor, 0);
    } finally {
      kernel.close(descriptor);
      child.destroyForcibly();
    }
    System.out.println("OBSERVED pidfd_send_signal(fd, 0): zombie in state " + zombieState + " gave " + zombieAnswer
        + ", child reaped by the JVM gave " + reapedAnswer);

    assertThat(zombieState)
        .isEqualTo("Z");
    assertThat(zombieAnswer)
        .isZero();
    assertThat(reapedAnswer)
        .isEqualTo(-Errno.ESRCH);
  }

  private static int opened(PidfdBinding kernel, long pid) {
    long opened = kernel.open(pid);
    assertThat(opened)
        .isNotNegative();
    return (int) opened;
  }

  private static String awaitState(long pid, String wanted) throws IOException {
    long deadline = System.nanoTime() + BOUND.toNanos();
    String state = stateOf(pid);
    while (!state.equals(wanted) && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(5));
      state = stateOf(pid);
    }
    return state;
  }

  private static String stateOf(long pid) throws IOException {
    return Files.readString(Path.of("/proc/" + pid + "/stat"))
        .replaceFirst("^.*\\) ", "")
        .substring(0, 1);
  }
}
