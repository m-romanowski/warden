package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.EmbeddedTerminalState;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchInterruptedException;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class EmbeddedFastExitTest {
  @Test
  void zombieRootBeforeAttachmentCanFinishItsBackendWithoutLiveTerminalOwnership() {
    StubProcess process = liveNativeHandle();
    var state = new AtomicReference<>(root('Z', -1, 10));
    AtomicInteger closed = new AtomicInteger();
    var terminal = BwrapSandboxedProcessLauncher.embeddedControl(process,
        _ -> observedTerminal(state, closed, () -> {}));
    assertThat(terminal.state())
        .isEqualTo(EmbeddedTerminalState.EXITED);
    assertThat(process.waitedNanos)
        .containsExactly(500_000_000L);
    assertThat(closed.get())
        .isZero();
  }

  @Test
  void exitDuringPidfdAcquisitionFinishesTheBackendAndClosesTheLease() {
    StubProcess process = liveNativeHandle();
    var state = new AtomicReference<>(root('S', 42, 10));
    AtomicInteger closed = new AtomicInteger();
    var terminal = BwrapSandboxedProcessLauncher.embeddedControl(process,
        _ -> observedTerminal(state, closed, () -> state.set(root('Z', -1, 10))));
    assertThat(terminal.state())
        .isEqualTo(EmbeddedTerminalState.EXITED);
    assertThat(process.waitedNanos)
        .containsExactly(500_000_000L);
    assertThat(closed.get())
        .isEqualTo(1);
  }

  @Test
  void reapedRootDuringAcquisitionIsResolvedWithoutInventingReplacementIdentity() {
    StubProcess process = liveNativeHandle();
    var state = new AtomicReference<>(root('S', 42, 10));
    AtomicInteger closed = new AtomicInteger();
    var terminal = BwrapSandboxedProcessLauncher.embeddedControl(process,
        _ -> observedTerminal(state, closed, () -> state.set(null)));
    assertThat(terminal.state())
        .isEqualTo(EmbeddedTerminalState.EXITED);
    assertThat(closed.get())
        .isEqualTo(1);
  }

  @Test
  void changedZombieBirthCannotResolveOwnershipFailureAsNormalExit() {
    StubProcess process = liveNativeHandle();
    var state = new AtomicReference<>(root('S', 42, 10));
    AtomicInteger closed = new AtomicInteger();
    assertThatThrownBy(() -> BwrapSandboxedProcessLauncher.embeddedControl(process,
        _ -> observedTerminal(state, closed, () -> state.set(root('Z', -1, 99)))))
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(process.waitedNanos)
        .isEmpty();
    assertThat(closed.get())
        .isEqualTo(1);
  }

  @Test
  void endedNativeRootDoesNotAllowUnfinishedBackendToBecomeReadySession() {
    StubProcess process = liveNativeHandle();
    process.waits.clear();
    process.waits.add(false);
    var state = new AtomicReference<>(root('S', 42, 10));
    assertThatThrownBy(() -> BwrapSandboxedProcessLauncher.embeddedControl(process,
        _ -> observedTerminal(state, new AtomicInteger(), () -> state.set(root('Z', -1, 10)))))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("backend is still running");
    assertThat(process.waitedNanos)
        .containsExactly(500_000_000L);
  }

  private static StubProcess liveNativeHandle() {
    StubProcess process = new StubProcess();
    process.handle.alive = true;
    return process;
  }

  private static LinuxProcState root(char status, long foreground, long birth) {
    return new LinuxProcState(42, status, 1, 42, 42, foreground, birth);
  }

  private static LinuxEmbeddedTerminal observedTerminal(AtomicReference<LinuxProcState> state,
      AtomicInteger closed, Runnable onOpen) {
    return new LinuxEmbeddedTerminal(42, _ -> state.get(), List::of, _ -> {
      onOpen.run();
      return new TerminalGroupSignal() {
        @Override
        public void verify() {}

        @Override
        public void resume() {
          throw new IllegalStateException("Ended terminal must not receive CONT");
        }

        @Override
        public void close() {
          closed.incrementAndGet();
        }
      };
    });
  }

  @Test
  void fastExitsCanFinishTheirBackendsWithoutInventingNativeControlIdentities() {
    StubProcess process = new StubProcess();
    var terminal = BwrapSandboxedProcessLauncher.endedEmbeddedControl(process);
    assertThat(terminal.state())
        .isEqualTo(EmbeddedTerminalState.EXITED);
    assertThat(process.waitedNanos)
        .containsExactly(500_000_000L);
    assertThatThrownBy(terminal::resume)
        .isInstanceOf(IllegalStateException.class);
  }

  @Test
  void launchWhoseEmbeddedRootEndedBeforeTheReleaseIsRefusedNamingThatEndWhileaLiveRootAndNoTerminalGoOn() {
    StubProcess process = new StubProcess();
    var ended = BwrapSandboxedProcessLauncher.endedEmbeddedControl(process);
    var live = new ManagedEmbeddedTerminal(() -> EmbeddedTerminalState.RUNNING, () -> {}, () -> true);

    assertThatThrownBy(() -> BwrapSandboxedProcessLauncher.refuseAnEmbeddedRootThatEnded(Optional.of(ended), process))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the embedded terminal's root, bwrap pid " + process.pid() + ", ended after warden captured its init and"
            + " before warden let the payload go, so warden let no payload go");
    BwrapSandboxedProcessLauncher.refuseAnEmbeddedRootThatEnded(Optional.of(live), process);
    BwrapSandboxedProcessLauncher.refuseAnEmbeddedRootThatEnded(Optional.empty(), process);
  }

  @Test
  void anUnverifiableLiveBackendIsRefusedAfterTheBoundInsteadOfAdoptingItsPid() {
    StubProcess process = new StubProcess();
    process.waits.clear();
    process.waits.add(false);
    assertThatThrownBy(() -> BwrapSandboxedProcessLauncher.endedEmbeddedControl(process))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("identity was lost");
  }

  @Test
  void interruptionWhileResolvingTheEndedBackendRefusesAsAnInterruptedLaunchAndKeepsTheFlag() {
    StubProcess process = new StubProcess();
    process.interruptNext = true;
    try {
      assertThatThrownBy(() -> BwrapSandboxedProcessLauncher.endedEmbeddedControl(process))
          .isInstanceOf(SandboxLaunchInterruptedException.class)
          .hasCauseInstanceOf(InterruptedException.class);
      assertThat(Thread.currentThread()
          .isInterrupted())
          .isTrue();
    } finally {
      Thread.interrupted();
    }
  }
}
