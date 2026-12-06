package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.EmbeddedTerminalState;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class ManagedEmbeddedTerminalTest {
  @Test
  void continuationDoesNotInventRunningStateBeforeTheKernelObservationChanges() {
    AtomicInteger resumed = new AtomicInteger();
    var terminal = new ManagedEmbeddedTerminal(() -> EmbeddedTerminalState.STOPPED, resumed::incrementAndGet, () -> true);
    terminal.resume();
    assertThat(resumed.get())
        .isEqualTo(1);
    assertThat(terminal.state())
        .isEqualTo(EmbeddedTerminalState.STOPPED);
  }

  @Test
  void closeContinuesTheGroupOnceAndInvalidatesEveryLaterResume() {
    AtomicInteger resumed = new AtomicInteger();
    AtomicBoolean alive = new AtomicBoolean(true);
    var terminal = new ManagedEmbeddedTerminal(() -> EmbeddedTerminalState.STOPPED, resumed::incrementAndGet, alive::get);
    terminal.beforeClose();
    terminal.beforeClose();
    assertThat(resumed.get())
        .isEqualTo(1);
    assertThatThrownBy(terminal::resume)
        .isInstanceOf(IllegalStateException.class);
    assertThat(terminal.state())
        .isEqualTo(EmbeddedTerminalState.UNAVAILABLE);
    alive.set(false);
    assertThat(terminal.state())
        .isEqualTo(EmbeddedTerminalState.EXITED);
  }

  @Test
  void continuationFailureDuringCloseKeepsThePublicResumePathClosed() {
    var terminal = new ManagedEmbeddedTerminal(() -> EmbeddedTerminalState.STOPPED, () -> {
      throw new IllegalStateException("lost control");
    }, () -> true);
    assertThatThrownBy(terminal::beforeClose)
        .hasMessage("lost control");
    assertThatThrownBy(terminal::resume)
        .hasMessageContaining("closed");
  }

  @Test
  void observationFailureAndEndedPayloadRemainDistinct() {
    AtomicBoolean alive = new AtomicBoolean(true);
    var terminal = new ManagedEmbeddedTerminal(() -> {
      throw new IllegalStateException("monitor unavailable");
    }, () -> {}, alive::get);
    assertThat(terminal.state())
        .isEqualTo(EmbeddedTerminalState.UNAVAILABLE);
    alive.set(false);
    assertThat(terminal.state())
        .isEqualTo(EmbeddedTerminalState.EXITED);
    assertThatThrownBy(terminal::resume)
        .isInstanceOf(IllegalStateException.class);
  }
}
