package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class LinuxProcStateTest {
  @Test
  void parsesNamesWithSpacesAndClosingParenthesesWithoutMovingIdentityFields() {
    LinuxProcState state = LinuxProcState.parse("100 (terminal ) name) T 11 100 100 123 100 0 0 0 0 0 0 0 0 0 0 0 0 0 456");
    assertThat(state.pid())
        .isEqualTo(100);
    assertThat(state.group())
        .isEqualTo(100);
    assertThat(state.session())
        .isEqualTo(100);
    assertThat(state.foreground())
        .isEqualTo(100);
    assertThat(state.birth())
        .isEqualTo(456);
    assertThat(state.stopped())
        .isTrue();
  }

  @Test
  void truncatedObservationsAreRefusedRatherThanReadAsRunning() {
    assertThatThrownBy(() -> LinuxProcState.parse("100 (terminal) R 11 100"))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
