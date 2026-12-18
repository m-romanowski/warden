package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class MacOsSessionBoundsTest {

  @Test
  void noControlPlanePortWaitIsLeftToDerive() {
    assertThatThrownBy(() -> Class.forName(MacOsSessionBounds.class.getPackageName() + ".ControlPlanePortWait"))
        .isInstanceOf(ClassNotFoundException.class);
  }
}
