package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class ProcInfoBackendExitTest {

  private static final int BACKEND = 4242;

  @Test
  void anotherUniqueIdUnderTheSamePidReadsEnded() {
    ScriptedProcessReads reads = new ScriptedProcessReads(running(100), running(100), running(101));
    BackendExit exit = ProcInfoBackendExit.at(BACKEND, reads);

    boolean first = exit.ended();
    boolean second = exit.ended();

    assertThat(first)
        .isFalse();
    assertThat(second)
        .isTrue();
  }

  @Test
  void zombieUnderTheSameIdentityReadsEnded() {
    ScriptedProcessReads reads = new ScriptedProcessReads(running(100), running(100),
        MacOsProcessRead.answered(new MacOsProcessSnapshot(BACKEND, 501, 5, 100, 1)));
    BackendExit exit = ProcInfoBackendExit.at(BACKEND, reads);

    boolean first = exit.ended();
    boolean second = exit.ended();

    assertThat(first)
        .isFalse();
    assertThat(second)
        .isTrue();
  }

  @Test
  void backendGoneBeforeTheFirstReadReadsEnded() {
    BackendExit exit = ProcInfoBackendExit.at(BACKEND, new ScriptedProcessReads(MacOsProcessRead.gone()));

    assertThat(exit.ended())
        .isTrue();
  }

  private static MacOsProcessRead running(long uniqueId) {
    return MacOsProcessRead.answered(new MacOsProcessSnapshot(BACKEND, 501, 2, uniqueId, 1));
  }
}
