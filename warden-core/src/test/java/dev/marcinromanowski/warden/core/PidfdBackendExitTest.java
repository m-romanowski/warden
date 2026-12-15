package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.util.Optional;
import org.junit.jupiter.api.Test;

class PidfdBackendExitTest {

  private static final int POLLIN = 0x1;

  @Test
  void pidfdWhoseSignalZeroFindsNoTaskGivesNoDescendantsOfItsPid() throws Exception {
    try (ShellWithChild shell = ShellWithChild.start()) {
      RecordingPidfdBinding reaped = new RecordingPidfdBinding()
          .sending(-Errno.ESRCH);
      BackendExit exit = PidfdBackendExit.open(shell.pid(), Optional.empty(), reaped);

      assertThat(exit.descendants())
          .isEmpty();
      assertThat(reaped.calls())
          .contains("pidfd_send_signal " + RecordingPidfdBinding.DESCRIPTOR + " 0");
    }
  }

  @Test
  void pidfdThatPollsEndedButStillHoldsItsTaskGivesTheDescendantsOfItsPid() throws Exception {
    try (ShellWithChild shell = ShellWithChild.start()) {
      RecordingPidfdBinding zombie = new RecordingPidfdBinding()
          .polling(POLLIN);
      BackendExit exit = PidfdBackendExit.open(shell.pid(), Optional.empty(), zombie);

      assertThat(exit.descendants())
          .containsExactly(shell.child());
    }
  }

  @Test
  void signalZeroRefusedWithAnotherErrnoThrowsItsRefusal() throws Exception {
    try (ShellWithChild shell = ShellWithChild.start()) {
      RecordingPidfdBinding refusing = new RecordingPidfdBinding()
          .sending(-Errno.EPERM);
      BackendExit exit = PidfdBackendExit.open(shell.pid(), Optional.empty(), refusing);

      assertThat(catchThrowable(exit::descendants))
          .isInstanceOf(PidfdRefusedException.class)
          .hasMessageContaining("pidfd_send_signal")
          .hasMessageContaining("EPERM");
    }
  }

  @Test
  void closedPidfdGivesNoDescendantsOfItsPid() throws Exception {
    try (ShellWithChild shell = ShellWithChild.start()) {
      RecordingPidfdBinding binding = new RecordingPidfdBinding();
      BackendExit exit = PidfdBackendExit.open(shell.pid(), Optional.empty(), binding);
      exit.close();

      assertThat(exit.descendants())
          .isEmpty();
      assertThat(binding.callsOf("pidfd_send_signal"))
          .isZero();
    }
  }

  @Test
  void pidfdThatReadsRunningGivesTheDescendantsOfItsPid() throws Exception {
    try (ShellWithChild shell = ShellWithChild.start()) {
      BackendExit exit = PidfdBackendExit.open(shell.pid(), Optional.empty(), new RecordingPidfdBinding());

      assertThat(exit.descendants())
          .containsExactly(shell.child());
    }
  }
}
