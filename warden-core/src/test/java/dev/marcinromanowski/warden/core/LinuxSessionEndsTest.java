package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class LinuxSessionEndsTest {

  private static final long SELF = ProcessHandle.current()
      .pid();
  private static final int DESCRIPTOR = RecordingPidfdBinding.DESCRIPTOR;

  @Test
  void jvmWithoutNativeAccessIsRefusedNamingTheFlagAndAllowBeforeAnythingIsLinked() {
    AtomicInteger linked = new AtomicInteger();
    SessionEndsEstablishment establishment = new SessionEndsEstablishment(() -> false, () -> {
      linked.incrementAndGet();
      return new RecordingPidfdBinding();
    });

    Throwable thrown = catchThrowable(establishment::obtain);

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("--enable-native-access=ALL-UNNAMED")
        .hasMessageContaining("--illegal-native-access=allow");
    assertThat(linked.get())
        .isZero();
  }

  @Test
  void warmUpOpenThatTheKernelDoesNotImplementIsRefusedNamingTheCallAndItsErrno() {
    RecordingPidfdBinding binding = new RecordingPidfdBinding()
        .opening(-Errno.ENOSYS);

    Throwable thrown = catchThrowable(() -> new SessionEndsEstablishment(() -> true, () -> binding)
        .obtain());

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("pidfd_open")
        .hasMessageContaining("ENOSYS");
  }

  @Test
  void warmUpThatFailsAtTheDescriptorLimitIsTriedAgainAtTheNextConstruction() {
    RecordingPidfdBinding binding = new RecordingPidfdBinding()
        .opening(-Errno.EMFILE);
    SessionEndsEstablishment establishment = new SessionEndsEstablishment(() -> true, () -> binding);

    Throwable first = catchThrowable(establishment::obtain);
    Throwable second = catchThrowable(establishment::obtain);

    assertThat(first)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("EMFILE");
    assertThat(second)
        .isNull();
  }

  @Test
  void warmUpThatTheKernelRefusesForGoodRefusesEveryLaterConstructionWithoutTryingAgain() {
    RecordingPidfdBinding binding = new RecordingPidfdBinding()
        .opening(-Errno.ENOSYS);
    SessionEndsEstablishment establishment = new SessionEndsEstablishment(() -> true, () -> binding);

    Throwable first = catchThrowable(establishment::obtain);
    Throwable second = catchThrowable(establishment::obtain);

    assertThat(second)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage(first.getMessage());
    assertThat(binding.callsOf("pidfd_open"))
        .isOne();
  }

  @Test
  void warmUpOpensSignalsPollsAndClosesItsOwnPidfdInThatOrder() {
    RecordingPidfdBinding binding = new RecordingPidfdBinding();

    new SessionEndsEstablishment(() -> true, () -> binding)
        .obtain();

    assertThat(binding.calls())
        .containsExactly("pidfd_open " + SELF, "pidfd_send_signal " + DESCRIPTOR + " 0", "poll " + DESCRIPTOR + " 0",
            "close " + DESCRIPTOR);
  }

  @ParameterizedTest
  @CsvSource({
      "pidfd_send_signal, -1, 0, 0, EPERM",
      "poll, 0, 1, 0, readable",
      "poll, 0, -22, 0, EINVAL",
      "close, 0, 0, -9, EBADF"
  })
  void warmUpStepThatFailsRefusesNamingItsCallAndStillClosesOnce(String call, int send, int poll, int close, String named) {
    RecordingPidfdBinding binding = new RecordingPidfdBinding()
        .sending(send)
        .polling(poll)
        .closing(close);

    Throwable thrown = catchThrowable(() -> new SessionEndsEstablishment(() -> true, () -> binding)
        .obtain());

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining(call)
        .hasMessageContaining(named);
    assertThat(binding.callsOf("close"))
        .isOne();
  }

  @Test
  void warmUpCloseInterruptedOnceCountsAsReleasedAndIsNeverRefused() {
    RecordingPidfdBinding binding = new RecordingPidfdBinding()
        .closing(-Errno.EINTR);
    SessionEndsEstablishment establishment = new SessionEndsEstablishment(() -> true, () -> binding);

    Throwable first = catchThrowable(establishment::obtain);
    Throwable second = catchThrowable(establishment::obtain);

    assertThat(first)
        .isNull();
    assertThat(second)
        .isNull();
  }

  @Test
  void warmUpCloseInterruptedIsCalledExactlyOnce() {
    RecordingPidfdBinding binding = new RecordingPidfdBinding()
        .closing(-Errno.EINTR, -Errno.EINTR, -Errno.EINTR);

    new SessionEndsEstablishment(() -> true, () -> binding)
        .obtain();

    assertThat(binding.callsOf("close"))
        .isOne();
  }
}
