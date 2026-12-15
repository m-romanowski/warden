package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class HostProcessReachGuardTest {

  @Test
  void processStartedUnderTheJvmResolvesToItsHandle() {
    StubProcessHandle jvm = handle(100, Optional.empty());
    StubProcessHandle shell = handle(200, Optional.of(jvm));
    StubProcessHandle child = handle(300, Optional.of(shell));
    List<String> refused = new ArrayList<>();

    assertThat(HostProcessReachGuard.resolved(_ -> Optional.of(child), jvm, 300, refused))
        .containsSame(child);
    assertThat(refused)
        .isEmpty();
  }

  @Test
  void processOutsideTheJvmsTreeIsAnsweredNoneAndRecorded() {
    StubProcessHandle jvm = handle(100, Optional.empty());
    StubProcessHandle stranger = handle(300, Optional.of(handle(1, Optional.empty())));
    List<String> refused = new ArrayList<>();

    assertThat(HostProcessReachGuard.resolved(_ -> Optional.of(stranger), jvm, 300, refused))
        .isEmpty();
    assertThat(refused)
        .containsExactly("pid 300");
  }

  @Test
  void goneProcessIsAnsweredNoneAndNotRecorded() {
    List<String> refused = new ArrayList<>();

    assertThat(HostProcessReachGuard.resolved(_ -> Optional.empty(), handle(100, Optional.empty()), 300, refused))
        .isEmpty();
    assertThat(refused)
        .isEmpty();
  }

  @Test
  void unitRowsResolveThroughTheGuardSoTheJvmItselfIsRefusedAndTheRowFails() {
    Optional<ProcessHandle> jvm = PidResolution.handleOf(ProcessHandle.current()
        .pid());

    HostProcessReachGuard guard = new HostProcessReachGuard();
    Throwable failed = catchThrowable(() -> guard.afterEach(null));
    Throwable next = catchThrowable(() -> guard.afterEach(null));

    assertThat(jvm)
        .isEmpty();
    assertThat(failed)
        .isInstanceOf(AssertionError.class)
        .hasMessageContaining("pid " + ProcessHandle.current()
            .pid());
    assertThat(next)
        .isNull();
  }

  private static StubProcessHandle handle(long pid, Optional<ProcessHandle> parent) {
    StubProcessHandle handle = new StubProcessHandle();
    handle.pid = pid;
    handle.parent = parent;
    return handle;
  }
}
