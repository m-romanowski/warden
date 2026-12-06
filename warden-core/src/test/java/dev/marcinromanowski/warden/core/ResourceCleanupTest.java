package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class ResourceCleanupTest {

  @Test
  void cleanupClearsEachInterruptUntilEveryStepFinishesAndKeepsThePrimaryFailure() {
    IllegalStateException primary = new IllegalStateException("primary");
    LinkageError secondary = new LinkageError("secondary");
    List<Integer> released = new ArrayList<>();
    try {
      Thread.currentThread()
          .interrupt();
      ResourceCleanup.afterFailure(primary,
          () -> {
            assertThat(Thread.currentThread()
                .isInterrupted())
                .isFalse();
            released.add(1);
            Thread.currentThread()
                .interrupt();
            throw secondary;
          },
          () -> {
            assertThat(Thread.currentThread()
                .isInterrupted())
                .isFalse();
            released.add(2);
          });

      assertThat(released)
          .containsExactly(1, 2);
      assertThat(primary.getSuppressed())
          .containsExactly(secondary);
      assertThat(Thread.currentThread()
          .isInterrupted())
          .isTrue();
    } finally {
      Thread.interrupted();
    }
  }

  @Test
  void anInterruptConsumedByTheReleaseStepIsRestoredAfterTheRemainingReleases() {
    IllegalStateException failure = new IllegalStateException("release interrupted", new InterruptedException());
    List<Integer> released = new ArrayList<>();
    try {
      assertThatThrownBy(() -> ResourceCleanup.runAll(
          () -> {
            throw failure;
          },
          () -> released.add(1)))
          .isSameAs(failure);
      assertThat(released)
          .containsExactly(1);
      assertThat(Thread.currentThread()
          .isInterrupted())
          .isTrue();
    } finally {
      Thread.interrupted();
    }
  }
}
