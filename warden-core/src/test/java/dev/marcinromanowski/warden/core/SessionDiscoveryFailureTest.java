package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class SessionDiscoveryFailureTest {
  @Test
  void initialDiscoveryFailureCannotSkipRootAndGroupTermination() {
    StubProcess payload = new StubProcess();
    payload.ignoresSigterm = true;
    IllegalStateException primary = new IllegalStateException("initial process table unavailable");
    payload.handle.onDescendants = () -> {
      throw primary;
    };
    List<String> signals = new ArrayList<>();
    MacOsSessionProcess session = session(payload, signals);

    Throwable failure = catchThrowable(() -> SessionProcessTermination.stop(session, Duration.ofMillis(20)));

    assertThat(failure)
        .isSameAs(primary);
    assertThat(signals)
        .contains("-KILL");
    assertThat(payload.forced)
        .isPositive();
    assertThat(payload.isAlive())
        .isFalse();
  }

  @Test
  void laterDiscoveryErrorCannotDiscardKnownChildrenOrReplaceThePrimaryFailure() {
    StubProcess payload = new StubProcess();
    payload.ignoresSigterm = true;
    StubProcessHandle child = live();
    payload.handle.descendants.add(child);
    LinkageError primary = new LinkageError("later process table unavailable");
    IllegalStateException groupFailure = new IllegalStateException("group signal unavailable");
    AtomicInteger reads = new AtomicInteger();
    payload.handle.onDescendants = () -> {
      if (reads.incrementAndGet() >= 2) {
        throw primary;
      }
    };
    MacOsSessionProcess session = new MacOsSessionProcess(payload, _ -> {
      throw groupFailure;
    });

    Throwable failure = catchThrowable(() -> SessionProcessTermination.stop(session, Duration.ofMillis(20)));

    assertThat(failure)
        .isSameAs(primary);
    assertThat(failure.getSuppressed())
        .containsExactly(groupFailure);
    assertThat(child.forced)
        .isPositive();
    assertThat(payload.forced)
        .isPositive();
  }

  @Test
  void oneUnreadableHandleCannotSkipForcingTheOtherKnownHandles() {
    StubProcess payload = new StubProcess();
    payload.ignoresSigterm = true;
    StubProcessHandle unreadable = live();
    StubProcessHandle healthy = live();
    payload.handle.descendants.addAll(List.of(unreadable, healthy));
    IllegalStateException primary = new IllegalStateException("child liveness unavailable");
    payload.onDestroy = () -> unreadable.onIsAlive = () -> {
      throw primary;
    };

    Throwable failure = catchThrowable(() -> SessionProcessTermination.stop(payload, Duration.ofMillis(20)));

    assertThat(failure)
        .isSameAs(primary);
    assertThat(unreadable.forced)
        .isZero();
    assertThat(healthy.forced)
        .isPositive();
    assertThat(payload.forced)
        .isPositive();
  }

  @Test
  void rootLivenessFailureCannotSkipForcingKnownProcessesOrRestoringInterrupts() {
    StubProcess payload = new StubProcess();
    payload.ignoresSigterm = true;
    StubProcessHandle child = live();
    payload.handle.descendants.add(child);
    IllegalStateException primary = new IllegalStateException("root liveness unavailable");
    payload.onIsAlive = () -> {
      throw primary;
    };
    payload.onDestroy = () -> Thread.currentThread()
        .interrupt();
    try {
      Throwable failure = catchThrowable(() -> SessionProcessTermination.stop(payload, Duration.ofMillis(20)));
      assertThat(failure)
          .isSameAs(primary);
      assertThat(child.forced)
          .isPositive();
      assertThat(payload.forced)
          .isPositive();
      assertThat(Thread.currentThread()
          .isInterrupted())
          .isTrue();
    } finally {
      Thread.interrupted();
    }
  }

  @Test
  void endedRootsStillReportDiscoveryFailureWithoutAuthorizingGroupSignals() {
    StubProcess payload = new StubProcess();
    payload.alive = false;
    IllegalStateException primary = new IllegalStateException("ended process table unavailable");
    payload.handle.onDescendants = () -> {
      throw primary;
    };
    List<String> signals = new ArrayList<>();

    Throwable failure = catchThrowable(() -> SessionProcessTermination.stop(session(payload, signals), Duration.ofMillis(20)));

    assertThat(failure)
        .isSameAs(primary);
    assertThat(signals)
        .isEmpty();
    assertThat(payload.forced)
        .isZero();
  }

  private StubProcessHandle live() {
    StubProcessHandle handle = new StubProcessHandle();
    handle.alive = true;
    return handle;
  }

  private MacOsSessionProcess session(StubProcess payload, List<String> signals) {
    return new MacOsSessionProcess(payload, signal -> {
      signals.add(signal);
      return false;
    });
  }
}
