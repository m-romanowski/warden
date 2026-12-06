package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class SessionGroupFailureTest {
  @Test
  void anEndedGroupCannotBeReopenedByBackendLiveness() {
    StubProcess backend = new StubProcess();
    List<String> signals = new ArrayList<>();
    MacOsSessionProcess session = new MacOsSessionProcess(backend, signal -> {
      signals.add(signal);
      backend.alive = false;
      return false;
    });
    assertThat(session.signalGroup("-0"))
        .isFalse();
    backend.alive = true;
    assertThat(session.signalGroup("-KILL"))
        .isFalse();
    assertThat(signals)
        .containsExactly("-0");
  }

  @Test
  void forceWaitProbesTheGroupWhileWaitingForHandles() {
    LateForceProcess payload = new LateForceProcess();
    payload.ignoresSigterm = true;
    List<String> signals = new ArrayList<>();
    MacOsSessionProcess session = new MacOsSessionProcess(payload, signal -> {
      signals.add(signal);
      return !signal.equals("-0") || signals.size() < 4;
    });
    SessionProcessTermination.stop(session, Duration.ofMillis(40));
    assertThat(signals)
        .contains("-KILL", "-0");
  }

  @Test
  void theReapedPayloadWithoutObservedMembersCannotAuthorizeSignalsToTheGroup() {
    StubProcess payload = new StubProcess();
    payload.alive = false;
    List<String> signals = new ArrayList<>();
    MacOsSessionProcess session = new MacOsSessionProcess(payload, signal -> {
      signals.add(signal);
      return false;
    });
    SessionProcessTermination.stop(session, Duration.ofMillis(10));
    assertThat(signals)
        .isEmpty();
  }

  @Test
  void failureOfTheGroupSignalCannotSkipAnyForcedHandleOrTheWait() {
    LateForceProcess payload = new LateForceProcess();
    payload.ignoresSigterm = true;
    StubProcessHandle child = new StubProcessHandle();
    child.alive = true;
    payload.handle.descendants.add(child);
    SandboxEstablishmentException primary = new SandboxEstablishmentException("session group signal refused");
    java.util.concurrent.atomic.AtomicInteger calls = new java.util.concurrent.atomic.AtomicInteger();
    MacOsSessionProcess session = new MacOsSessionProcess(payload, _ -> {
      calls.incrementAndGet();
      throw primary;
    });
    Throwable failure = catchThrowable(() -> SessionProcessTermination.stop(session, Duration.ofMillis(20)));
    assertThat(payload.forced)
        .isPositive();
    assertThat(child.forced)
        .isPositive();
    assertThat(failure)
        .isSameAs(primary);
    assertThat(calls.get())
        .isEqualTo(1);
  }

  @Test
  void retainedHandleExitIsNotDelayedUntilTheNextFullTreeScan() {
    List<Long> overheads = new ArrayList<>();
    for (int sample = 0; sample < 5; sample++) {
      StubProcess payload = new StubProcess();
      StubProcessHandle child = new StubProcessHandle();
      child.alive = true;
      payload.handle.descendants.add(child);
      long started = System.nanoTime();
      child.exitsAt = started + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(150);
      SessionProcessTermination.stop(payload, Duration.ofMillis(300));
      overheads.add((System.nanoTime() - started) / 1_000_000 - 150);
    }
    assertThat(overheads.stream().sorted().toList().get(2))
        .isLessThan(30L);
  }

  @Test
  void forcedTerminationHasItsOwnWaitAfterTheGraceHasExpired() {
    LateForceProcess payload = new LateForceProcess();
    payload.ignoresSigterm = true;
    SessionProcessTermination.stop(payload, Duration.ofMillis(100));
    assertThat(payload.isAlive())
        .isFalse();
  }

  @Test
  void theLivenessPollAddsLessThanThirtyMillisecondsToTheQuickExit() {
    List<Long> overheads = new ArrayList<>();
    for (int sample = 0; sample < 7; sample++) {
      QuickExitProcess payload = new QuickExitProcess();
      long start = System.nanoTime();
      SessionProcessTermination.stop(payload, Duration.ofMillis(250));
      overheads.add((System.nanoTime() - start) / 1_000_000 - 10);
    }
    assertThat(overheads.stream()
        .sorted()
        .toList()
        .get(3))
        .isLessThan(30L);
  }

}
