package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

class ProcessBackendExitTest {

  @Test
  void processThatEndsDuringTheListingGivesNoDescendants() {
    AtomicBoolean alive = new AtomicBoolean(true);
    StubProcessHandle descendant = new StubProcessHandle();
    ScriptedProcess process = new ScriptedProcess(alive::get, () -> {
      alive.set(false);
      return Stream.of(descendant);
    });

    assertThat(BackendExit.of(process)
        .descendants())
        .isEmpty();
  }

  @Test
  void processWhoseHandleReadsEndedWhileItsProcessStillReadsAliveGivesNoDescendants() {
    ScriptedProcess process = new ScriptedProcess(true, () -> Stream.of(new StubProcessHandle()))
        .handleReadsAlive(() -> false);

    assertThat(BackendExit.of(process)
        .descendants())
        .isEmpty();
  }

  @Test
  void processAliveAfterTheListingGivesItsDescendants() {
    StubProcessHandle descendant = new StubProcessHandle();
    ScriptedProcess process = new ScriptedProcess(true, () -> Stream.of(descendant));

    assertThat(BackendExit.of(process)
        .descendants())
        .containsExactly(descendant);
  }

  @Test
  void stopWhoseLaterConfirmsFailRecordsThatFailureOnceAndStillForcesTheHandleItObservedFirst() {
    StubProcessHandle descendant = new StubProcessHandle();
    descendant.alive = true;
    IllegalStateException unreadable = new IllegalStateException("the handle's liveness is unreadable");
    AtomicInteger confirms = new AtomicInteger();
    ScriptedProcess process = new ScriptedProcess(true, () -> Stream.of(descendant))
        .handleReadsAlive(() -> {
          if (confirms.getAndIncrement() > 0) {
            throw unreadable;
          }
          return true;
        });

    Throwable thrown = catchThrowable(() -> SessionProcessTermination.stop(BackendExit.of(process), Duration.ofMillis(20)));

    assertThat(confirms)
        .hasValueGreaterThan(1);
    assertThat(thrown)
        .isSameAs(unreadable);
    assertThat(thrown.getSuppressed())
        .isEmpty();
    assertThat(descendant.forced)
        .isPositive();
    assertThat(process.killed)
        .hasPositiveValue();
  }

  @Test
  void stopWhoseEveryConfirmFailsNeverObservesTheDescendantAndLeavesItUnforced() {
    StubProcessHandle descendant = new StubProcessHandle();
    descendant.alive = true;
    IllegalStateException unreadable = new IllegalStateException("the handle's liveness is unreadable");
    AtomicInteger confirms = new AtomicInteger();
    ScriptedProcess process = new ScriptedProcess(true, () -> Stream.of(descendant))
        .handleReadsAlive(() -> {
          confirms.incrementAndGet();
          throw unreadable;
        });

    Throwable thrown = catchThrowable(() -> SessionProcessTermination.stop(BackendExit.of(process), Duration.ofMillis(20)));

    assertThat(confirms)
        .hasValueGreaterThan(1);
    assertThat(thrown)
        .isSameAs(unreadable);
    assertThat(descendant.forced)
        .isZero();
    assertThat(descendant.graceful)
        .isZero();
    assertThat(process.killed)
        .hasPositiveValue();
  }

  @Test
  void stopWhoseOnlyTheFirstConfirmFailsObservesTheDescendantAtTheNextListingAndForcesIt() {
    StubProcessHandle descendant = new StubProcessHandle();
    descendant.alive = true;
    IllegalStateException unreadable = new IllegalStateException("the handle's liveness is unreadable");
    AtomicInteger confirms = new AtomicInteger();
    ScriptedProcess process = new ScriptedProcess(true, () -> Stream.of(descendant))
        .handleReadsAlive(() -> {
          if (confirms.getAndIncrement() == 0) {
            throw unreadable;
          }
          return true;
        });

    Throwable thrown = catchThrowable(() -> SessionProcessTermination.stop(BackendExit.of(process), Duration.ofMillis(20)));

    assertThat(descendant.forced)
        .isPositive();
    assertThat(descendant.graceful)
        .isZero();
    assertThat(confirms)
        .hasValueGreaterThan(1);
    assertThat(thrown)
        .isSameAs(unreadable);
  }

  @Test
  void confirmThatCannotBeReadDropsTheListAndThrows() {
    IllegalStateException unreadable = new IllegalStateException("the handle's liveness is unreadable");
    ScriptedProcess process = new ScriptedProcess(true, () -> Stream.of(new StubProcessHandle()))
        .handleReadsAlive(() -> {
          throw unreadable;
        });

    assertThat(catchThrowable(() -> BackendExit.of(process)
        .descendants()))
        .isSameAs(unreadable);
  }
}
