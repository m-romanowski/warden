package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

@EnabledOnOs(OS.MAC)
class SandboxControlPlaneBindGuardOrderTest {

  private static final SandboxTimeouts TIMEOUTS = SandboxTimeouts.defaults()
      .withBindGuardPollInterval(Duration.ofMillis(50));
  private static final int PORT = 9;

  private Process listener;

  @AfterEach
  void stopTheListener() {
    if (listener != null) {
      listener.destroyForcibly();
    }
  }

  @Test
  void decisionPrecedesEveryLineTheDestroyCauses() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    List<String> delivered = new CopyOnWriteArrayList<>();
    SessionOutbox outbox = TestOutboxes.handedOver(delivered::add, TIMEOUTS);
    Consumer<String> events = outbox.sink(LineClass.EVENT);

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.guarding(listener::pid, PORT, () -> {
      events.accept("cleanup");
      listener.destroyForcibly();
    }, outbox.guardSinks(), askedPort -> List.of(new PortListener("*")), TIMEOUTS)) {
      awaitLines(delivered, 3);
    }

    assertThat(List.copyOf(delivered).subList(0, 3))
        .satisfiesExactly(
            decision -> assertThat(decision)
                .startsWith("control-plane port " + PORT + " is bound to a non-loopback address"),
            cleanup -> assertThat(cleanup)
                .isEqualTo("cleanup"),
            outcome -> assertThat(outcome)
                .startsWith("control-plane bind guard acted on port " + PORT + "."));
  }

  @Test
  void decisionPrecedesTheClosesOwnDestroy() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    List<String> delivered = new CopyOnWriteArrayList<>();
    SessionOutbox outbox = TestOutboxes.handedOver(delivered::add, TIMEOUTS);
    Consumer<String> events = outbox.sink(LineClass.EVENT);
    CountDownLatch acted = new CountDownLatch(1);
    CountDownLatch released = new CountDownLatch(1);
    List<String> destroyedOn = new CopyOnWriteArrayList<>();
    SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.guarding(listener::pid, PORT, () -> {
      destroyedOn.add(Thread.currentThread()
          .getName());
      events.accept("cleanup");
    }, outbox.guardSinks(), askedPort -> List.of(new PortListener("*")), TIMEOUTS,
        new GuardSeams(GuardClock.SYSTEM, new HeldGuardActs(acted, released)));
    OutboxRig.await(acted);

    Thread close = OutboxRig.started("close", guard::close);
    awaitSize(destroyedOn, 1);
    released.countDown();

    assertThat(OutboxRig.joined(close))
        .isTrue();
    assertThat(destroyedOn)
        .containsExactly("close");
    awaitLines(delivered, 3);
    assertThat(List.copyOf(delivered).subList(0, 3))
        .satisfiesExactly(
            decision -> assertThat(decision)
                .startsWith("control-plane port " + PORT + " is bound to a non-loopback address"),
            cleanup -> assertThat(cleanup)
                .isEqualTo("cleanup"),
            outcome -> assertThat(outcome)
                .startsWith("control-plane bind guard acted on port " + PORT + "."));
  }

  @Test
  void outcomeNamesFinishedDestroyWhenTheSinkRefusesTheCleanupLine() throws Exception {
    listener = TestProcesses.start(List.of("/bin/sleep", "60"));
    List<String> delivered = new CopyOnWriteArrayList<>();
    SessionOutbox outbox = TestOutboxes.handedOver(line -> {
      if (line.equals("cleanup")) {
        throw new IllegalStateException("the sink refused the cleanup line");
      }
      delivered.add(line);
    }, TIMEOUTS);
    Consumer<String> events = outbox.sink(LineClass.EVENT);
    Thread.UncaughtExceptionHandler before = Thread.getDefaultUncaughtExceptionHandler();
    Thread.setDefaultUncaughtExceptionHandler((thread, failure) -> {});

    try (SandboxControlPlaneBindGuard guard = SandboxControlPlaneBindGuard.guarding(listener::pid, PORT, () -> {
      events.accept("cleanup");
      listener.destroyForcibly();
    }, outbox.guardSinks(), askedPort -> List.of(new PortListener("*")), TIMEOUTS)) {
      awaitLines(delivered, 2);
    } finally {
      Thread.setDefaultUncaughtExceptionHandler(before);
    }

    assertThat(delivered.get(1))
        .contains("Destroying the process tree of pid=" + listener.pid() + ".")
        .doesNotContain("failed");
    assertThat(listener.waitFor(5, TimeUnit.SECONDS))
        .isTrue();
  }

  private static void awaitSize(List<String> list, int count) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
    while (list.size() < count && System.nanoTime() < deadline) {
      Thread.sleep(5);
    }
  }

  private static void awaitLines(List<String> delivered, int count) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
    while (delivered.size() < count && System.nanoTime() < deadline) {
      Thread.sleep(20);
    }
    assertThat(delivered.size())
        .isGreaterThanOrEqualTo(count);
  }
}
