package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxShuttingDownException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.LockSupport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class MacOsSessionRegistryTest {

  private static final Duration SLACK = Duration.ofMillis(900);
  private static final Duration REGISTRY_HELD = Duration.ofMillis(1500);

  private final List<Thread> added = new CopyOnWriteArrayList<>();
  private final List<Thread> removed = new CopyOnWriteArrayList<>();
  private final CountDownLatch released = new CountDownLatch(1);

  @AfterEach
  void releaseTheStuckWorkers() {
    released.countDown();
  }

  @Test
  void theFirstEntryAddsTheHookAndTheLastToLeaveRemovesIt() {
    MacOsSessionRegistry registry = new MacOsSessionRegistry(recording());
    ShutdownEntryDouble first = entry(Duration.ofSeconds(1));
    ShutdownEntryDouble second = entry(Duration.ofSeconds(1));

    registry.enterTheHostStart(first);
    registry.enterTheHostStart(second);
    registry.leave(first);

    assertThat(added)
        .hasSize(1);
    assertThat(removed)
        .isEmpty();

    registry.leave(second);

    assertThat(removed)
        .containsExactlyElementsOf(added);

    registry.enterTheHostStart(entry(Duration.ofSeconds(1)));

    assertThat(added)
        .hasSize(2)
        .doesNotHaveDuplicates();
  }

  @Test
  void anEntryThatLeavesTwiceOrNeverEnteredRemovesNothing() {
    MacOsSessionRegistry registry = new MacOsSessionRegistry(recording());
    ShutdownEntryDouble held = entry(Duration.ofSeconds(1));
    registry.enterTheHostStart(held);

    registry.leave(entry(Duration.ofSeconds(1)));

    assertThat(removed)
        .isEmpty();

    registry.leave(held);
    registry.leave(held);

    assertThat(removed)
        .hasSize(1);
  }

  @Test
  void anIllegalStateFromRemovingTheHookIsIgnored() {
    MacOsSessionRegistry registry = new MacOsSessionRegistry(new ShutdownHooks(added::add, hook -> {
      throw new IllegalStateException("Shutdown in progress");
    }));
    ShutdownEntryDouble held = entry(Duration.ofSeconds(1));
    registry.enterTheHostStart(held);

    Throwable thrown = catchThrowable(() -> registry.leave(held));

    assertThat(thrown)
        .isNull();
  }

  @Test
  void anIllegalStateFromAddingTheHookRefusesThisEntryAndEveryLaterOne() {
    MacOsSessionRegistry registry = new MacOsSessionRegistry(new ShutdownHooks(hook -> {
      throw new IllegalStateException("Shutdown in progress");
    }, removed::add));

    assertThatThrownBy(() -> registry.enterTheHostStart(entry(Duration.ofSeconds(1))))
        .isInstanceOf(SandboxShuttingDownException.class)
        .hasNoSuppressedExceptions();
    assertThatThrownBy(() -> registry.enterTheHostStart(entry(Duration.ofSeconds(1))))
        .isInstanceOf(SandboxShuttingDownException.class);
    assertThat(removed)
        .isEmpty();
  }

  @Test
  void anEntryAfterTheHookBeganIsRefusedAndAddsNoHook() throws Exception {
    MacOsSessionRegistry registry = new MacOsSessionRegistry(recording());
    registry.enterTheHostStart(entry(Duration.ofSeconds(1)));
    Thread hook = added.getFirst();

    hook.start();
    hook.join();

    assertThatThrownBy(() -> registry.enterTheHostStart(entry(Duration.ofSeconds(1))))
        .isInstanceOf(SandboxShuttingDownException.class);
    assertThat(added)
        .hasSize(1);
  }

  @Test
  void hookWithStuckWorkersBehindaHeldRegistryReturnsWithinTheLongestShutdownWaitOfItsEntriesFromItsEntry() throws Exception {
    MacOsSessionRegistry registry = new MacOsSessionRegistry(recording());
    ShutdownEntryDouble shorter = stuck(Duration.ofSeconds(1));
    ShutdownEntryDouble longer = stuck(Duration.ofSeconds(3));
    registry.enterTheHostStart(shorter);
    registry.enterTheHostStart(longer);
    Thread hook = added.getFirst();

    long started;
    Thread.State whileHeld;
    synchronized (registry) {
      started = System.nanoTime();
      hook.start();
      whileHeld = awaitBlocked(hook);
      long heldUntil = started + REGISTRY_HELD.toNanos();
      while (heldUntil - System.nanoTime() > 0) {
        LockSupport.parkNanos(heldUntil - System.nanoTime());
      }
    }
    hook.join(Duration.ofSeconds(20));
    Duration took = Duration.ofNanos(System.nanoTime() - started);
    System.out.println("hook with two stuck workers behind a registry held for " + REGISTRY_HELD + " returned after " + took);

    assertThat(whileHeld)
        .isEqualTo(Thread.State.BLOCKED);
    assertThat(hook.isAlive())
        .isFalse();
    assertThat(took)
        .isGreaterThanOrEqualTo(Duration.ofSeconds(3))
        .isLessThanOrEqualTo(Duration.ofSeconds(3)
            .plus(SLACK));
    assertThat(shorter.closes())
        .containsExactly("closed on warden-shutdown-close");
    assertThat(longer.closes())
        .containsExactly("closed on warden-shutdown-close");
  }

  @Test
  void hookInterruptedWhileItWaitsForaStuckWorkerStillWaitsItsShutdownWaitAndKeepsTheInterrupt() throws Exception {
    MacOsSessionRegistry registry = new MacOsSessionRegistry(recording());
    registry.enterTheHostStart(stuck(Duration.ofSeconds(2)));
    Thread hook = added.getFirst();
    AtomicBoolean interruptedAtTheEnd = new AtomicBoolean();
    Thread runner = new Thread(() -> {
      hook.run();
      interruptedAtTheEnd.set(Thread.currentThread()
          .isInterrupted());
    });

    final long started = System.nanoTime();
    runner.start();
    LockSupport.parkNanos(Duration.ofMillis(300)
        .toNanos());
    runner.interrupt();
    runner.join(Duration.ofSeconds(10));
    Duration took = Duration.ofNanos(System.nanoTime() - started);

    assertThat(runner.isAlive())
        .isFalse();
    assertThat(took)
        .isGreaterThanOrEqualTo(Duration.ofSeconds(2));
    assertThat(interruptedAtTheEnd)
        .isTrue();
  }

  @Test
  void hookReturnsOnceEveryWorkerReturnedWellBeforeItsShutdownWait() throws Exception {
    MacOsSessionRegistry registry = new MacOsSessionRegistry(recording());
    ShutdownEntryDouble quick = entry(Duration.ofSeconds(30));
    registry.enterTheHostStart(quick);
    registry.enterTheHostStart(entry(Duration.ofSeconds(30)));
    Thread hook = added.getFirst();

    long started = System.nanoTime();
    hook.start();
    hook.join(Duration.ofSeconds(40));
    Duration took = Duration.ofNanos(System.nanoTime() - started);

    assertThat(hook.isAlive())
        .isFalse();
    assertThat(took)
        .isLessThan(Duration.ofSeconds(5));
    assertThat(quick.closes())
        .containsExactly("closed on warden-shutdown-close");
  }

  @Test
  void hookRunsEachEntryOnItsOwnDaemonWorkerAndaThrowingCloseEndsOnlyItsWorker() throws Exception {
    MacOsSessionRegistry registry = new MacOsSessionRegistry(recording());
    ShutdownEntryDouble throwing = new ShutdownEntryDouble(Duration.ofSeconds(5), () -> {
      throw new IllegalStateException("the close failed");
    });
    ShutdownEntryDouble other = entry(Duration.ofSeconds(5));
    registry.enterTheHostStart(throwing);
    registry.enterTheHostStart(other);
    Thread hook = added.getFirst();

    hook.start();
    hook.join(Duration.ofSeconds(10));

    assertThat(hook.isAlive())
        .isFalse();
    assertThat(throwing.workers())
        .singleElement()
        .satisfies(worker -> assertThat(worker.isDaemon())
            .isTrue());
    assertThat(other.workers())
        .singleElement()
        .isNotSameAs(throwing.workers()
            .getFirst());
    assertThat(other.closes())
        .containsExactly("closed on warden-shutdown-close");
  }

  @Test
  void hookOverAnEmptyRegistryReturnsAtOnce() throws Exception {
    MacOsSessionRegistry registry = new MacOsSessionRegistry(recording());
    ShutdownEntryDouble held = entry(Duration.ofSeconds(1));
    registry.enterTheHostStart(held);
    Thread hook = added.getFirst();
    registry.leave(held);

    long started = System.nanoTime();
    hook.start();
    hook.join(Duration.ofSeconds(10));

    assertThat(Duration.ofNanos(System.nanoTime() - started))
        .isLessThan(Duration.ofSeconds(1));
    assertThat(held.closes())
        .isEmpty();
  }

  private static Thread.State awaitBlocked(Thread thread) {
    MonotonicDeadline deadline = MonotonicDeadline.after(Duration.ofSeconds(10));
    while (thread.getState() != Thread.State.BLOCKED && deadline.ahead()) {
      LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(5));
    }
    return thread.getState();
  }

  private ShutdownHooks recording() {
    return new ShutdownHooks(added::add, removed::add);
  }

  private static ShutdownEntryDouble entry(Duration shutdownWait) {
    return new ShutdownEntryDouble(shutdownWait, () -> {});
  }

  private ShutdownEntryDouble stuck(Duration shutdownWait) {
    return new ShutdownEntryDouble(shutdownWait, () -> {
      try {
        released.await(1, TimeUnit.MINUTES);
      } catch (InterruptedException interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    });
  }

  private static final class ShutdownEntryDouble implements MacOsShutdownEntry {

    private final Duration shutdownWait;
    private final Runnable close;
    private final List<String> closes = new CopyOnWriteArrayList<>();
    private final List<Thread> workers = new CopyOnWriteArrayList<>();

    private ShutdownEntryDouble(Duration shutdownWait, Runnable close) {
      this.shutdownWait = shutdownWait;
      this.close = close;
    }

    @Override
    public void closeAtShutdown() {
      workers.add(Thread.currentThread());
      closes.add("closed on " + Thread.currentThread()
          .getName());
      close.run();
    }

    @Override
    public Duration shutdownWait() {
      return shutdownWait;
    }

    private List<String> closes() {
      return new ArrayList<>(closes);
    }

    private List<Thread> workers() {
      return new ArrayList<>(workers);
    }
  }
}
