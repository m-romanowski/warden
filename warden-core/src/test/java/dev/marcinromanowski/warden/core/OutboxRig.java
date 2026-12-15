package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

final class OutboxRig {

  static final Duration D = Duration.ofSeconds(10);
  static final Duration DEADLOCK = Duration.ofSeconds(20);

  final OutboxManualClock clock = new OutboxManualClock();
  final List<String> calls = new CopyOnWriteArrayList<>();
  final List<Throwable> unattended = new CopyOnWriteArrayList<>();
  final List<Throwable> drainerHandled = new CopyOnWriteArrayList<>();
  final List<Throwable> defects = new CopyOnWriteArrayList<>();
  final List<Thread> drainers = new CopyOnWriteArrayList<>();
  final List<Thread> failureThreads = new CopyOnWriteArrayList<>();
  final Map<String, Runnable> onLine = new ConcurrentHashMap<>();
  final Map<String, Runnable> onClaim = new ConcurrentHashMap<>();
  final Map<String, Runnable> onReturn = new ConcurrentHashMap<>();
  volatile Consumer<Throwable> drainerHandler = drainerHandled::add;
  final SessionOutbox outbox;

  OutboxRig() {
    outbox = new SessionOutbox(this::deliver, D, new OutboxSeams(clock, drain -> {
      Thread drainer = Thread.ofVirtual()
          .name("drainer")
          .uncaughtExceptionHandler((_, failure) -> drainerHandler.accept(failure))
          .unstarted(drain);
      drainers.add(drainer);
      return drainer;
    }, failures -> {
      Thread thread = new Thread(() -> {
        try {
          failures.run();
        } catch (Throwable failure) {
          unattended.add(failure);
        }
      }, "failure");
      thread.setDaemon(true);
      failureThreads.add(thread);
      return thread;
    }, line -> onClaim.getOrDefault(line, () -> {})
        .run(), line -> onReturn.getOrDefault(line, () -> {})
        .run(), defects::add));
    clock.outbox = outbox;
  }

  private void deliver(String line) {
    calls.add("enter " + line + " on " + Thread.currentThread()
        .getName());
    try {
      onLine.getOrDefault(line, () -> {})
          .run();
    } finally {
      calls.add("exit " + line);
    }
  }

  List<String> delivered() {
    return calls.stream()
        .filter(call -> call.startsWith("enter "))
        .map(call -> call.substring("enter ".length(), call.lastIndexOf(" on ")))
        .toList();
  }

  void event(String line) {
    outbox.append(LineClass.EVENT, line);
  }

  void failOn(String line, RuntimeException failure) {
    onLine.put(line, () -> {
      throw failure;
    });
  }

  void holdOn(String line, CountDownLatch entered, CountDownLatch release) {
    onLine.put(line, () -> {
      entered.countDown();
      await(release);
    });
  }

  static void await(CountDownLatch latch) {
    try {
      if (!latch.await(DEADLOCK.toSeconds(), TimeUnit.SECONDS)) {
        throw new IllegalStateException("a latch never opened");
      }
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      throw new IllegalStateException(interrupted);
    }
  }

  static Thread started(String name, Runnable body) {
    Thread thread = new Thread(body, name);
    thread.setDaemon(true);
    thread.start();
    return thread;
  }

  static void awaitParked(Thread thread) throws InterruptedException {
    long deadline = System.nanoTime() + DEADLOCK.toNanos();
    while (thread.getState() != Thread.State.WAITING && thread.getState() != Thread.State.TERMINATED) {
      if (System.nanoTime() > deadline) {
        throw new IllegalStateException(thread.getName() + " never parked");
      }
      Thread.sleep(1);
    }
  }

  static boolean joined(Thread thread) throws InterruptedException {
    return thread.join(DEADLOCK);
  }
}
