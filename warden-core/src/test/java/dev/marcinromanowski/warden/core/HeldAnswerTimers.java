package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;
import org.eclipse.jetty.util.thread.ScheduledExecutorScheduler;

final class HeldAnswerTimers extends ScheduledExecutorScheduler {

  static final Duration ANSWER_TIMEOUT = Duration.ofMinutes(7);
  private static final Task ALREADY_UNDER_WAY = () -> false;

  private final Queue<Runnable> held = new ConcurrentLinkedQueue<>();

  @Override
  public Task schedule(Runnable task, long delay, TimeUnit unit) {
    if (unit.toMillis(delay) != ANSWER_TIMEOUT.toMillis()) {
      return super.schedule(task, delay, unit);
    }
    held.add(task);
    return ALREADY_UNDER_WAY;
  }

  void fire() {
    held.remove()
        .run();
  }
}
