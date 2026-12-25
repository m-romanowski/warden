package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.concurrent.TimeUnit;
import org.eclipse.jetty.util.thread.ScheduledExecutorScheduler;

final class ThrowingGapTimers extends ScheduledExecutorScheduler {

  static final Duration GAP_TIMEOUT = Duration.ofMinutes(7);

  private final OneThrow throwing;

  ThrowingGapTimers(OneThrow throwing) {
    this.throwing = throwing;
  }

  @Override
  public Task schedule(Runnable task, long delay, TimeUnit unit) {
    if (unit.toMillis(delay) == GAP_TIMEOUT.toMillis()) {
      throwing.reached(ThrowsAt.THE_FIRST_GAP);
    }
    return super.schedule(task, delay, unit);
  }
}
