package dev.marcinromanowski.warden.core;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.eclipse.jetty.server.internal.HttpConnection;
import org.eclipse.jetty.util.thread.QueuedThreadPool;

final class HeldCompletionPool extends QueuedThreadPool {

  final CountDownLatch secondAnswered = new CountDownLatch(1);
  final CountDownLatch released = new CountDownLatch(1);
  final AtomicBoolean heldInTime = new AtomicBoolean();
  private final AtomicBoolean held = new AtomicBoolean();
  private final long waitSeconds;

  HeldCompletionPool(long waitSeconds) {
    this.waitSeconds = waitSeconds;
  }

  @Override
  public void execute(Runnable job) {
    boolean hold = job instanceof HttpConnection && held.compareAndSet(false, true);
    super.execute(job);
    if (hold) {
      try {
        heldInTime.set(secondAnswered.await(waitSeconds, TimeUnit.SECONDS));
      } catch (InterruptedException interrupted) {
        Thread.currentThread()
            .interrupt();
      } finally {
        released.countDown();
      }
    }
  }
}
