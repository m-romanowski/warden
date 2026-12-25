package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Flow;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

final class PushedBody implements Flow.Publisher<List<ByteBuffer>> {

  private static final long WAIT_SECONDS = 10;

  private final Semaphore demand = new Semaphore(0);
  private final CountDownLatch cancelled = new CountDownLatch(1);
  private volatile Flow.Subscriber<? super List<ByteBuffer>> subscriber;

  @Override
  public void subscribe(Flow.Subscriber<? super List<ByteBuffer>> given) {
    subscriber = given;
    given.onSubscribe(new Flow.Subscription() {
      @Override
      public void request(long more) {
        demand.release(Math.toIntExact(more));
      }

      @Override
      public void cancel() {
        cancelled.countDown();
      }
    });
  }

  boolean awaitDemand() throws InterruptedException {
    return demand.tryAcquire(WAIT_SECONDS, TimeUnit.SECONDS);
  }

  void push(byte[] batch) {
    subscriber.onNext(List.of(ByteBuffer.wrap(batch)));
  }

  void complete() {
    subscriber.onComplete();
  }

  void fail(Throwable failure) {
    subscriber.onError(failure);
  }

  CountDownLatch cancellation() {
    return cancelled;
  }
}
