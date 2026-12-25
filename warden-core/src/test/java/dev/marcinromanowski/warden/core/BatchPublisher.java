package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;

final class BatchPublisher implements Flow.Publisher<List<ByteBuffer>> {

  private final Deque<byte[]> batches;
  private final CompletableFuture<Void> firstRequest = new CompletableFuture<>();
  private boolean ends;
  private long subscribeDelayMillis;
  private boolean sleepsInSubscribe;
  private final List<Thread> threads = new CopyOnWriteArrayList<>();
  private final CountDownLatch cancelled = new CountDownLatch(1);
  private Flow.Subscriber<? super List<ByteBuffer>> subscriber;
  private long outstanding;
  private long mostOutstanding;
  private boolean completed;
  private int subscriptions;
  private int cancellations;

  private BatchPublisher(List<byte[]> batches, boolean ends) {
    this.batches = new ArrayDeque<>(batches);
    this.ends = ends;
  }

  static BatchPublisher of(byte[]... batches) {
    return new BatchPublisher(List.of(batches), true);
  }

  static BatchPublisher silentAfter(byte[]... batches) {
    return new BatchPublisher(List.of(batches), false);
  }

  static BatchPublisher sleepingInSubscribe(byte[]... batches) {
    BatchPublisher publisher = new BatchPublisher(List.of(batches), true);
    publisher.sleepsInSubscribe = true;
    return publisher;
  }

  static BatchPublisher subscribedLater(long delayMillis, byte[]... batches) {
    BatchPublisher publisher = new BatchPublisher(List.of(batches), true);
    publisher.subscribeDelayMillis = delayMillis;
    return publisher;
  }

  @Override
  public void subscribe(Flow.Subscriber<? super List<ByteBuffer>> given) {
    threads.add(Thread.currentThread());
    if (sleepsInSubscribe) {
      try {
        Thread.sleep(1);
      } catch (InterruptedException interrupted) {
        throw new IllegalStateException("interrupted while subscribing", interrupted);
      }
    }
    synchronized (this) {
      subscriptions++;
      subscriber = given;
    }
    Flow.Subscription subscription = new Flow.Subscription() {
      @Override
      public void request(long more) {
        threads.add(Thread.currentThread());
        firstRequest.complete(null);
        synchronized (BatchPublisher.this) {
          outstanding += more;
          mostOutstanding = Math.max(mostOutstanding, outstanding);
        }
        deliver();
      }

      @Override
      public void cancel() {
        threads.add(Thread.currentThread());
        synchronized (BatchPublisher.this) {
          cancellations++;
        }
        cancelled.countDown();
      }
    };
    if (subscribeDelayMillis > 0) {
      CompletableFuture.delayedExecutor(subscribeDelayMillis, TimeUnit.MILLISECONDS)
          .execute(() -> given.onSubscribe(subscription));
      return;
    }
    given.onSubscribe(subscription);
  }

  private void deliver() {
    while (true) {
      byte[] next;
      boolean complete;
      synchronized (this) {
        complete = batches.isEmpty() && ends && !completed;
        next = outstanding > 0 && !batches.isEmpty() ? batches.poll() : null;
        if (next != null) {
          outstanding--;
        }
        completed |= complete;
      }
      if (next != null) {
        subscriber.onNext(List.of(ByteBuffer.wrap(next)));
        continue;
      }
      if (complete) {
        subscriber.onComplete();
      }
      return;
    }
  }

  void finish(byte[] last) {
    synchronized (this) {
      batches.add(last);
      ends = true;
    }
    deliver();
  }

  CompletableFuture<Void> firstRequest() {
    return firstRequest;
  }

  synchronized long mostOutstanding() {
    return mostOutstanding;
  }

  synchronized int subscriptions() {
    return subscriptions;
  }

  synchronized int cancellations() {
    return cancellations;
  }

  boolean cancelled() {
    return cancelled.getCount() == 0;
  }

  CountDownLatch cancellation() {
    return cancelled;
  }

  List<Thread> threads() {
    return List.copyOf(threads);
  }
}
