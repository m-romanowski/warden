package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.BrokeredResponse;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.function.BiConsumer;

final class RecordingFuture extends CompletableFuture<BrokeredResponse> {

  private final boolean cancellable;
  private final List<Thread> cancelThreads = new CopyOnWriteArrayList<>();
  private final List<Thread> hookThreads = new CopyOnWriteArrayList<>();
  private final CountDownLatch cancelCalled = new CountDownLatch(1);

  RecordingFuture(boolean cancellable) {
    this.cancellable = cancellable;
  }

  @Override
  public boolean cancel(boolean mayInterruptIfRunning) {
    cancelThreads.add(Thread.currentThread());
    cancelCalled.countDown();
    return cancellable && super.cancel(mayInterruptIfRunning);
  }

  @Override
  public CompletableFuture<BrokeredResponse> whenComplete(BiConsumer<? super BrokeredResponse, ? super Throwable> action) {
    hookThreads.add(Thread.currentThread());
    return super.whenComplete(action);
  }

  @Override
  public BrokeredResponse get() throws InterruptedException, ExecutionException {
    hookThreads.add(Thread.currentThread());
    return super.get();
  }

  List<Thread> cancelThreads() {
    return List.copyOf(cancelThreads);
  }

  List<Thread> hookThreads() {
    return List.copyOf(hookThreads);
  }

  CountDownLatch cancelCalled() {
    return cancelCalled;
  }
}
