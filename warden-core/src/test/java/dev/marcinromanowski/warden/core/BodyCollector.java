package dev.marcinromanowski.warden.core;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Flow;

final class BodyCollector implements Flow.Subscriber<ByteBuffer> {

  private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
  private final CompletableFuture<byte[]> body = new CompletableFuture<>();
  private final List<Thread> threads = new CopyOnWriteArrayList<>();
  private final List<Integer> buffers = new CopyOnWriteArrayList<>();
  private final CompletableFuture<?> gate;
  private Flow.Subscription subscription;

  BodyCollector() {
    this(CompletableFuture.completedFuture(null));
  }

  private BodyCollector(CompletableFuture<?> gate) {
    this.gate = gate;
  }

  static BodyCollector gated(CompletableFuture<?> gate) {
    return new BodyCollector(gate);
  }

  @Override
  public void onSubscribe(Flow.Subscription given) {
    threads.add(Thread.currentThread());
    subscription = given;
    gate.thenRun(() -> given.request(1));
  }

  @Override
  public void onNext(ByteBuffer buffer) {
    threads.add(Thread.currentThread());
    buffers.add(System.identityHashCode(buffer));
    synchronized (bytes) {
      byte[] read = new byte[buffer.remaining()];
      buffer.get(read);
      bytes.writeBytes(read);
    }
    subscription.request(1);
  }

  @Override
  public void onError(Throwable failure) {
    threads.add(Thread.currentThread());
    body.completeExceptionally(failure);
  }

  @Override
  public void onComplete() {
    threads.add(Thread.currentThread());
    synchronized (bytes) {
      body.complete(bytes.toByteArray());
    }
  }

  CompletableFuture<byte[]> body() {
    return body;
  }

  int received() {
    synchronized (bytes) {
      return bytes.size();
    }
  }

  List<Thread> threads() {
    return List.copyOf(threads);
  }
}
