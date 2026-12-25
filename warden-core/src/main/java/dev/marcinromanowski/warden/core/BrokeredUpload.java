package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import org.eclipse.jetty.io.Content;
import org.eclipse.jetty.server.Request;

final class BrokeredUpload implements Flow.Publisher<ByteBuffer> {

  private final BrokeredExchange exchange;
  private final Request request;
  private final long limit;
  private final AtomicBoolean subscribed = new AtomicBoolean();
  private final Object signals = new Object();
  private long demand;
  private boolean cancelled;
  private boolean refusedDemand;
  private boolean readable = true;
  private long total;
  private volatile boolean ended;

  BrokeredUpload(BrokeredExchange exchange, Request request, long limit) {
    this.exchange = exchange;
    this.request = request;
    this.limit = limit;
  }

  @Override
  public void subscribe(Flow.Subscriber<? super ByteBuffer> subscriber) {
    Objects.requireNonNull(subscriber, "subscriber");
    if (!subscribed.compareAndSet(false, true)) {
      exchange.startLateHookThread(() -> {
        subscriber.onSubscribe(BrokeredDiscard.unrequested());
        subscriber.onError(new IllegalStateException("a brokered request body takes a single subscriber"));
      });
      return;
    }
    exchange.startUpload(() -> pump(subscriber));
  }

  boolean ended() {
    return ended;
  }

  void wake() {
    synchronized (signals) {
      signals.notifyAll();
    }
  }

  private void pump(Flow.Subscriber<? super ByteBuffer> subscriber) {
    Flow.Subscription subscription = new Flow.Subscription() {
      @Override
      public void request(long more) {
        synchronized (signals) {
          if (more <= 0) {
            refusedDemand = true;
          } else {
            demand = demand + more < 0 ? Long.MAX_VALUE : demand + more;
          }
          signals.notifyAll();
        }
      }

      @Override
      public void cancel() {
        synchronized (signals) {
          cancelled = true;
          signals.notifyAll();
        }
      }
    };
    if (!exchange.inHook(() -> subscriber.onSubscribe(subscription))) {
      return;
    }
    while (true) {
      UploadStep step = awaitStep();
      if (step == UploadStep.CANCELLED) {
        return;
      }
      if (step == UploadStep.REFUSED_DEMAND) {
        exchange.failUpload(() -> subscriber.onError(new IllegalArgumentException("a brokered request body takes positive demand")));
        return;
      }
      if (step == UploadStep.SETTLED) {
        exchange.failUpload(() -> subscriber.onError(new BrokeredUploadException()));
        return;
      }
      if (!readOne(subscriber)) {
        return;
      }
    }
  }

  private UploadStep awaitStep() {
    synchronized (signals) {
      while (true) {
        if (cancelled) {
          return UploadStep.CANCELLED;
        }
        if (refusedDemand) {
          return UploadStep.REFUSED_DEMAND;
        }
        if (exchange.settled()) {
          return UploadStep.SETTLED;
        }
        if (demand > 0 && readable) {
          readable = false;
          return UploadStep.READ;
        }
        try {
          signals.wait();
        } catch (InterruptedException woken) {
          Thread.interrupted();
        }
      }
    }
  }

  private boolean readOne(Flow.Subscriber<? super ByteBuffer> subscriber) {
    UploadRead read = exchange.underTheLock(this::read);
    if (read.step() == UploadStep.WAIT) {
      return true;
    }
    if (read.step() == UploadStep.DATA) {
      return deliver(subscriber, read);
    }
    if (read.step() == UploadStep.SILENT) {
      exchange.uploadSilent();
    } else if (read.step() == UploadStep.GONE) {
      exchange.uploadGone();
    }
    exchange.failUpload(() -> subscriber.onError(new BrokeredUploadException()));
    return false;
  }

  private UploadRead read() {
    if (exchange.settled()) {
      return UploadRead.SETTLED;
    }
    Content.Chunk chunk = request.read();
    if (chunk == null) {
      request.demand(this::nowReadable);
      return UploadRead.WAIT;
    }
    try {
      if (Content.Chunk.isFailure(chunk)) {
        boolean silent = !chunk.isLast() && chunk.getFailure() instanceof TimeoutException;
        return silent ? UploadRead.SILENT : UploadRead.GONE;
      }
      ByteBuffer bytes = chunk.getByteBuffer();
      ByteBuffer copy = ByteBuffer.allocate(bytes.remaining());
      copy.put(bytes);
      copy.flip();
      return new UploadRead(UploadStep.DATA, copy, chunk.isLast());
    } finally {
      chunk.release();
    }
  }

  private boolean deliver(Flow.Subscriber<? super ByteBuffer> subscriber, UploadRead read) {
    ByteBuffer copy = read.bytes();
    total += copy.remaining();
    if (total > limit) {
      exchange.uploadTooLarge();
      exchange.failUpload(() -> subscriber.onError(new BrokeredUploadException()));
      return false;
    }
    synchronized (signals) {
      readable = true;
      if (copy.hasRemaining()) {
        demand--;
      }
    }
    if (copy.hasRemaining() && !exchange.inHook(() -> subscriber.onNext(copy))) {
      return false;
    }
    if (read.last()) {
      ended = true;
      exchange.inHook(subscriber::onComplete);
      return false;
    }
    return true;
  }

  private void nowReadable() {
    synchronized (signals) {
      readable = true;
      signals.notifyAll();
    }
  }
}
