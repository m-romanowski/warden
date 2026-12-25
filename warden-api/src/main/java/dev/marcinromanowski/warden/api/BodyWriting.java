package dev.marcinromanowski.warden.api;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.Flow;

final class BodyWriting extends OutputStream implements Flow.Subscription {

  private static final String THREAD_NAME = "warden-brokered-writer";

  private final BrokeredWriter writer;
  private final Flow.Subscriber<? super List<ByteBuffer>> subscriber;
  private final Object lock = new Object();
  private Thread writing;
  private long demand;
  private boolean ended;
  private Throwable refusal;

  BodyWriting(BrokeredWriter writer, Flow.Subscriber<? super List<ByteBuffer>> subscriber) {
    this.writer = writer;
    this.subscriber = subscriber;
  }

  @Override
  public void request(long more) {
    if (more <= 0) {
      refuse(new IllegalArgumentException("a body takes positive demand"));
      return;
    }
    synchronized (lock) {
      if (ended) {
        return;
      }
      demand = demand + more < 0 ? Long.MAX_VALUE : demand + more;
      lock.notifyAll();
      if (writing == null) {
        writing = Thread.ofVirtual()
            .name(THREAD_NAME)
            .start(this::runTheWriter);
      }
    }
  }

  private void refuse(IllegalArgumentException demanded) {
    synchronized (lock) {
      if (ended) {
        return;
      }
      ended = true;
      lock.notifyAll();
      if (writing != null) {
        refusal = demanded;
        writing.interrupt();
        return;
      }
    }
    subscriber.onError(demanded);
  }

  @Override
  public void cancel() {
    Thread started;
    synchronized (lock) {
      ended = true;
      refusal = null;
      lock.notifyAll();
      started = writing;
    }
    if (started != null && started != Thread.currentThread()) {
      started.interrupt();
      awaitTheReturnOf(started);
    }
  }

  private void runTheWriter() {
    Throwable failure = null;
    try {
      writer.write(this);
    } catch (Throwable thrown) {
      failure = thrown;
    }
    boolean endedByTheWriter;
    synchronized (lock) {
      endedByTheWriter = !ended;
      ended = true;
      failure = endedByTheWriter ? failure : refusal;
    }
    if (failure != null) {
      subscriber.onError(failure);
    } else if (endedByTheWriter) {
      subscriber.onComplete();
    }
  }

  private static void awaitTheReturnOf(Thread writing) {
    boolean interrupted = false;
    while (writing.isAlive()) {
      try {
        writing.join();
      } catch (InterruptedException remembered) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  @Override
  public void write(int single) throws IOException {
    write(new byte[] {(byte) single}, 0, 1);
  }

  @Override
  public void write(byte[] bytes, int offset, int length) throws IOException {
    Objects.checkFromIndexSize(offset, length, bytes.length);
    if (length == 0) {
      return;
    }
    byte[] batch = Arrays.copyOfRange(bytes, offset, offset + length);
    awaitDemand();
    subscriber.onNext(List.of(ByteBuffer.wrap(batch)));
  }

  private void awaitDemand() throws IOException {
    synchronized (lock) {
      while (!ended && demand == 0) {
        try {
          lock.wait();
        } catch (InterruptedException interrupted) {
          Thread.currentThread()
              .interrupt();
          throw new InterruptedIOException("interrupted while the client had not taken the batch before");
        }
      }
      if (ended) {
        throw new IOException("the answer has ended");
      }
      demand--;
    }
  }
}
