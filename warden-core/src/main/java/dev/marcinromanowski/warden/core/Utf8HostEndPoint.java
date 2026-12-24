package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.net.SocketAddress;
import java.nio.ByteBuffer;
import java.util.concurrent.Executor;
import org.eclipse.jetty.io.Connection;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.server.AbstractMetaDataConnection;
import org.eclipse.jetty.util.BufferUtil;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.thread.Scheduler;

final class Utf8HostEndPoint implements EndPoint, EndPoint.Wrapper {

  private static final int INBOUND_SIZE = 16_384;

  private final EndPoint endPoint;
  private final Executor executor;
  private final Scheduler scheduler;
  private final Utf8HostRequestStream stream;
  private final ClientWrites writes;
  private final ByteBuffer inbound = BufferUtil.allocate(INBOUND_SIZE);
  private ByteBuffer released = BufferUtil.EMPTY_BUFFER;
  private boolean ended;
  private int writing;
  private InputDrain drain;

  Utf8HostEndPoint(EndPoint endPoint, Executor executor, Scheduler scheduler, Utf8HostRequestStream stream) {
    this.endPoint = Preconditions.nonNull(endPoint, "endPoint");
    this.executor = Preconditions.nonNull(executor, "executor");
    this.scheduler = Preconditions.nonNull(scheduler, "scheduler");
    this.stream = Preconditions.nonNull(stream, "stream");
    this.writes = new ClientWrites(stream, this::drainOnceTheAnswerShutTheOutput);
  }

  ClientWrites writes() {
    return writes;
  }

  @Override
  public synchronized int fill(ByteBuffer buffer) throws IOException {
    if (drain != null) {
      return -1;
    }
    while (!released.hasRemaining()) {
      if (ended) {
        return -1;
      }
      BufferUtil.clear(inbound);
      int filled = endPoint.fill(inbound);
      if (filled == 0) {
        return 0;
      }
      if (filled < 0) {
        ended = true;
        released = ByteBuffer.wrap(stream.end());
      } else {
        released = ByteBuffer.wrap(stream.accept(BufferUtil.toArray(inbound)));
      }
    }
    return BufferUtil.append(buffer, released);
  }

  @Override
  public void fillInterested(Callback callback) {
    if (!tryFillInterested(callback)) {
      endPoint.fillInterested(drainedOnceDraining(callback));
    }
  }

  @Override
  public boolean tryFillInterested(Callback callback) {
    return dispatchedWithoutReading(callback)
        || endPoint.tryFillInterested(drainedOnceDraining(callback))
        || dispatchedWithoutReading(callback);
  }

  private Callback drainedOnceDraining(Callback callback) {
    return new Callback.Nested(callback) {
      @Override
      public void succeeded() {
        InputDrain draining = draining();
        if (draining == null) {
          super.succeeded();
        } else {
          draining.succeeded();
        }
      }

      @Override
      public void failed(Throwable failure) {
        InputDrain draining = draining();
        if (draining == null) {
          super.failed(failure);
        } else {
          draining.failed(failure);
        }
      }
    };
  }

  synchronized InputDrain draining() {
    return drain;
  }

  private synchronized boolean dispatchedWithoutReading(Callback callback) {
    if (drain == null && !released.hasRemaining() && !ended) {
      return false;
    }
    executor.execute(callback::succeeded);
    return true;
  }

  @Override
  public boolean isFillInterested() {
    return endPoint.isFillInterested() && !endPoint.isOutputShutdown();
  }

  @Override
  public synchronized boolean isInputShutdown() {
    return !released.hasRemaining() && endPoint.isInputShutdown();
  }

  @Override
  public EndPoint unwrap() {
    return endPoint;
  }

  @Override
  public SocketAddress getLocalSocketAddress() {
    return endPoint.getLocalSocketAddress();
  }

  @Override
  public SocketAddress getRemoteSocketAddress() {
    return endPoint.getRemoteSocketAddress();
  }

  @Override
  public boolean isOpen() {
    return endPoint.isOpen();
  }

  @Override
  public long getCreatedTimeStamp() {
    return endPoint.getCreatedTimeStamp();
  }

  @Override
  public void shutdownOutput() {
    endPoint.shutdownOutput();
  }

  void drainOnceTheAnswerShutTheOutput() {
    InputDrain draining;
    synchronized (this) {
      if (!endPoint.isOutputShutdown() || !endPoint.isOpen() || drain != null) {
        return;
      }
      if (!drainsWhileAnswering()) {
        return;
      }
      endHere();
      draining = drainWhileAnswering(null);
    }
    draining.start();
  }

  private boolean drainsWhileAnswering() {
    return writing == 0 && endPoint.getConnection() instanceof AbstractMetaDataConnection;
  }

  private void endHere() {
    if (!ended) {
      writes.endedHere();
    }
  }

  private InputDrain drainWhileAnswering(Throwable cause) {
    drain = new InputDrain(endPoint, scheduler, cause);
    return drain;
  }

  @Override
  public boolean isOutputShutdown() {
    return endPoint.isOutputShutdown();
  }

  @Override
  public void close(Throwable cause) {
    InputDrain draining;
    synchronized (this) {
      if (drain != null) {
        return;
      }
      endHere();
      draining = drainsWhileAnswering() ? drainWhileAnswering(cause) : null;
    }
    if (draining == null) {
      endPoint.close(cause);
    } else {
      draining.start();
    }
  }

  @Override
  public boolean flush(ByteBuffer... buffers) throws IOException {
    return endPoint.flush(buffers);
  }

  @Override
  public Object getTransport() {
    return endPoint.getTransport();
  }

  @Override
  public long getIdleTimeout() {
    return endPoint.getIdleTimeout();
  }

  @Override
  public void setIdleTimeout(long idleTimeout) {
    endPoint.setIdleTimeout(idleTimeout);
  }

  @Override
  public void write(Callback callback, ByteBuffer... buffers) {
    synchronized (this) {
      writing++;
    }
    endPoint.write(new Callback.Nested(writes.tracked(callback, buffers)) {
      @Override
      public void succeeded() {
        written();
        super.succeeded();
      }

      @Override
      public void failed(Throwable failure) {
        written();
        super.failed(failure);
      }
    }, buffers);
  }

  private synchronized void written() {
    writing--;
  }

  @Override
  public Callback cancelWrite(Throwable cause) {
    return endPoint.cancelWrite(cause);
  }

  @Override
  public Connection getConnection() {
    return endPoint.getConnection();
  }

  @Override
  public void setConnection(Connection connection) {
    endPoint.setConnection(connection);
  }

  @Override
  public void onOpen() {
    endPoint.onOpen();
  }

  @Override
  public void onClose(Throwable cause) {
    endPoint.onClose(cause);
  }

  @Override
  public void upgrade(Connection newConnection) {
    endPoint.upgrade(newConnection);
  }

  @Override
  public SslSessionData getSslSessionData() {
    return endPoint.getSslSessionData();
  }
}
