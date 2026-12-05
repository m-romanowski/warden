package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.util.BufferUtil;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.thread.Scheduler;

final class InputDrain implements Callback {

  static final long DRAIN_MILLIS = 2_000;
  static final long DRAIN_BYTES = 4L * 1024 * 1024;

  private static final int BUFFER_BYTES = 16_384;

  private final EndPoint endPoint;
  private final Scheduler scheduler;
  private final Throwable cause;
  private final ByteBuffer buffer = BufferUtil.allocate(BUFFER_BYTES);
  private long discarded;
  private Scheduler.Task timer;
  private boolean reading;
  private boolean wokenDuringRead;
  private boolean ended;

  InputDrain(EndPoint endPoint, Scheduler scheduler, Throwable cause) {
    this.endPoint = Preconditions.nonNull(endPoint, "endPoint");
    this.scheduler = Preconditions.nonNull(scheduler, "scheduler");
    this.cause = cause;
  }

  void start() {
    endPoint.shutdownOutput();
    if (timed()) {
      drain();
    } else {
      end();
    }
  }

  private synchronized boolean timed() {
    if (ended) {
      return true;
    }
    try {
      timer = scheduler.schedule(this::end, DRAIN_MILLIS, TimeUnit.MILLISECONDS);
      return true;
    } catch (RejectedExecutionException stopped) {
      return false;
    }
  }

  private void drain() {
    if (!claimedTheRead()) {
      return;
    }
    try {
      while (true) {
        if (discarded > DRAIN_BYTES) {
          end();
          return;
        }
        BufferUtil.clear(buffer);
        int filled = endPoint.fill(buffer);
        if (filled < 0) {
          end();
          return;
        }
        if (filled == 0 && noWakeUpDuringTheRead()) {
          endPoint.tryFillInterested(this);
          return;
        }
        discarded += filled;
      }
    } catch (IOException | RuntimeException failure) {
      end();
    }
  }

  private synchronized boolean claimedTheRead() {
    if (ended) {
      return false;
    }
    if (reading) {
      wokenDuringRead = true;
      return false;
    }
    reading = true;
    return true;
  }

  private synchronized boolean noWakeUpDuringTheRead() {
    if (wokenDuringRead) {
      wokenDuringRead = false;
      return false;
    }
    reading = false;
    return true;
  }

  @Override
  public void succeeded() {
    drain();
  }

  @Override
  public void failed(Throwable failure) {
    end();
  }

  private void end() {
    Scheduler.Task pending;
    synchronized (this) {
      if (ended) {
        return;
      }
      ended = true;
      pending = timer;
    }
    if (pending != null) {
      pending.cancel();
    }
    endPoint.close(cause);
  }
}
