package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Path;

final class MonitorPipe {

  private static final int INTERRUPTED = 4;
  private static volatile FifoCalls linked;

  private final FifoCalls calls;
  private final int descriptor;
  private int inFlight;
  private boolean closing;

  private MonitorPipe(FifoCalls calls, int descriptor) {
    this.calls = calls;
    this.descriptor = descriptor;
  }

  static MonitorPipe open(Path fifo) throws IOException {
    FifoCalls calls = calls();
    int opened = calls.openClosedOnExec(fifo, FifoCalls.READ_WRITE);
    if (opened < 0) {
      throw new IOException("Cannot open the macOS monitor FIFO " + fifo + " (" + Errno.named(-opened) + ")");
    }
    return new MonitorPipe(calls, opened);
  }

  int descriptor() {
    return descriptor;
  }

  int read(byte[] buffer) throws IOException {
    if (!begin()) {
      return -1;
    }
    try {
      while (true) {
        long count = calls.read(descriptor, buffer);
        if (count == -INTERRUPTED) {
          continue;
        }
        if (count < 0) {
          throw new IOException("macOS monitor FIFO read failed (" + Errno.named((int) -count) + ")");
        }
        return count == 0 ? -1 : (int) count;
      }
    } finally {
      end();
    }
  }

  void write(byte[] bytes) throws IOException {
    if (!begin()) {
      throw new IOException("macOS monitor FIFO is closed");
    }
    try {
      int offset = 0;
      while (offset < bytes.length) {
        long wrote = calls.write(descriptor, bytes, offset, bytes.length - offset);
        if (wrote == -INTERRUPTED) {
          continue;
        }
        if (wrote <= 0) {
          throw new IOException("macOS monitor FIFO write failed (" + Errno.named((int) -wrote) + ")");
        }
        offset += (int) wrote;
      }
    } finally {
      end();
    }
  }

  void close() {
    boolean now;
    synchronized (this) {
      if (closing) {
        return;
      }
      closing = true;
      now = inFlight == 0;
    }
    if (now) {
      calls.close(descriptor);
    }
  }

  private synchronized boolean begin() {
    if (closing) {
      return false;
    }
    inFlight++;
    return true;
  }

  private void end() {
    boolean now;
    synchronized (this) {
      inFlight--;
      now = closing && inFlight == 0;
    }
    if (now) {
      calls.close(descriptor);
    }
  }

  private static FifoCalls calls() {
    FifoCalls known = linked;
    if (known == null) {
      known = FifoCalls.link();
      linked = known;
    }
    return known;
  }
}
