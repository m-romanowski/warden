package dev.marcinromanowski.warden.core;

import java.io.Closeable;
import java.io.IOException;
import java.util.function.IntUnaryOperator;

final class HeldDescriptor implements Closeable {

  private final IntUnaryOperator closing;
  private final int descriptor;
  private final String what;
  private boolean closed;

  HeldDescriptor(IntUnaryOperator closing, int descriptor, String what) {
    this.closing = Preconditions.nonNull(closing, "closing");
    this.descriptor = descriptor;
    this.what = Preconditions.nonNull(what, "what");
  }

  synchronized int descriptor() {
    if (closed) {
      throw new IllegalStateException(what + " is closed");
    }
    return descriptor;
  }

  synchronized boolean closed() {
    return closed;
  }

  @Override
  public synchronized void close() throws IOException {
    if (closed) {
      return;
    }
    closed = true;
    int result = closing.applyAsInt(descriptor);
    if (result < 0) {
      throw new IOException("Cannot close " + what + ", errno " + -result);
    }
  }

  @Override
  public String toString() {
    return what;
  }
}
