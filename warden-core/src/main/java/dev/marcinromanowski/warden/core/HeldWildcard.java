package dev.marcinromanowski.warden.core;

import java.io.Closeable;
import java.io.IOException;
import java.net.InetAddress;

final class HeldWildcard implements Closeable {

  private final HoldSocketBinding binding;
  private final InetAddress address;
  private final int descriptor;
  private boolean closed;

  HeldWildcard(HoldSocketBinding binding, InetAddress address, int descriptor) {
    this.binding = Preconditions.nonNull(binding, "binding");
    this.address = Preconditions.nonNull(address, "address");
    this.descriptor = descriptor;
  }

  InetAddress address() {
    return address;
  }

  synchronized int read(HoldSocketOption option) {
    if (closed) {
      throw new IllegalStateException("The hold on " + address.getHostAddress() + " is closed");
    }
    return binding.read(descriptor, option);
  }

  @Override
  public synchronized void close() throws IOException {
    if (closed) {
      return;
    }
    closed = true;
    int result = binding.close(descriptor);
    if (result < 0) {
      throw new IOException("Cannot close the proxy's hold on " + address.getHostAddress() + ", errno " + -result);
    }
  }
}
