package dev.marcinromanowski.warden.core;

import java.io.Closeable;
import java.io.IOException;
import java.net.InetAddress;

final class HeldAddress implements Closeable {

  private final HoldSocketBinding binding;
  private final InetAddress address;
  private final HeldDescriptor descriptor;

  HeldAddress(HoldSocketBinding binding, InetAddress address, int descriptor) {
    this.binding = Preconditions.nonNull(binding, "binding");
    this.address = Preconditions.nonNull(address, "address");
    this.descriptor = new HeldDescriptor(binding::close, descriptor, "the proxy's hold on " + address.getHostAddress());
  }

  InetAddress address() {
    return address;
  }

  int descriptor() {
    return descriptor.descriptor();
  }

  int read(HoldSocketOption option) {
    synchronized (descriptor) {
      return binding.read(descriptor.descriptor(), option);
    }
  }

  @Override
  public void close() throws IOException {
    descriptor.close();
  }
}
