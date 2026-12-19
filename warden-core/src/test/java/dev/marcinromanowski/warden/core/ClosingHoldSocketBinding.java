package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.util.concurrent.atomic.AtomicReference;

final class ClosingHoldSocketBinding implements HoldSocketBinding {

  private final HoldSocketBinding delegate;
  private final AtomicReference<Runnable> onClose = new AtomicReference<>(() -> {});

  ClosingHoldSocketBinding(HoldSocketBinding delegate) {
    this.delegate = delegate;
  }

  void onClose(Runnable action) {
    onClose.set(action);
  }

  @Override
  public int open(boolean ipv6) {
    return delegate.open(ipv6);
  }

  @Override
  public int set(int descriptor, HoldSocketOption option, boolean on) {
    return delegate.set(descriptor, option, on);
  }

  @Override
  public int read(int descriptor, HoldSocketOption option) {
    return delegate.read(descriptor, option);
  }

  @Override
  public int bindWildcard(int descriptor, boolean ipv6, int port) {
    return delegate.bindWildcard(descriptor, ipv6, port);
  }

  @Override
  public int bindAddress(int descriptor, InetAddress address, int port) {
    return delegate.bindAddress(descriptor, address, port);
  }

  @Override
  public int duplicate(int descriptor) {
    return delegate.duplicate(descriptor);
  }

  @Override
  public int fileType(int descriptor) {
    return delegate.fileType(descriptor);
  }

  @Override
  public DescriptorListing listDescriptors(long pid, int capacity) {
    return delegate.listDescriptors(pid, capacity);
  }

  @Override
  public SocketAnswer socketOf(long pid, int descriptor) {
    return delegate.socketOf(pid, descriptor);
  }

  @Override
  public int close(int descriptor) {
    onClose.get()
        .run();
    return delegate.close(descriptor);
  }
}
