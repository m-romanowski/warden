package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.ServerSocket;
import java.net.SocketAddress;
import java.net.SocketOption;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

final class StubBridgeListener extends ServerSocketChannel {

  private final ServerSocketChannel real;
  private final Runnable beforeAccept;

  private StubBridgeListener(ServerSocketChannel real, Runnable beforeAccept) {
    super(real.provider());
    this.real = real;
    this.beforeAccept = beforeAccept;
  }

  static StubBridgeListener failingOnce(ServerSocketChannel real, RuntimeException failure) {
    AtomicBoolean failed = new AtomicBoolean();
    return new StubBridgeListener(real, () -> {
      if (!failed.getAndSet(true)) {
        throw failure;
      }
    });
  }

  static StubBridgeListener endedBeforeEveryAccept(ServerSocketChannel real, SocketAddress address) {
    return new StubBridgeListener(real, () -> {
      try {
        SocketChannel.open(address)
            .close();
      } catch (IOException e) {
        throw new UncheckedIOException(e);
      }
    });
  }

  @Override
  public SocketChannel accept() throws IOException {
    beforeAccept.run();
    return real.accept();
  }

  @Override
  public ServerSocketChannel bind(SocketAddress local, int backlog) throws IOException {
    real.bind(local, backlog);
    return this;
  }

  @Override
  public <T> ServerSocketChannel setOption(SocketOption<T> name, T value) throws IOException {
    real.setOption(name, value);
    return this;
  }

  @Override
  public <T> T getOption(SocketOption<T> name) throws IOException {
    return real.getOption(name);
  }

  @Override
  public Set<SocketOption<?>> supportedOptions() {
    return real.supportedOptions();
  }

  @Override
  public ServerSocket socket() {
    return real.socket();
  }

  @Override
  public SocketAddress getLocalAddress() throws IOException {
    return real.getLocalAddress();
  }

  @Override
  protected void implCloseSelectableChannel() throws IOException {
    real.close();
  }

  @Override
  protected void implConfigureBlocking(boolean block) throws IOException {
    real.configureBlocking(block);
  }
}
