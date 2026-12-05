package dev.marcinromanowski.warden.core;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.SocketTimeoutException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.file.Path;
import java.time.Duration;

final class SelectingUnixSocket implements Closeable {

  private final SocketChannel channel;
  private final Selector selector;
  private final Duration timeout;

  private SelectingUnixSocket(SocketChannel channel, Selector selector, Duration timeout) {
    this.channel = channel;
    this.selector = selector;
    this.timeout = timeout;
  }

  static SelectingUnixSocket connect(Path socketPath, Duration timeout) throws IOException {
    SocketChannel channel = SocketChannel.open(StandardProtocolFamily.UNIX);
    channel.connect(UnixDomainSocketAddress.of(socketPath));
    channel.configureBlocking(false);
    return new SelectingUnixSocket(channel, Selector.open(), timeout);
  }

  static SelectingUnixSocket connectWithin(Path socketPath, Duration connectTimeout, Duration timeout) throws IOException {
    SocketChannel channel = SocketChannel.open(StandardProtocolFamily.UNIX);
    Selector selector = null;
    try {
      channel.configureBlocking(false);
      selector = Selector.open();
      if (!channel.connect(UnixDomainSocketAddress.of(socketPath))) {
        channel.register(selector, SelectionKey.OP_CONNECT);
        if (selector.select(Math.max(1L, connectTimeout.toMillis())) == 0) {
          throw new SocketTimeoutException("the proxy's Unix socket took no connection within " + connectTimeout);
        }
        selector.selectedKeys()
            .clear();
        channel.finishConnect();
      }
      return new SelectingUnixSocket(channel, selector, timeout);
    } catch (IOException failed) {
      try (Selector opened = selector) {
        channel.close();
      }
      throw failed;
    }
  }

  InputStream input() {
    return new InputStream() {
      @Override
      public int read() throws IOException {
        byte[] single = new byte[1];
        int read = read(single, 0, 1);
        return read < 0 ? -1 : single[0] & 0xff;
      }

      @Override
      public int read(byte[] target, int offset, int length) throws IOException {
        if (length == 0) {
          return 0;
        }
        ByteBuffer buffer = ByteBuffer.wrap(target, offset, length);
        long deadline = System.nanoTime() + timeout.toNanos();
        int read = channel.read(buffer);
        while (read == 0) {
          await(SelectionKey.OP_READ, deadline);
          read = channel.read(buffer);
        }
        return read;
      }
    };
  }

  OutputStream output() {
    return new OutputStream() {
      @Override
      public void write(int value) throws IOException {
        write(new byte[] {(byte) value}, 0, 1);
      }

      @Override
      public void write(byte[] source, int offset, int length) throws IOException {
        ByteBuffer buffer = ByteBuffer.wrap(source, offset, length);
        long deadline = System.nanoTime() + timeout.toNanos();
        while (buffer.hasRemaining()) {
          if (channel.write(buffer) == 0) {
            await(SelectionKey.OP_WRITE, deadline);
          }
        }
      }
    };
  }

  private void await(int operations, long deadline) throws IOException {
    if (System.nanoTime() >= deadline) {
      throw new SocketTimeoutException("the proxy's Unix socket did not finish within " + timeout);
    }
    channel.register(selector, operations);
    while (selector.select(Math.max(1L, (deadline - System.nanoTime()) / 1_000_000L)) == 0) {
      if (Thread.interrupted()) {
        throw new InterruptedIOException("interrupted while waiting on the proxy's Unix socket");
      }
      if (System.nanoTime() >= deadline) {
        throw new SocketTimeoutException("the proxy's Unix socket gave nothing within " + timeout);
      }
    }
    selector.selectedKeys()
        .clear();
  }

  void shutdownOutput() throws IOException {
    channel.shutdownOutput();
  }

  @Override
  public void close() throws IOException {
    try (selector) {
      channel.close();
    }
  }
}
