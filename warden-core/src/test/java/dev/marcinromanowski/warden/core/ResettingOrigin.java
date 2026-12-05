package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import org.eclipse.jetty.util.SocketAddressResolver;

final class ResettingOrigin implements AutoCloseable {

  private final ServerSocket listener;
  private final long bodyBytesBeforeReset;
  private final CountDownLatch read = new CountDownLatch(1);
  private final CountDownLatch reset = new CountDownLatch(1);
  private final List<Socket> accepted = new CopyOnWriteArrayList<>();

  private ResettingOrigin(ServerSocket listener, long bodyBytesBeforeReset) {
    this.listener = listener;
    this.bodyBytesBeforeReset = bodyBytesBeforeReset;
  }

  static ResettingOrigin start(long bodyBytesBeforeReset) throws IOException {
    ResettingOrigin origin = new ResettingOrigin(new ServerSocket(0, 50, InetAddress.getLoopbackAddress()), bodyBytesBeforeReset);
    Thread.ofPlatform()
        .daemon()
        .start(origin::serve);
    return origin;
  }

  SocketAddressResolver resolver() {
    return (host, port, context, promise) -> promise.succeeded(
        List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), listener.getLocalPort()))
    );
  }

  void awaitRead() throws InterruptedException {
    read.await();
  }

  void reset() {
    reset.countDown();
  }

  private void serve() {
    try {
      Socket socket = listener.accept();
      accepted.add(socket);
      InputStream input = socket.getInputStream();
      int matched = 0;
      byte[] headEnd = {'\r', '\n', '\r', '\n'};
      while (matched < headEnd.length) {
        int next = input.read();
        if (next < 0) {
          return;
        }
        matched = next == headEnd[matched] ? matched + 1 : next == headEnd[0] ? 1 : 0;
      }
      long body = 0;
      byte[] buffer = new byte[8192];
      while (body < bodyBytesBeforeReset) {
        int count = input.read(buffer, 0, (int) Math.min(buffer.length, bodyBytesBeforeReset - body));
        if (count < 0) {
          return;
        }
        body += count;
      }
      read.countDown();
      reset.await();
      socket.setSoLinger(true, 0);
      socket.close();
    } catch (IOException | InterruptedException ended) {
      return;
    }
  }

  @Override
  public void close() throws IOException {
    reset.countDown();
    listener.close();
    for (Socket socket : accepted) {
      socket.close();
    }
  }
}
