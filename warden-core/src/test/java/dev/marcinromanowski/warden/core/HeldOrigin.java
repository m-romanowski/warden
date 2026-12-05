package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;

final class HeldOrigin implements AutoCloseable {

  private static final byte[] ANSWER = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
      .getBytes(StandardCharsets.US_ASCII);

  private final ServerSocket listener;
  private final CountDownLatch reached;
  private final CountDownLatch released;
  private final List<Socket> accepted = new CopyOnWriteArrayList<>();

  private HeldOrigin(ServerSocket listener, CountDownLatch reached, CountDownLatch released) {
    this.listener = listener;
    this.reached = reached;
    this.released = released;
  }

  static HeldOrigin start(CountDownLatch reached, CountDownLatch released) throws IOException {
    HeldOrigin origin = new HeldOrigin(new ServerSocket(0, 50, InetAddress.getLoopbackAddress()), reached, released);
    Thread.ofPlatform()
        .daemon()
        .start(origin::serve);
    return origin;
  }

  int port() {
    return listener.getLocalPort();
  }

  private void serve() {
    while (!listener.isClosed()) {
      try {
        Socket socket = listener.accept();
        accepted.add(socket);
        Thread.ofPlatform()
            .daemon()
            .start(() -> answer(socket));
      } catch (IOException closed) {
        return;
      }
    }
  }

  private void answer(Socket socket) {
    try (socket) {
      InputStream input = socket.getInputStream();
      StringBuilder head = new StringBuilder();
      while (!head.toString()
          .endsWith("\r\n\r\n")) {
        int read = input.read();
        if (read < 0) {
          return;
        }
        head.append((char) read);
      }
      reached.countDown();
      released.await();
      socket.getOutputStream()
          .write(ANSWER);
    } catch (IOException | InterruptedException ended) {
      return;
    }
  }

  @Override
  public void close() throws IOException {
    listener.close();
    for (Socket socket : accepted) {
      socket.close();
    }
  }
}
