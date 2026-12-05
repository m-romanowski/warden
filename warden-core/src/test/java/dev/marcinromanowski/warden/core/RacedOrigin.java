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

final class RacedOrigin implements AutoCloseable {

  private static final byte[] ANSWER = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
      .getBytes(StandardCharsets.US_ASCII);
  private static final int READ_BYTES = 8192;

  private final ServerSocket listener;
  private final long answerAfterMillis;
  private final CountDownLatch reached;
  private final List<Socket> accepted = new CopyOnWriteArrayList<>();

  private RacedOrigin(ServerSocket listener, long answerAfterMillis, CountDownLatch reached) {
    this.listener = listener;
    this.answerAfterMillis = answerAfterMillis;
    this.reached = reached;
  }

  static RacedOrigin start(long answerAfterMillis, CountDownLatch reached) throws IOException {
    RacedOrigin origin = new RacedOrigin(new ServerSocket(0, 50, InetAddress.getLoopbackAddress()), answerAfterMillis, reached);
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
        reached.countDown();
        Thread.ofPlatform()
            .daemon()
            .start(() -> answer(socket));
      } catch (IOException closed) {
        return;
      }
    }
  }

  private void answer(Socket socket) {
    try {
      InputStream input = socket.getInputStream();
      StringBuilder head = new StringBuilder();
      byte[] buffer = new byte[READ_BYTES];
      int read = 0;
      while (head.indexOf("\r\n\r\n") < 0 && read >= 0) {
        read = input.read(buffer);
        head.append(new String(buffer, 0, Math.max(read, 0), StandardCharsets.ISO_8859_1));
      }
      if (head.toString()
          .startsWith("POST")) {
        while (read >= 0) {
          read = input.read(buffer);
        }
        return;
      }
      Thread.sleep(answerAfterMillis);
      socket.getOutputStream()
          .write(ANSWER);
      socket.getOutputStream()
          .flush();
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
