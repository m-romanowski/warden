package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.eclipse.jetty.util.SocketAddressResolver;

final class CapOrigin implements AutoCloseable {

  private static final byte[] ANSWER = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.US_ASCII);
  private static final byte[] HEAD_END = {'\r', '\n', '\r', '\n'};
  private static final int BACKLOG = 200;

  private final ServerSocket listener;
  private final boolean answers;
  private final long answerDelayMillis;
  private final List<Socket> accepted = new CopyOnWriteArrayList<>();

  private CapOrigin(ServerSocket listener, boolean answers, long answerDelayMillis) {
    this.listener = listener;
    this.answers = answers;
    this.answerDelayMillis = answerDelayMillis;
  }

  static CapOrigin answering() throws IOException {
    return started(true, 0);
  }

  static CapOrigin answeringAfter(long delayMillis) throws IOException {
    return started(true, delayMillis);
  }

  static CapOrigin silent() throws IOException {
    return started(false, 0);
  }

  private static CapOrigin started(boolean answers, long answerDelayMillis) throws IOException {
    CapOrigin origin = new CapOrigin(new ServerSocket(0, BACKLOG, InetAddress.getLoopbackAddress()), answers, answerDelayMillis);
    Thread.ofPlatform()
        .daemon()
        .start(origin::serve);
    return origin;
  }

  SocketAddressResolver resolver() {
    return (host, port, context, promise) -> promise.succeeded(List.of(
        new InetSocketAddress(InetAddress.getLoopbackAddress(), listener.getLocalPort())
    ));
  }

  int port() {
    return listener.getLocalPort();
  }

  int accepted() {
    return accepted.size();
  }

  long open() {
    return accepted.stream()
        .filter(socket -> !socket.isClosed())
        .count();
  }

  private void serve() {
    while (!listener.isClosed()) {
      try {
        Socket socket = listener.accept();
        accepted.add(socket);
        Thread.ofPlatform()
            .daemon()
            .start(() -> answer(socket));
      } catch (IOException ended) {
        return;
      }
    }
  }

  private void answer(Socket socket) {
    try (socket; InputStream input = socket.getInputStream(); OutputStream output = socket.getOutputStream()) {
      int matched = 0;
      int next;
      while ((next = input.read()) >= 0) {
        matched = next == HEAD_END[matched] ? matched + 1 : next == HEAD_END[0] ? 1 : 0;
        if (matched == HEAD_END.length) {
          matched = 0;
          answer(output);
        }
      }
    } catch (IOException ended) {
      Thread.onSpinWait();
    }
  }

  private void answer(OutputStream output) throws IOException {
    if (!answers) {
      return;
    }
    pause();
    output.write(ANSWER);
    output.flush();
  }

  private void pause() {
    if (answerDelayMillis == 0) {
      return;
    }
    try {
      Thread.sleep(answerDelayMillis);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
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
