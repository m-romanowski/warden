package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.eclipse.jetty.util.SocketAddressResolver;

final class AnsweringThenResettingOrigin implements AutoCloseable {

  private static final byte[] HEAD_END = {'\r', '\n', '\r', '\n'};
  private static final long GATE_SECONDS = 30;

  private final ServerSocket listener;
  private final byte[] answer;
  private final CountDownLatch answering = new CountDownLatch(1);
  private final CountDownLatch resetting = new CountDownLatch(1);
  private final CountDownLatch reset = new CountDownLatch(1);

  private AnsweringThenResettingOrigin(ServerSocket listener, byte[] answer) {
    this.listener = listener;
    this.answer = answer;
  }

  static AnsweringThenResettingOrigin start(String answer) throws IOException {
    AnsweringThenResettingOrigin origin = new AnsweringThenResettingOrigin(
        new ServerSocket(0, 50, InetAddress.getLoopbackAddress()), answer.getBytes(StandardCharsets.US_ASCII)
    );
    Thread.ofPlatform()
        .daemon()
        .start(origin::serve);
    return origin;
  }

  SocketAddressResolver resolver() {
    int port = listener.getLocalPort();
    return (host, requested, context, promise) -> promise.succeeded(
        List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), port))
    );
  }

  void answer() {
    answering.countDown();
  }

  boolean resetTheConnection(long seconds) throws InterruptedException {
    resetting.countDown();
    return reset.await(seconds, TimeUnit.SECONDS);
  }

  private void serve() {
    try (Socket socket = listener.accept()) {
      InputStream input = socket.getInputStream();
      int matched = 0;
      while (matched < HEAD_END.length) {
        int next = input.read();
        if (next < 0) {
          return;
        }
        matched = next == HEAD_END[matched] ? matched + 1 : next == HEAD_END[0] ? 1 : 0;
      }
      answering.await(GATE_SECONDS, TimeUnit.SECONDS);
      socket.getOutputStream()
          .write(answer);
      socket.getOutputStream()
          .flush();
      resetting.await(GATE_SECONDS, TimeUnit.SECONDS);
      socket.setSoLinger(true, 0);
    } catch (IOException | InterruptedException ended) {
      Thread.onSpinWait();
    } finally {
      reset.countDown();
    }
  }

  @Override
  public void close() throws IOException {
    answering.countDown();
    resetting.countDown();
    listener.close();
  }
}
