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
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.eclipse.jetty.util.SocketAddressResolver;

final class MissSentThenReachOrigin implements HeldAnswerOrigin {

  private static final long GATE_SECONDS = 20;
  private static final byte[] HEAD_END = {'\r', '\n', '\r', '\n'};

  private final ServerSocket listener;
  private final byte[] answer;
  private final boolean drain;
  private final CountDownLatch answering = new CountDownLatch(1);
  private final CountDownLatch resetting = new CountDownLatch(1);

  private MissSentThenReachOrigin(ServerSocket listener, byte[] answer, boolean drain) {
    this.listener = listener;
    this.answer = answer;
    this.drain = drain;
  }

  static MissSentThenReachOrigin start(String answer, boolean drain) throws IOException {
    MissSentThenReachOrigin origin = new MissSentThenReachOrigin(
        new ServerSocket(0, 50, InetAddress.getLoopbackAddress()), answer.getBytes(StandardCharsets.US_ASCII), drain
    );
    Thread.ofPlatform()
        .daemon()
        .start(origin::serve);
    return origin;
  }

  @Override
  public SocketAddressResolver resolver() {
    int port = listener.getLocalPort();
    return (host, requested, context, promise) -> promise.succeeded(
        List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), port))
    );
  }

  @Override
  public void answer() {
    answering.countDown();
  }

  @Override
  public boolean resetTheConnection(long seconds) {
    resetting.countDown();
    return true;
  }

  private void serve() {
    try (Socket socket = listener.accept()) {
      InputStream input = socket.getInputStream();
      OutputStream output = socket.getOutputStream();
      readHead(input);
      answering.await(GATE_SECONDS, TimeUnit.SECONDS);
      output.write(answer);
      output.flush();
      if (drain) {
        while (input.read() >= 0) {
          Thread.onSpinWait();
        }
        return;
      }
      resetting.await(GATE_SECONDS, TimeUnit.SECONDS);
      socket.setSoLinger(true, 0);
    } catch (IOException | InterruptedException ended) {
      Thread.onSpinWait();
    }
  }

  private static void readHead(InputStream input) throws IOException {
    int matched = 0;
    while (matched < HEAD_END.length) {
      int next = input.read();
      if (next < 0) {
        return;
      }
      matched = next == HEAD_END[matched] ? matched + 1 : next == HEAD_END[0] ? 1 : 0;
    }
  }

  @Override
  public void close() throws IOException {
    answering.countDown();
    resetting.countDown();
    listener.close();
  }
}
