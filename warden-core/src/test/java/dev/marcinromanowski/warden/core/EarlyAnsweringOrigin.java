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
import java.util.concurrent.atomic.AtomicLong;

final class EarlyAnsweringOrigin implements AutoCloseable {

  private static final String ANSWER = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
  private static final int READ_TIMEOUT_MILLIS = 8_000;

  private final ServerSocket listener;
  private final long answerAfterBytes;
  private final AtomicLong bodyBytes = new AtomicLong();
  private final CountDownLatch ended = new CountDownLatch(1);

  private EarlyAnsweringOrigin(ServerSocket listener, long answerAfterBytes) {
    this.listener = listener;
    this.answerAfterBytes = answerAfterBytes;
  }

  static EarlyAnsweringOrigin start(long answerAfterBytes) throws IOException {
    EarlyAnsweringOrigin origin = new EarlyAnsweringOrigin(new ServerSocket(0, 50, InetAddress.getLoopbackAddress()), answerAfterBytes);
    Thread.ofPlatform()
        .daemon()
        .start(origin::serveOne);
    return origin;
  }

  ReportingResolver resolver() {
    return ReportedResolver.answering(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), listener.getLocalPort())));
  }

  long bodyBytesWhenItEnded(long waitMillis) throws InterruptedException {
    ended.await(waitMillis, TimeUnit.MILLISECONDS);
    return bodyBytes.get();
  }

  private void serveOne() {
    try (Socket socket = listener.accept()) {
      socket.setSoTimeout(READ_TIMEOUT_MILLIS);
      InputStream in = socket.getInputStream();
      readHead(in);
      byte[] buffer = new byte[16_384];
      boolean answered = false;
      for (int read = in.read(buffer); read >= 0; read = in.read(buffer)) {
        bodyBytes.addAndGet(read);
        if (!answered && bodyBytes.get() >= answerAfterBytes) {
          socket.getOutputStream()
              .write(ANSWER.getBytes(StandardCharsets.US_ASCII));
          socket.getOutputStream()
              .flush();
          answered = true;
        }
      }
    } catch (IOException endedOrTimedOut) {
      NoOp.ignore(endedOrTimedOut);
    } finally {
      ended.countDown();
    }
  }

  private static void readHead(InputStream in) throws IOException {
    int matched = 0;
    byte[] terminator = "\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
    while (matched < terminator.length) {
      int next = in.read();
      if (next < 0) {
        return;
      }
      matched = next == terminator[matched] ? matched + 1 : (next == terminator[0] ? 1 : 0);
    }
  }

  @Override
  public void close() throws IOException {
    listener.close();
  }
}
