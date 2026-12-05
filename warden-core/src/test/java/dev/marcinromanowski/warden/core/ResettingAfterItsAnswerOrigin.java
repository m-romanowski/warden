package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import org.eclipse.jetty.util.SocketAddressResolver;

final class ResettingAfterItsAnswerOrigin implements AutoCloseable {

  private static final String ANSWER_HEAD = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 9\r\nConnection: close\r\n\r\n";
  private static final String ANSWER = ANSWER_HEAD + "too large";
  private static final long HELD_RESET_SECONDS = 60;
  private static final byte[] HEAD_END = {'\r', '\n', '\r', '\n'};

  private final ServerSocket listener;
  private final byte[] answer;
  private final int readBeforeReset;
  private final Optional<Semaphore> heldResets;
  private final List<Socket> accepted = new CopyOnWriteArrayList<>();

  private ResettingAfterItsAnswerOrigin(ServerSocket listener, byte[] answer, int readBeforeReset, Optional<Semaphore> heldResets) {
    this.listener = listener;
    this.answer = answer;
    this.readBeforeReset = readBeforeReset;
    this.heldResets = heldResets;
  }

  static ResettingAfterItsAnswerOrigin start() throws IOException {
    return start(ANSWER, 0);
  }

  static ResettingAfterItsAnswerOrigin start(String answer, int readBeforeReset) throws IOException {
    return start(answer, readBeforeReset, Optional.empty());
  }

  private static ResettingAfterItsAnswerOrigin start(String answer, int readBeforeReset, Optional<Semaphore> heldResets)
      throws IOException {
    ResettingAfterItsAnswerOrigin origin = new ResettingAfterItsAnswerOrigin(
        new ServerSocket(0, 200, InetAddress.getLoopbackAddress()), answer.getBytes(StandardCharsets.US_ASCII), readBeforeReset,
        heldResets
    );
    Thread.ofPlatform()
        .daemon()
        .start(origin::serve);
    return origin;
  }

  static ResettingAfterItsAnswerOrigin startWithItsHeadOnlyAndItsResetHeld() throws IOException {
    return start(ANSWER_HEAD, 0, Optional.of(new Semaphore(0)));
  }

  void releaseOneReset() {
    heldResets.orElseThrow()
        .release();
  }

  SocketAddressResolver resolver() {
    int port = listener.getLocalPort();
    return (host, requested, context, promise) -> promise.succeeded(
        List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), port))
    );
  }

  private void serve() {
    while (!listener.isClosed()) {
      try {
        Socket socket = listener.accept();
        accepted.add(socket);
        Thread.ofPlatform()
            .daemon()
            .start(() -> answerAndReset(socket));
      } catch (IOException closed) {
        return;
      }
    }
  }

  private void answerAndReset(Socket socket) {
    try (socket) {
      InputStream input = socket.getInputStream();
      int matched = 0;
      while (matched < HEAD_END.length) {
        int next = input.read();
        if (next < 0) {
          return;
        }
        matched = next == HEAD_END[matched] ? matched + 1 : next == HEAD_END[0] ? 1 : 0;
      }
      socket.getOutputStream()
          .write(answer);
      socket.getOutputStream()
          .flush();
      input.readNBytes(readBeforeReset);
      if (heldResets.isPresent() && !heldResets.get()
          .tryAcquire(HELD_RESET_SECONDS, TimeUnit.SECONDS)) {
        return;
      }
      socket.setSoLinger(true, 0);
    } catch (IOException ended) {
      return;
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
