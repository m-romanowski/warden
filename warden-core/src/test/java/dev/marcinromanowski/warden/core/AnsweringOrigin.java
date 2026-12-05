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
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import org.eclipse.jetty.util.SocketAddressResolver;

final class AnsweringOrigin implements AutoCloseable {

  private static final byte[] ANSWER = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.US_ASCII);
  private static final int READ_BYTES = 16_384;
  private static final long REPORT_WAIT_SECONDS = 5;

  private final ServerSocket listener;
  private final Semaphore uploadsReportedSent;
  private final List<Socket> accepted = new CopyOnWriteArrayList<>();

  private AnsweringOrigin(ServerSocket listener, Semaphore uploadsReportedSent) {
    this.listener = listener;
    this.uploadsReportedSent = uploadsReportedSent;
  }

  static AnsweringOrigin start(Semaphore uploadsReportedSent) throws IOException {
    AnsweringOrigin origin = new AnsweringOrigin(new ServerSocket(0, 50, InetAddress.getLoopbackAddress()), uploadsReportedSent);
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
      OutputStream output = socket.getOutputStream();
      byte[] buffer = new byte[READ_BYTES];
      StringBuilder seen = new StringBuilder();
      int read = input.read(buffer);
      while (read >= 0) {
        seen.append(new String(buffer, 0, read, StandardCharsets.ISO_8859_1));
        while (seen.indexOf("\r\n\r\n") >= 0) {
          String head = seen.substring(0, seen.indexOf("\r\n\r\n"))
              .toLowerCase(Locale.ROOT);
          seen.delete(0, seen.indexOf("\r\n\r\n") + 4);
          if (carriesAnUpload(head)) {
            uploadsReportedSent.tryAcquire(REPORT_WAIT_SECONDS, TimeUnit.SECONDS);
          }
          output.write(ANSWER);
          output.flush();
        }
        read = input.read(buffer);
      }
    } catch (IOException ended) {
      return;
    } catch (InterruptedException stopped) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static boolean carriesAnUpload(String head) {
    return !head.contains("\nexpect:") && (head.contains("\ntransfer-encoding:") || head.matches("(?s).*\ncontent-length: *[1-9].*"));
  }

  @Override
  public void close() throws IOException {
    listener.close();
    for (Socket socket : accepted) {
      socket.close();
    }
  }
}
