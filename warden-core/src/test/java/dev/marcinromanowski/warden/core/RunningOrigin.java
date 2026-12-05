package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.eclipse.jetty.util.SocketAddressResolver;

final class RunningOrigin implements AutoCloseable {

  private static final int READ_BYTES = 8192;
  private static final int SLOW_READ_BYTES = 1024;
  private static final long SLOW_READ_PAUSE_MILLIS = 200L;

  private final UpstreamFailureOrigin behaviour;
  private final ServerSocket listener;
  private final int port;
  private final AtomicInteger accepted = new AtomicInteger();

  RunningOrigin(UpstreamFailureOrigin behaviour, ServerSocket listener) {
    this.behaviour = behaviour;
    this.listener = listener;
    this.port = listener.getLocalPort();
  }

  int port() {
    return port;
  }

  int accepted() {
    return accepted.get();
  }

  SocketAddressResolver resolver() {
    return switch (behaviour) {
      case NO_SUCH_NAME -> new SandboxSocketAddressResolver(host -> {
        throw new UnknownHostException(host);
      });
      case LOOKUP_TIMES_OUT -> new SandboxSocketAddressResolver(host -> {
        throw new UnknownHostException(host + ": Temporary failure in name resolution");
      });
      case CONNECT_TIMES_OUT -> (host, requested, context, promise) -> promise.failed(new SocketTimeoutException("Connect Timeout"));
      default -> (host, requested, context, promise) -> promise.succeeded(
          List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), port))
      );
    };
  }

  void serve() {
    while (!listener.isClosed()) {
      try {
        Socket socket = listener.accept();
        accepted.incrementAndGet();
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
      byte[] head = new byte[READ_BYTES];
      int read = input.read(head);
      OutputStream output = socket.getOutputStream();
      switch (behaviour) {
        case RESETS -> socket.setSoLinger(true, 0);
        case ANSWERS_GARBAGE -> output.write("NOT HTTP AT ALL\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        case ENDS_THE_BODY_EARLY -> output.write(
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc".getBytes(StandardCharsets.US_ASCII)
        );
        case ENDS_INSIDE_ITS_HEAD -> output.write("HTTP/1.1 200 OK\r\nContent-".getBytes(StandardCharsets.US_ASCII));
        case ENDS_THE_BODY_EARLY_AFTER_A_RESET_PHRASE -> output.write(
            "HTTP/1.1 200 Reset\r\nContent-Length: 10\r\n\r\nabc".getBytes(StandardCharsets.US_ASCII)
        );
        case HOLDS -> {
          while (read >= 0) {
            read = input.read(head);
          }
        }
        case READS_SLOWLY -> {
          byte[] small = new byte[SLOW_READ_BYTES];
          while (read >= 0) {
            Thread.sleep(SLOW_READ_PAUSE_MILLIS);
            read = input.read(small);
          }
        }
        case SENDS_ITS_HEAD_AND_HOLDS -> {
          output.write("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc".getBytes(StandardCharsets.US_ASCII));
          output.flush();
          while (read >= 0) {
            read = input.read(head);
          }
        }
        default -> {
        }
      }
      output.flush();
    } catch (IOException | InterruptedException ended) {
      return;
    }
  }

  @Override
  public void close() throws IOException {
    listener.close();
  }
}
