package dev.marcinromanowski.warden.core;

import java.io.ByteArrayOutputStream;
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
import java.util.function.Consumer;
import org.eclipse.jetty.util.SocketAddressResolver;

final class PathOrigin implements AutoCloseable {

  private static final int READ_BYTES = 65_536;
  private static final int SLOW_READ_BYTES = 8192;
  private static final long SLOW_READ_PAUSE_MILLIS = 10;
  private static final int CHUNKS = 128;
  private static final int CHUNK_BYTES = 8192;
  private static final int BIG_BYTES = 4 * 1024 * 1024;

  private final ServerSocket http;
  private final ServerSocket echo;
  private final int closedPort;
  private final List<Socket> accepted = new CopyOnWriteArrayList<>();

  private PathOrigin(ServerSocket http, ServerSocket echo, int closedPort) {
    this.http = http;
    this.echo = echo;
    this.closedPort = closedPort;
  }

  static PathOrigin start() throws IOException {
    int closedPort;
    try (ServerSocket gone = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      closedPort = gone.getLocalPort();
    }
    PathOrigin origin = new PathOrigin(
        new ServerSocket(0, 50, InetAddress.getLoopbackAddress()), new ServerSocket(0, 50, InetAddress.getLoopbackAddress()), closedPort
    );
    origin.serve(origin.http, origin::answer);
    origin.serve(origin.echo, PathOrigin::echoBack);
    return origin;
  }

  static byte[] pattern(int length) {
    byte[] bytes = new byte[length];
    for (int index = 0; index < length; index++) {
      bytes[index] = (byte) ('a' + index % 26);
    }
    return bytes;
  }

  SocketAddressResolver resolver() {
    return (host, port, context, promise) -> {
      int to = host.startsWith("refused") ? closedPort : host.startsWith("echo") ? echo.getLocalPort() : http.getLocalPort();
      promise.succeeded(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), to)));
    };
  }

  private void serve(ServerSocket listener, Consumer<Socket> answer) {
    Thread.ofPlatform()
        .daemon()
        .start(() -> {
          while (!listener.isClosed()) {
            try {
              Socket socket = listener.accept();
              accepted.add(socket);
              Thread.ofPlatform()
                  .daemon()
                  .start(() -> answer.accept(socket));
            } catch (IOException closed) {
              return;
            }
          }
        });
  }

  private static void echoBack(Socket socket) {
    try (socket) {
      InputStream in = socket.getInputStream();
      OutputStream out = socket.getOutputStream();
      byte[] buffer = new byte[READ_BYTES];
      int read = in.read(buffer);
      while (read >= 0) {
        out.write(buffer, 0, read);
        out.flush();
        read = in.read(buffer);
      }
    } catch (IOException ended) {
      return;
    }
  }

  private void answer(Socket socket) {
    try (socket) {
      InputStream in = socket.getInputStream();
      OutputStream out = socket.getOutputStream();
      String head = head(in);
      while (head != null) {
        String path = head.split(" ", 3)[1];
        long length = 0;
        for (String line : head.split("\r\n")) {
          String lower = line.toLowerCase(Locale.ROOT);
          if (lower.startsWith("content-length:")) {
            length = Long.parseLong(line.substring("content-length:".length())
                .strip());
          } else if (lower.startsWith("expect:")) {
            out.write("HTTP/1.1 100 Continue\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();
          }
        }
        if (!answered(path, length, in, out)) {
          return;
        }
        head = head(in);
      }
    } catch (IOException | InterruptedException ended) {
      return;
    }
  }

  private static boolean answered(String path, long length, InputStream in, OutputStream out) throws IOException, InterruptedException {
    String[] steps = path.split("/");
    switch (steps[1]) {
      case "stall", "sink" -> drain(in, READ_BYTES, 0);
      case "slow" -> drain(in, SLOW_READ_BYTES, SLOW_READ_PAUSE_MILLIS);
      case "later" -> {
        Thread.sleep(Long.parseLong(steps[2]));
        drain(in, READ_BYTES, 0);
      }
      case "wait" -> {
        skip(in, length);
        Thread.sleep(Long.parseLong(steps[2]));
        out.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".getBytes(StandardCharsets.US_ASCII));
      }
      case "chunked" -> {
        skip(in, length);
        out.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        byte[] chunk = pattern(CHUNK_BYTES);
        for (int sent = 0; sent < CHUNKS; sent++) {
          out.write((Integer.toHexString(chunk.length) + "\r\n")
              .getBytes(StandardCharsets.US_ASCII));
          out.write(chunk);
          out.write("\r\n".getBytes(StandardCharsets.US_ASCII));
        }
        out.write("0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
      }
      case "big" -> {
        skip(in, length);
        out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + BIG_BYTES + "\r\n\r\n")
            .getBytes(StandardCharsets.US_ASCII));
        out.write(pattern(BIG_BYTES));
      }
      default -> {
        long body = skip(in, length);
        String text = "got " + body;
        out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + text.length() + "\r\nX-Path: " + path + "\r\n\r\n" + text)
            .getBytes(StandardCharsets.US_ASCII));
      }
    }
    out.flush();
    return !steps[1].equals("wait");
  }

  private static void drain(InputStream in, int bytes, long pauseMillis) throws IOException, InterruptedException {
    byte[] buffer = new byte[bytes];
    while (in.read(buffer) >= 0) {
      Thread.sleep(pauseMillis);
    }
  }

  private static long skip(InputStream in, long length) throws IOException {
    byte[] buffer = new byte[READ_BYTES];
    long body = 0;
    while (body < length) {
      int read = in.read(buffer, 0, (int) Math.min(buffer.length, length - body));
      if (read < 0) {
        return body;
      }
      body += read;
    }
    return body;
  }

  private static String head(InputStream in) throws IOException {
    ByteArrayOutputStream head = new ByteArrayOutputStream();
    while (!head.toString(StandardCharsets.ISO_8859_1)
        .endsWith("\r\n\r\n")) {
      int next = in.read();
      if (next < 0) {
        return null;
      }
      head.write(next);
    }
    return head.toString(StandardCharsets.ISO_8859_1);
  }

  @Override
  public void close() throws IOException {
    http.close();
    echo.close();
    for (Socket socket : accepted) {
      socket.close();
    }
  }
}
