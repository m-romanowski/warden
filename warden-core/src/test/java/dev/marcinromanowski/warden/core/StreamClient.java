package dev.marcinromanowski.warden.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;

final class StreamClient implements AutoCloseable {

  static final String LAST_CHUNK = "0\r\n\r\n";
  static final String UNENDED = "[the connection stayed open]";

  private final Socket socket;

  private StreamClient(Socket socket) {
    this.socket = socket;
  }

  static StreamClient sending(BrokeredChain chain, String request) throws IOException {
    Socket socket = chain.socket();
    BrokeredChain.write(socket, request);
    return new StreamClient(socket);
  }

  String readUntil(String end) throws IOException {
    InputStream input = socket.getInputStream();
    StringBuilder read = new StringBuilder();
    while (read.length() < end.length() || !read.substring(read.length() - end.length())
        .equals(end)) {
      int next = input.read();
      if (next < 0) {
        break;
      }
      read.append((char) next);
    }
    return read.toString();
  }

  String rest() {
    ByteArrayOutputStream rest = new ByteArrayOutputStream();
    byte[] buffer = new byte[64 * 1024];
    String ended = "";
    try {
      int read = socket.getInputStream()
          .read(buffer);
      while (read >= 0) {
        rest.write(buffer, 0, read);
        read = socket.getInputStream()
            .read(buffer);
      }
    } catch (SocketTimeoutException open) {
      ended = UNENDED;
    } catch (IOException reset) {
      ended = "";
    }
    return rest.toString(StandardCharsets.ISO_8859_1) + ended;
  }

  @Override
  public void close() throws IOException {
    socket.close();
  }
}
