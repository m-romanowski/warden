package dev.marcinromanowski.warden.core;

import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

record ProxyConversation(InputStream input, OutputStream output, Closeable connection) implements Closeable {

  void send(String raw) throws IOException {
    send(raw.getBytes(StandardCharsets.US_ASCII));
  }

  void send(byte[] raw) throws IOException {
    output.write(raw);
    output.flush();
  }

  String readHead() throws IOException {
    ByteArrayOutputStream head = new ByteArrayOutputStream();
    int matched = 0;
    byte[] terminator = "\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
    while (matched < terminator.length) {
      int next = input.read();
      if (next < 0) {
        break;
      }
      head.write(next);
      matched = next == terminator[matched] ? matched + 1 : (next == terminator[0] ? 1 : 0);
    }
    return head.toString(StandardCharsets.ISO_8859_1);
  }

  String readToEnd() throws IOException {
    return new String(input.readAllBytes(), StandardCharsets.ISO_8859_1);
  }

  @Override
  public void close() throws IOException {
    connection.close();
  }
}
