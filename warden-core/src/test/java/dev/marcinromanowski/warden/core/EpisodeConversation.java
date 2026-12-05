package dev.marcinromanowski.warden.core;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

record EpisodeConversation(InputStream input, OutputStream output, Closeable halfClose, Closeable connection) implements Closeable {

  void send(String raw) throws IOException {
    output.write(raw.getBytes(StandardCharsets.US_ASCII));
    output.flush();
  }

  @Override
  public void close() throws IOException {
    connection.close();
  }
}
