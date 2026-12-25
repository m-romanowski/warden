package dev.marcinromanowski.warden.examples.broker;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;

final class ScriptedService implements AutoCloseable {

  private static final int WAIT_MILLIS = 10_000;

  private final ServerSocket listener;
  private Socket accepted;

  private ScriptedService(ServerSocket listener) {
    this.listener = listener;
  }

  static ScriptedService start() throws IOException {
    ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
    listener.setSoTimeout(WAIT_MILLIS);
    return new ScriptedService(listener);
  }

  URI uri() {
    return URI.create("http://127.0.0.1:" + listener.getLocalPort());
  }

  String acceptAndReadTheHead() throws IOException {
    accepted = listener.accept();
    accepted.setSoTimeout(WAIT_MILLIS);
    StringBuilder head = new StringBuilder();
    while (head.indexOf("\r\n\r\n") < 0) {
      head.append((char) accepted.getInputStream()
          .read());
    }
    return head.toString();
  }

  void write(String raw) throws IOException {
    accepted.getOutputStream()
        .write(raw.getBytes(StandardCharsets.US_ASCII));
    accepted.getOutputStream()
        .flush();
  }

  void hangUp() throws IOException {
    accepted.close();
  }

  boolean endedByItsClient() throws IOException {
    try {
      return accepted.getInputStream()
          .read() < 0;
    } catch (SocketTimeoutException open) {
      return false;
    } catch (IOException reset) {
      return true;
    }
  }

  @Override
  public void close() throws IOException {
    listener.close();
    if (accepted != null) {
      accepted.close();
    }
  }
}
