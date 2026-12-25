package dev.marcinromanowski.warden.core;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

final class ChunkedUpstream implements AutoCloseable {

  private final ServerSocket listener;
  private Socket accepted;

  private ChunkedUpstream(ServerSocket listener) {
    this.listener = listener;
  }

  static ChunkedUpstream start() throws IOException {
    return new ChunkedUpstream(new ServerSocket(0, 1, InetAddress.getLoopbackAddress()));
  }

  int port() {
    return listener.getLocalPort();
  }

  void acceptAndSendTheHead() throws IOException {
    acceptAndWrite("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
  }

  void acceptAndWrite(String raw) throws IOException {
    accepted = listener.accept();
    BufferedReader request = new BufferedReader(new InputStreamReader(accepted.getInputStream(), StandardCharsets.US_ASCII));
    String line = request.readLine();
    while (line != null && !line.isEmpty()) {
      line = request.readLine();
    }
    write(raw);
  }

  void send(String batch) throws IOException {
    write(Integer.toHexString(batch.length()) + "\r\n" + batch + "\r\n");
  }

  void end() throws IOException {
    write("0\r\n\r\n");
  }

  void hangUp() throws IOException {
    accepted.close();
  }

  void reset() throws IOException {
    accepted.setSoLinger(true, 0);
    accepted.close();
  }

  void write(String raw) throws IOException {
    accepted.getOutputStream()
        .write(raw.getBytes(StandardCharsets.US_ASCII));
    accepted.getOutputStream()
        .flush();
  }

  @Override
  public void close() throws IOException {
    listener.close();
    if (accepted != null) {
      accepted.close();
    }
  }
}
