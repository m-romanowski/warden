package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.channels.SocketChannel;
import java.util.List;

record HostAttempts(List<String> outcomes, List<SocketChannel> connected) implements AutoCloseable {

  @Override
  public void close() throws IOException {
    for (SocketChannel channel : connected) {
      channel.close();
    }
  }
}
