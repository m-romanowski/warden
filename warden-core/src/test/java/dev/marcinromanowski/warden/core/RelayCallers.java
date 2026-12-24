package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

final class RelayCallers implements AutoCloseable {

  private static final Duration SERVED_WITHIN = Duration.ofSeconds(3);
  private static final Duration NO_FURTHER_ONE_FOR = Duration.ofMillis(300);

  private final List<SocketChannel> bridged = new ArrayList<>();
  private final List<Socket> callers = new ArrayList<>();
  private final Set<SocketChannel> served = new LinkedHashSet<>();

  RelayCallers(int port, UnixDomainSocketAddress bridge, int offered) throws IOException {
    for (int each = 0; each < offered; each++) {
      SocketChannel sandboxSide = SocketChannel.open(bridge);
      bridged.add(sandboxSide);
      sandboxSide.configureBlocking(false);
      Socket caller = new Socket(InetAddress.getLoopbackAddress(), port);
      callers.add(caller);
      caller.getOutputStream()
          .write('x');
    }
  }

  int servedOnceSettledAt(int expected) throws Exception {
    long deadline = System.nanoTime() + SERVED_WITHIN.toNanos();
    while (countServed() < expected && System.nanoTime() < deadline) {
      Thread.sleep(10);
    }
    Thread.sleep(NO_FURTHER_ONE_FOR.toMillis());
    return countServed();
  }

  static long writtenUntilNobodyReads(SocketChannel sandboxSide) throws Exception {
    sandboxSide.configureBlocking(false);
    long total = 0;
    int refusedInaRow = 0;
    while (refusedInaRow < 20) {
      int written = sandboxSide.write(ByteBuffer.allocate(64 * 1024));
      total += written;
      refusedInaRow = written == 0 ? refusedInaRow + 1 : 0;
      if (written == 0) {
        Thread.sleep(10);
      }
    }
    return total;
  }

  void thePayloadEndsOneServed() throws IOException {
    served.iterator()
        .next()
        .close();
  }

  private int countServed() throws IOException {
    for (SocketChannel sandboxSide : bridged) {
      if (!served.contains(sandboxSide) && sandboxSide.read(ByteBuffer.allocate(1)) > 0) {
        served.add(sandboxSide);
      }
    }
    return served.size();
  }

  @Override
  public void close() throws IOException {
    for (SocketChannel sandboxSide : bridged) {
      sandboxSide.close();
    }
    for (Socket caller : callers) {
      caller.close();
    }
  }
}
