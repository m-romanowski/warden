package dev.marcinromanowski.warden.core;

import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.eclipse.jetty.server.Server;

final class ProxyConnections {

  private static final long POLL_MILLIS = 10;
  private static final long PROXY_SIDE_WAIT_SECONDS = 5;

  private ProxyConnections() {
  }

  static int open(Server server) {
    return Stream.of(server.getConnectors())
        .mapToInt(connector -> connector.getConnectedEndPoints()
            .size())
        .sum();
  }

  static Utf8HostEndPoint proxySide(Server server) throws InterruptedException {
    long from = System.nanoTime();
    while (open(server) == 0 && TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - from) < PROXY_SIDE_WAIT_SECONDS) {
      TimeUnit.MILLISECONDS.sleep(POLL_MILLIS);
    }
    return Stream.of(server.getConnectors())
        .flatMap(connector -> connector.getConnectedEndPoints()
            .stream())
        .map(endPoint -> endPoint.getConnection()
            .getEndPoint())
        .filter(Utf8HostEndPoint.class::isInstance)
        .map(Utf8HostEndPoint.class::cast)
        .findFirst()
        .orElseThrow();
  }

  static long millisUntilNoneOpen(Server server, long limitMillis) throws InterruptedException {
    return millisUntilNoneOpenSince(System.nanoTime(), server, limitMillis);
  }

  static long millisUntilNoneOpenSince(long from, Server server, long limitMillis) throws InterruptedException {
    while (open(server) > 0 && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - from) < limitMillis) {
      TimeUnit.MILLISECONDS.sleep(POLL_MILLIS);
    }
    return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - from);
  }
}
