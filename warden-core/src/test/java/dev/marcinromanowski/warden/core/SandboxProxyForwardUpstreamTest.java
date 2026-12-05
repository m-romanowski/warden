package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.management.UnixOperatingSystemMXBean;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import org.eclipse.jetty.client.AbstractConnectionPool;
import org.eclipse.jetty.client.Destination;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.client.transport.HttpDestination;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.SocketAddressResolver;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class SandboxProxyForwardUpstreamTest {

  private static final List<NetworkRule> EVERY_HOST = List.of(NetworkRule.allowHost("*", "every host"));
  private static final int NAMES = 50;
  private static final int UPSTREAMS_WHILE_ONE_CLOSES = 2;
  private static final long SWEPT_MILLIS = 1_000;
  private static final long WAIT_MILLIS = 10_000;
  private static final long POLL_MILLIS = 10;
  private static final int PATIENT_MILLIS = 20_000;
  private static final long SLOW_ORIGIN_MILLIS = 10_000;

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 120, unit = TimeUnit.SECONDS)
  void holdsNoMoreUpstreamsThanExchangesInFlight(ProxyConnector connector, @TempDir Path directory) throws Exception {
    UnixOperatingSystemMXBean process = (UnixOperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean();
    try (CapOrigin origin = CapOrigin.answering();
        SandboxProxyServer proxy = connector.start(directory, EVERY_HOST, Optional.empty(), line -> Thread.onSpinWait(),
            origin.resolver())) {
      long most = 0;
      try (ProxyConversation client = connector.open(proxy, directory)) {
        awaitThat(() -> proxy.budget()
            .servedCount() == 1);
        final long base = process.getOpenFileDescriptorCount();
        for (int each = 0; each < NAMES; each++) {
          String host = "name" + each + ".example";
          client.send("GET http://" + host + "/ HTTP/1.1\r\nHost: " + host + "\r\n\r\n");
          assertThat(client.readHead())
              .startsWith("HTTP/1.1 200 ");
          client.input()
              .readNBytes(2);
          most = Math.max(most, process.getOpenFileDescriptorCount() - origin.open() - base);
        }
      }

      assertThat(most)
          .isLessThanOrEqualTo(UPSTREAMS_WHILE_ONE_CLOSES);
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void dropsaDestinationIdleForSixtySeconds(ProxyConnector connector, @TempDir Path directory) {
    Server server = new Server();
    try (SandboxProxyServer _ = connector.start(directory, EVERY_HOST, Optional.empty(), line -> Thread.onSpinWait(),
        NowhereResolver.resolver(), server)) {
      HttpClient forwarding = server.getDescendant(SandboxForwardProxyHandler.class)
          .getHttpClient();

      assertThat(forwarding.getDestinationIdleTimeout())
          .isEqualTo(Duration.ofSeconds(60)
              .toMillis());
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void closesaConnectionMadeForAnExchangeThatLeft(ProxyConnector connector, @TempDir Path directory) throws Exception {
    CountDownLatch resolving = new CountDownLatch(1);
    CountDownLatch resolve = new CountDownLatch(1);
    Server server = new Server();
    try (CapOrigin origin = CapOrigin.answering()) {
      SocketAddressResolver delayed = (host, port, context, promise) -> Thread.ofPlatform()
          .start(() -> {
            resolving.countDown();
            awaitQuietly(resolve);
            promise.succeeded(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), origin.port())));
          });
      try (SandboxProxyServer proxy = connector.start(directory, EVERY_HOST, Optional.empty(), line -> Thread.onSpinWait(),
          ProxyAssembly.of(delayed, server));
          ProxyConversation client = connector.open(proxy, directory)) {
        client.send("GET http://slow.example/ HTTP/1.1\r\nHost: slow.example\r\n\r\n");
        resolving.await();
        HttpDestination destination = onlyDestination(server);
        destination.getHttpExchanges()
            .forEach(exchange -> exchange.getRequest()
                .abort(new IOException("the exchange left")));
        AbstractConnectionPool pool = (AbstractConnectionPool) destination.getConnectionPool();
        resolve.countDown();
        awaitThat(() -> pool.getConnectionCount() > 0);
        long resolved = System.nanoTime();
        awaitThat(() -> pool.getIdleConnectionCount() == 0 && pool.getConnectionCount() == 0);

        assertThat(pool.getIdleConnectionCount())
            .isZero();
        assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - resolved))
            .isLessThanOrEqualTo(SWEPT_MILLIS);
      }
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void stillAnswersFromaSlowOrigin(ProxyConnector connector, @TempDir Path directory) throws Exception {
    try (CapOrigin origin = CapOrigin.answeringAfter(SLOW_ORIGIN_MILLIS);
        SandboxProxyServer proxy = connector.startOnItsOwnServer(directory, EVERY_HOST, line -> Thread.onSpinWait(),
            origin.resolver())) {
      try (ProxyConversation patient = patient(connector, proxy, directory)) {
        patient.send("GET http://slow.example/ HTTP/1.1\r\nHost: slow.example\r\nConnection: close\r\n\r\n");

        assertThat(patient.readHead())
            .startsWith("HTTP/1.1 200 ");
      }
    }
  }

  private static ProxyConversation patient(ProxyConnector connector, SandboxProxyServer proxy, Path directory) throws IOException {
    if (connector == ProxyConnector.TCP) {
      Socket socket = new Socket(InetAddress.getLoopbackAddress(), proxy.port());
      socket.setSoTimeout(PATIENT_MILLIS);
      return new ProxyConversation(socket.getInputStream(), socket.getOutputStream(), socket);
    }
    SelectingUnixSocket socket = SelectingUnixSocket.connect(directory.resolve(ProxyConnector.PROXY_SOCKET),
        Duration.ofMillis(PATIENT_MILLIS));
    return new ProxyConversation(socket.input(), socket.output(), socket);
  }

  private static HttpDestination onlyDestination(Server server) throws InterruptedException {
    HttpClient client = server.getContainedBeans(HttpClient.class)
        .iterator()
        .next();
    awaitThat(() -> !client.getDestinations()
        .isEmpty());
    Destination destination = client.getDestinations()
        .getFirst();
    return (HttpDestination) destination;
  }

  private static void awaitQuietly(CountDownLatch latch) {
    try {
      latch.await(WAIT_MILLIS, TimeUnit.MILLISECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static void awaitThat(BooleanSupplier reached) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(WAIT_MILLIS);
    while (!reached.getAsBoolean() && System.nanoTime() < deadline) {
      Thread.sleep(POLL_MILLIS);
    }
  }
}
