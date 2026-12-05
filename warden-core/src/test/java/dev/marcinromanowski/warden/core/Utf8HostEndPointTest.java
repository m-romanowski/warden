package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.NetworkRule;
import java.net.InetAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.eclipse.jetty.http.HttpCompliance;
import org.eclipse.jetty.io.ByteArrayEndPoint;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.util.BufferUtil;
import org.eclipse.jetty.util.Callback;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@Timeout(30)
class Utf8HostEndPointTest {

  private static final int CLIENT_READ_MILLIS = 10_000;
  private static final long CLOSED_AFTER_THE_CLIENT_MILLIS = 1_000;
  private static final String RAW = "GET http://faß.example/ HTTP/1.1\r\nHost: faß.example\r\n\r\n";
  private static final String READ = "GET http://xn--fa-hia.example/ HTTP/1.1\r\nHost: xn--fa-hia.example\r\n\r\n";

  @Test
  void handsOutaReadHeadAcrossFillsTooSmallForIt() throws Exception {
    Utf8HostEndPoint endPoint = endPoint(RAW);
    StringBuilder read = new StringBuilder();
    ByteBuffer small = BufferUtil.allocate(8);

    while (read.length() < READ.length()) {
      BufferUtil.clear(small);
      assertThat(endPoint.fill(small))
          .isPositive();
      read.append(BufferUtil.toString(small, StandardCharsets.ISO_8859_1));
    }

    assertThat(read)
        .hasToString(READ);
  }

  @Test
  void answersaFillWithNothingWhenNothingHasArrived() throws Exception {
    Utf8HostEndPoint endPoint = endPoint("");

    assertThat(endPoint.fill(BufferUtil.allocate(8)))
        .isZero();
  }

  @Test
  void callsaReaderBackAtOnceWhileReadBytesAreStillWaiting() throws Exception {
    Utf8HostEndPoint endPoint = endPoint(RAW);
    endPoint.fill(BufferUtil.allocate(8));
    CountDownLatch calledBack = new CountDownLatch(1);

    endPoint.fillInterested(Callback.from(calledBack::countDown));

    assertThat(calledBack.await(5, TimeUnit.SECONDS))
        .isTrue();
  }

  @Test
  void answersaTryForFillInterestAtOnceWhileReadBytesAreStillWaiting() throws Exception {
    Utf8HostEndPoint endPoint = endPoint(RAW);
    endPoint.fill(BufferUtil.allocate(8));
    CountDownLatch calledBack = new CountDownLatch(1);

    assertThat(endPoint.tryFillInterested(Callback.from(calledBack::countDown)))
        .isTrue();
    assertThat(calledBack.await(5, TimeUnit.SECONDS))
        .isTrue();
  }

  @Test
  void callsaReaderBackThroughThePoolAndNeverOnTheThreadThatAsked() throws Exception {
    ByteArrayEndPoint delegate = new ByteArrayEndPoint();
    delegate.addInput(RAW, StandardCharsets.UTF_8);
    List<Runnable> pool = new ArrayList<>();
    Utf8HostEndPoint endPoint = new Utf8HostEndPoint(
        delegate, pool::add, WrappedEndPoints.STARTED, new Utf8HostRequestStream(8192, HttpCompliance.RFC9110)
    );
    endPoint.fill(BufferUtil.allocate(8));
    AtomicInteger calledBack = new AtomicInteger();

    endPoint.fillInterested(Callback.from(calledBack::incrementAndGet));
    int beforeThePoolRan = calledBack.get();
    pool.forEach(Runnable::run);

    assertThat(List.of(beforeThePoolRan, calledBack.get()))
        .containsExactly(0, 1);
  }

  @Test
  void keepsItsInputOpenWhileBytesHeldPastTheClientsEndAreStillWaiting() throws Exception {
    ByteArrayEndPoint delegate = new ByteArrayEndPoint();
    delegate.addInput("GET http://faß.example/ HTTP/1.1\r\nHost: fa", StandardCharsets.UTF_8);
    delegate.addInputEOF();
    Utf8HostEndPoint endPoint = WrappedEndPoints.over(delegate);

    endPoint.fill(BufferUtil.allocate(8));

    assertThat(delegate.isInputShutdown())
        .isTrue();
    assertThat(endPoint.isInputShutdown())
        .isFalse();
  }

  @Test
  void handsOutaHeadTheClientEndedInsideBeforeTheEnd() throws Exception {
    String partial = "GET http://faß.example/ HTTP/1.1\r\nHost: fa";
    ByteArrayEndPoint delegate = new ByteArrayEndPoint();
    delegate.addInput(partial, StandardCharsets.UTF_8);
    delegate.addInputEOF();
    Utf8HostEndPoint endPoint = WrappedEndPoints.over(delegate);
    ByteBuffer buffer = BufferUtil.allocate(1024);

    int filled = endPoint.fill(buffer);

    assertThat(BufferUtil.toString(buffer, StandardCharsets.UTF_8))
        .isEqualTo(partial);
    assertThat(filled)
        .isPositive();
    assertThat(endPoint.fill(buffer))
        .isEqualTo(-1);
  }

  @Test
  void namesTheProxysEndOnlyWhenItClosesaConnectionTheClientHadNotEnded() throws Exception {
    Utf8HostEndPoint open = endPoint(RAW);
    ByteArrayEndPoint ending = new ByteArrayEndPoint();
    ending.addInputEOF();
    Utf8HostEndPoint ended = WrappedEndPoints.over(ending);
    ended.fill(BufferUtil.allocate(8));

    open.close(null);
    ended.close(null);

    assertThat(open.writes()
        .endedHereAt())
        .isPresent();
    assertThat(ended.writes()
        .endedHereAt())
        .isEmpty();
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {
      "GET http://allowed.example/x HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
      "GET http://allowed.example/x HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: x\r\n\r\n"
  })
  void endsaConnectionWhoseHeadItFailsToReadWithOne400AndOneLineAndClosesOnceItsClientCloses(String head) throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    HttpConfiguration production = SandboxProxyServer.connectionFactory()
        .getHttpConfiguration();
    Server server = new Server();
    ServerConnector listener = new ServerConnector(server, new Utf8HostConnectionFactory(
        production, read -> new Utf8HostRequestStream(read.getRequestHeaderSize(), read.getHttpCompliance(), sent -> {
          throw new IllegalStateException("a reading that fails");
        })
    ));
    listener.setHost(InetAddress.getLoopbackAddress()
        .getHostAddress());
    server.addConnector(listener);
    server.setErrorHandler(new SandboxErrorHandler(new ExchangeLines(diagnostics::add, OptionalLong::empty)));
    server.setHandler(SandboxProxyServer.handlers(
        server, List.of(NetworkRule.allowHost("*", "every host")), Optional.empty(), "unread", diagnostics::add,
        ReportedResolver.of((host, port, context, promise) -> promise.failed(new UnknownHostException("no lookup")))
    ));
    server.start();
    String read;
    long closedAfterMillis;
    try {
      try (Socket client = new Socket(InetAddress.getLoopbackAddress(), listener.getLocalPort())) {
        client.setSoTimeout(CLIENT_READ_MILLIS);
        client.getOutputStream()
            .write(head.getBytes(StandardCharsets.US_ASCII));
        read = new String(client.getInputStream()
            .readAllBytes(), StandardCharsets.ISO_8859_1);
      }
      long started = System.nanoTime();
      while (!listener.getConnectedEndPoints()
          .isEmpty() && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 2 * CLOSED_AFTER_THE_CLIENT_MILLIS) {
        TimeUnit.MILLISECONDS.sleep(10);
      }
      closedAfterMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
    } finally {
      server.stop();
    }

    assertThat(read)
        .startsWith("HTTP/1.1 400 ")
        .containsOnlyOnce("HTTP/1.1 ");
    assertThat(diagnostics)
        .containsExactly("HTTP <no target> refused=400 a head the proxy could not read");
    assertThat(closedAfterMillis)
        .isLessThan(CLOSED_AFTER_THE_CLIENT_MILLIS);
  }

  private static Utf8HostEndPoint endPoint(String input) {
    ByteArrayEndPoint delegate = new ByteArrayEndPoint();
    delegate.addInput(input, StandardCharsets.UTF_8);
    return WrappedEndPoints.over(delegate);
  }
}
