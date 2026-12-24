package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.stream.Stream;
import org.eclipse.jetty.io.Connection;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.server.AbstractConnector;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.internal.HttpConnection;
import org.eclipse.jetty.util.BufferUtil;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

@Timeout(60)
class HeadAfterClosingAnswerTest {

  private static final long WAIT_SECONDS = 15;
  private static final long POLL_MILLIS = 10;
  private static final int UPLOAD_CHUNKS = 64;
  private static final String FIRST_HEAD = "GET http://asked.example/ HTTP/1.1\r\nHost: asked.example\r\n\r\n";
  private static final String AFTER_HEAD = "GET http://after.example/ HTTP/1.1\r\nHost: after.example\r\n\r\n";
  private static final List<NetworkRule> RULES = List.of(
      new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "the second request"),
      NetworkRule.allowHost("after.example", "the request after the closing answer")
  );

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("uncountedBodies")
  void neverReadsTheHeadAfteraClosingAnswerBehindAnUncountedBody(
      ProxyConnector connector,
      String framing,
      @TempDir Path socketDirectory
  ) throws Exception {
    String first = "POST http://asked.example/ HTTP/1.1\r\nHost: asked.example\r\n" + framing;
    String second = "GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\n\r\n";

    closesWithoutReadingOn(connector, socketDirectory, first + second + AFTER_HEAD,
        "HTTP POST http://asked.example/ decision=DENY",
        "HTTP GET <no target> refused=400 a head after a body the proxy could not count", "400 Bad Request");
  }

  static Stream<Arguments> uncountedBodies() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(
                "Transfer-Encoding: chunked\r\n\r\n0000000000000000\r\n\r\n",
                "Content-Length: 0000000000000000000\r\n\r\n"
            )
            .map(framing -> Arguments.of(connector, framing)));
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("allowedHeads")
  void neverDecidesOrLooksUpAnAllowedHeadAfteraClosingAnswerBehindCountedBodies(
      ProxyConnector connector,
      String after,
      @TempDir Path socketDirectory
  ) throws Exception {
    String second = "GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\nConnection: close\r\n\r\n";
    String first = "POST http://asked.example/ HTTP/1.1\r\nHost: asked.example\r\nContent-Length: 3\r\n\r\nabc";

    closesWithoutReadingOn(connector, socketDirectory, first + second + after,
        "HTTP POST http://asked.example/ decision=DENY", "HTTP GET http://denied.example/ decision=DENY", "403 Forbidden");
  }

  static Stream<Arguments> allowedHeads() {
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> Stream.of(AFTER_HEAD, "CONNECT after.example:443 HTTP/1.1\r\nHost: after.example:443\r\n\r\n")
            .map(head -> Arguments.of(connector, head)));
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void regressionNeverReadsTheRestOfaRefusedUploadBeyondSixteenChunksAsaHead(
      ProxyConnector connector,
      @TempDir Path socketDirectory
  ) throws Exception {
    String second = "POST http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\nTransfer-Encoding: chunked\r\n\r\n"
        + "1\r\nx\r\n".repeat(UPLOAD_CHUNKS) + "0\r\n\r\n";

    closesWithoutReadingOn(connector, socketDirectory, FIRST_HEAD + second + AFTER_HEAD,
        "HTTP GET http://asked.example/ decision=DENY", "HTTP POST http://denied.example/ decision=DENY", "403 Forbidden");
  }

  private static void closesWithoutReadingOn(
      ProxyConnector connector,
      Path socketDirectory,
      String wire,
      String firstLine,
      String secondLine,
      String secondStatus
  ) throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    List<String> looked = new CopyOnWriteArrayList<>();
    List<String> asked = new CopyOnWriteArrayList<>();
    CompletableFuture<Decision> firstDecision = new CompletableFuture<>();
    CountDownLatch firstAsked = new CountDownLatch(1);
    HeldCompletionPool pool = new HeldCompletionPool(WAIT_SECONDS);
    AtomicBoolean bufferedTogether = new AtomicBoolean();
    AtomicReference<Thread> reader = new AtomicReference<>();
    AtomicReference<HttpConnection> connection = new AtomicReference<>();
    Server server = bufferingServer(pool, wire, bufferedTogether, reader, connection);
    String answers;
    try (
        SandboxProxyServer proxy = connector.start(socketDirectory, RULES, Optional.of(request -> {
          asked.add(request.host());
          firstAsked.countDown();
          return firstDecision;
        }), line -> {
          diagnostics.add(line);
          if (line.equals(secondLine)) {
            pool.secondAnswered.countDown();
          }
        }, (host, port, context, promise) -> {
          looked.add(host + ":" + port);
          promise.failed(new UnknownHostException("no lookup"));
        }, server);
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      conversation.send(wire);
      assertThat(firstAsked.await(WAIT_SECONDS, TimeUnit.SECONDS))
          .isTrue();
      awaitThat(() -> leftTheFillLoop(reader.get()));
      firstDecision.complete(Decision.DENY);
      answers = conversation.readToEnd();
      HttpConnection answering = connection.get();
      awaitThat(() -> answering.getParser()
          .isTerminated());
      conversation.close();
      ProxyConnections.millisUntilNoneOpen(server, TimeUnit.SECONDS.toMillis(WAIT_SECONDS));
      assertThat(ProxyConnections.open(server))
          .isZero();
      assertThat(pool.released.await(WAIT_SECONDS, TimeUnit.SECONDS))
          .isTrue();
    }

    assertThat(bufferedTogether.get())
        .isTrue();
    assertThat(pool.heldInTime.get())
        .isTrue();
    assertThat(asked)
        .containsExactly("asked.example");
    assertThat(looked)
        .isEmpty();
    assertThat(diagnostics)
        .filteredOn(line -> !line.startsWith("proxy "))
        .containsExactly(firstLine, secondLine);
    assertThat(answers)
        .startsWith("HTTP/1.1 403 ")
        .contains("HTTP/1.1 " + secondStatus + "\r\n", "\r\nConnection: close\r\n")
        .containsOnlyOnce("\r\nConnection: close\r\n");
    assertThat(answers.split("HTTP/1.1 ", -1))
        .hasSize(3);
  }

  private static Server bufferingServer(
      HeldCompletionPool pool,
      String wire,
      AtomicBoolean bufferedTogether,
      AtomicReference<Thread> reader,
      AtomicReference<HttpConnection> connection
  ) {
    return new Server(pool) {
      @Override
      protected void doStart() throws Exception {
        for (Connector listener : getConnectors()) {
          HttpConnectionFactory production = listener.getConnectionFactory(HttpConnectionFactory.class);
          production.getHttpConfiguration()
              .addCustomizer((request, headers) -> {
                reader.compareAndSet(null, Thread.currentThread());
                connection.compareAndSet(null, (HttpConnection) request.getConnectionMetaData()
                    .getConnection());
                return request;
              });
          AbstractConnector accepting = (AbstractConnector) listener;
          accepting.addConnectionFactory(new HttpConnectionFactory(production.getHttpConfiguration()) {
            @Override
            public Connection newConnection(Connector connector, EndPoint socket) {
              return production.newConnection(connector, buffering(socket, wire, bufferedTogether));
            }
          });
        }
        super.doStart();
      }
    };
  }

  private static EndPoint buffering(EndPoint socket, String wire, AtomicBoolean bufferedTogether) {
    int bytes = wire.getBytes(StandardCharsets.US_ASCII).length;
    ByteBuffer pipeline = BufferUtil.allocate(bytes);
    return (EndPoint) Proxy.newProxyInstance(
        EndPoint.class.getClassLoader(), new Class<?>[] {EndPoint.class}, (self, method, arguments) -> {
          if ("fill".equals(method.getName()) && !bufferedTogether.get()) {
            while (pipeline.remaining() < bytes) {
              int filled = socket.fill(pipeline);
              if (filled <= 0) {
                return filled;
              }
            }
            int filled = BufferUtil.append((ByteBuffer) arguments[0], pipeline);
            assertThat(filled)
                .isEqualTo(bytes);
            bufferedTogether.set(true);
            return filled;
          }
          try {
            return method.invoke(socket, arguments);
          } catch (InvocationTargetException thrown) {
            throw thrown.getCause();
          }
        }
    );
  }

  private static boolean leftTheFillLoop(Thread reader) {
    String fillLoop = HttpConnection.class.getName() + ".onFillable";
    return Arrays.stream(reader.getStackTrace())
        .map(frame -> frame.getClassName() + "." + frame.getMethodName())
        .noneMatch(fillLoop::equals);
  }

  private static void awaitThat(BooleanSupplier reached) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS);
    while (!reached.getAsBoolean() && System.nanoTime() < deadline) {
      TimeUnit.MILLISECONDS.sleep(POLL_MILLIS);
    }
    assertThat(reached.getAsBoolean())
        .isTrue();
  }
}
