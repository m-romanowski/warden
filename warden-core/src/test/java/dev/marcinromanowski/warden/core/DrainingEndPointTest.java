package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.entry;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.channels.ReadPendingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import org.eclipse.jetty.http.HttpCompliance;
import org.eclipse.jetty.io.Connection;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.server.AbstractConnector;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.server.internal.HttpConnection;
import org.eclipse.jetty.unixdomain.server.UnixDomainServerConnector;
import org.eclipse.jetty.util.BufferUtil;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.thread.Scheduler;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class DrainingEndPointTest {

  private static final long READ_WAIT_SECONDS = 5;
  private static final int READER_RUNS = 200;
  private static final int LATE_HEADS = 4;
  private static final int CLIENT_READ_MILLIS = 10_000;
  private static final String LATE_HEAD = "GET http://late.example:81/z HTTP/1.1\r\nHost: late.example:81\r\nConnection: close\r\n\r\n";

  private final AtomicInteger closes = new AtomicInteger();
  private final AtomicInteger shutdowns = new AtomicInteger();
  private final AtomicInteger fills = new AtomicInteger();
  private final AtomicReference<Runnable> afterTheFirstQuestion = new AtomicReference<>(() -> {});
  private final AtomicReference<Callback> writing = new AtomicReference<>();
  private final AtomicReference<Callback> fillInterest = new AtomicReference<>();
  private final AtomicReference<Connection> connection = new AtomicReference<>();
  private final EndPoint inner = (EndPoint) Proxy.newProxyInstance(
      EndPoint.class.getClassLoader(), new Class<?>[] {EndPoint.class}, (self, method, arguments) -> {
        switch (method.getName()) {
          case "close" -> closes.incrementAndGet();
          case "shutdownOutput" -> shutdowns.incrementAndGet();
          case "write" -> writing.set((Callback) arguments[0]);
          case "fillInterested" -> {
            if (!fillInterest.compareAndSet(null, (Callback) arguments[0])) {
              throw new ReadPendingException();
            }
          }
          case "tryFillInterested" -> {
            return fillInterest.compareAndSet(null, (Callback) arguments[0]);
          }
          case "getConnection" -> {
            return connection.get();
          }
          case "isFillInterested" -> {
            return answered(fillInterest.get() != null);
          }
          case "isOutputShutdown" -> {
            return answered(shutdowns.get() > 0);
          }
          case "fill" -> {
            fills.incrementAndGet();
            return 0;
          }
          default -> {
            return method.getReturnType() == boolean.class ? false : null;
          }
        }
        return null;
      }
  );
  private final Utf8HostEndPoint endPoint = new Utf8HostEndPoint(
      inner, Runnable::run, WrappedEndPoints.STARTED, new Utf8HostRequestStream(8192, HttpCompliance.RFC9110)
  );

  private boolean answered(boolean state) {
    afterTheFirstQuestion.getAndSet(() -> {})
        .run();
    return state;
  }

  private void answering() {
    connection.set(new HttpConnection(new HttpConfiguration(), new ServerConnector(new Server()), inner));
  }

  @Test
  void reportsTheConnectionsOwnFillInterestBeforeAnyDrain() {
    endPoint.fillInterested(Callback.NOOP);

    assertThat(inner.isFillInterested())
        .isTrue();
    assertThat(endPoint.isFillInterested())
        .isTrue();
  }

  @Test
  void neverReportsTheDrainsFillInterestAsTheConnectionsOwn() {
    answering();

    endPoint.close(null);

    assertThat(fillInterest.get())
        .isInstanceOf(InputDrain.class);
    assertThat(inner.isFillInterested())
        .isTrue();
    assertThat(endPoint.isFillInterested())
        .isFalse();
  }

  @Test
  void neverReportsTheConnectionsOwnFillInterestOnceTheOutputIsShutWithoutaDrain() {
    endPoint.fillInterested(Callback.NOOP);

    endPoint.shutdownOutput();

    assertThat(endPoint.draining())
        .isNull();
    assertThat(inner.isFillInterested())
        .isTrue();
    assertThat(endPoint.isFillInterested())
        .isFalse();
  }

  @Test
  void neverReportsTheConnectionsOwnFillInterestOnceaDrainStarts() {
    answering();
    endPoint.fillInterested(Callback.NOOP);
    Callback registered = fillInterest.get();

    endPoint.close(null);

    assertThat(fillInterest.get())
        .isSameAs(registered)
        .isNotInstanceOf(InputDrain.class);
    assertThat(inner.isFillInterested())
        .isTrue();
    assertThat(endPoint.isFillInterested())
        .isFalse();
  }

  @Test
  void neverReportsTheDrainsFillInterestWhenTheDrainStartsBetweenItsTwoQuestions() {
    answering();
    afterTheFirstQuestion.set(() -> endPoint.close(null));

    boolean reported = endPoint.isFillInterested();

    assertThat(fillInterest.get())
        .isInstanceOf(InputDrain.class);
    assertThat(reported)
        .isFalse();
  }

  @Test
  void closesAtOnceWhileaWriteIsPending() {
    answering();
    endPoint.write(Callback.NOOP, ByteBuffer.wrap(new byte[1]));

    endPoint.close(null);

    assertThat(closes.get())
        .isEqualTo(1);
    assertThat(shutdowns.get())
        .isZero();
  }

  @Test
  void drainsOnceaWriteHasFailed() {
    answering();
    endPoint.write(Callback.NOOP, ByteBuffer.wrap(new byte[1]));
    writing.get()
        .failed(new IOException("the client went away"));

    endPoint.close(null);

    assertThat(closes.get())
        .isZero();
    assertThat(shutdowns.get())
        .isEqualTo(1);
  }

  @Test
  void closesaConnectionThatIsNotAnsweringWithoutDraining() {
    endPoint.close(null);

    assertThat(closes.get())
        .isEqualTo(1);
    assertThat(shutdowns.get())
        .isZero();
  }

  @Test
  void leavesaDrainAloneOnaSecondClose() {
    answering();
    endPoint.close(null);

    endPoint.close(null);

    assertThat(closes.get())
        .isZero();
    assertThat(shutdowns.get())
        .isEqualTo(1);
  }

  @Test
  void endsTheConnectionWhenTheTimerCannotBeScheduled() {
    answering();
    Scheduler stopped = (Scheduler) Proxy.newProxyInstance(
        Scheduler.class.getClassLoader(), new Class<?>[] {Scheduler.class}, (self, method, arguments) -> {
          if ("schedule".equals(method.getName())) {
            throw new RejectedExecutionException("the scheduler stopped");
          }
          return method.getReturnType() == boolean.class ? false : null;
        }
    );
    Utf8HostEndPoint withoutTimers = new Utf8HostEndPoint(
        inner, Runnable::run, stopped, new Utf8HostRequestStream(8192, HttpCompliance.RFC9110)
    );

    withoutTimers.close(null);
    withoutTimers.close(null);

    assertThat(closes.get())
        .isEqualTo(1);
  }

  @Test
  void wakesTheDrainForaFillTheConnectionWaitedOn() {
    answering();
    AtomicInteger connectionWoken = new AtomicInteger();
    endPoint.fillInterested(Callback.from(connectionWoken::incrementAndGet));
    endPoint.close(null);
    int readsBefore = fills.get();

    fillInterest.get()
        .succeeded();

    assertThat(connectionWoken.get())
        .isZero();
    assertThat(fills.get())
        .isGreaterThan(readsBefore);
  }

  @Test
  void endsTheDrainForaFailedFillTheConnectionWaitedOn() {
    answering();
    AtomicInteger connectionFailed = new AtomicInteger();
    endPoint.fillInterested(Callback.from(connectionFailed::get, failure -> connectionFailed.incrementAndGet()));
    endPoint.close(null);

    fillInterest.get()
        .failed(new IOException("closed"));

    assertThat(connectionFailed.get())
        .isZero();
    assertThat(closes.get())
        .isEqualTo(1);
  }

  @Test
  void readsTheSocketOnlyInTheDrainWhenTheConnectionFillsDuringIt() throws Exception {
    CountDownLatch drainReading = new CountDownLatch(1);
    CountDownLatch drainMayReturn = new CountDownLatch(1);
    AtomicInteger reading = new AtomicInteger();
    AtomicInteger mostReading = new AtomicInteger();
    Utf8HostEndPoint draining = answeringOver(buffer -> {
      mostReading.accumulateAndGet(reading.incrementAndGet(), Math::max);
      try {
        if (drainReading.getCount() > 0) {
          drainReading.countDown();
          drainMayReturn.await(READ_WAIT_SECONDS, TimeUnit.SECONDS);
        }
        return 0;
      } catch (InterruptedException interrupted) {
        Thread.currentThread()
            .interrupt();
        throw new InterruptedIOException("the row was interrupted");
      } finally {
        reading.decrementAndGet();
      }
    });
    Thread closing = Thread.ofPlatform()
        .start(() -> draining.close(null));
    drainReading.await(READ_WAIT_SECONDS, TimeUnit.SECONDS);

    final int filled = draining.fill(BufferUtil.allocate(1024));
    drainMayReturn.countDown();
    closing.join();

    assertThat(mostReading.get())
        .isEqualTo(1);
    assertThat(filled)
        .isNegative();
  }

  @Test
  void handsTheParserNoClientByteOnceaDrainRuns() throws Exception {
    byte[] nextHead = "GET http://late.example/ HTTP/1.1\r\nHost: late.example\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
    AtomicInteger reads = new AtomicInteger();
    Utf8HostEndPoint draining = answeringOver(
        buffer -> reads.incrementAndGet() == 1 ? 0 : BufferUtil.append(buffer, ByteBuffer.wrap(nextHead))
    );
    draining.close(null);
    int readsByTheDrain = reads.get();

    int filled = draining.fill(BufferUtil.allocate(1024));

    assertThat(filled)
        .isNegative();
    assertThat(reads.get())
        .isEqualTo(readsByTheDrain);
  }

  @Test
  void handsTheParserNoReleasedByteItStillHoldsOnceaDrainRuns() throws Exception {
    byte[] pipelined = "GET http://late.example/ HTTP/1.1\r\nHost: late.example\r\n\r\n".repeat(40)
        .getBytes(StandardCharsets.US_ASCII);
    AtomicInteger reads = new AtomicInteger();
    Utf8HostEndPoint draining = answeringOver(
        buffer -> reads.incrementAndGet() == 1 ? BufferUtil.append(buffer, ByteBuffer.wrap(pipelined)) : 0
    );
    assertThat(draining.fill(BufferUtil.allocate(64)))
        .isPositive();
    draining.close(null);

    int filled = draining.fill(BufferUtil.allocate(pipelined.length));

    assertThat(filled)
        .isNegative();
  }

  @Test
  void registersNoFillInterestBesideaRunningDrainAndHandsTheConnectionItsEnd() throws Exception {
    answering();
    endPoint.close(null);
    AtomicInteger connectionWoken = new AtomicInteger();

    endPoint.fillInterested(Callback.from(connectionWoken::incrementAndGet));
    boolean tried = endPoint.tryFillInterested(Callback.from(connectionWoken::incrementAndGet));

    assertThat(fillInterest.get())
        .isInstanceOf(InputDrain.class);
    assertThat(tried)
        .isTrue();
    assertThat(connectionWoken.get())
        .isEqualTo(2);
    assertThat(endPoint.fill(BufferUtil.allocate(8)))
        .isNegative();
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void answersTheConnectionsFillInterestAndRefusesNoneWhenaDrainTakesTheSocketsInterestFirst(boolean tryingOnly) throws Exception {
    AtomicReference<Callback> socketInterest = new AtomicReference<>();
    AtomicReference<Utf8HostEndPoint> wrapping = new AtomicReference<>();
    AtomicBoolean drainStarted = new AtomicBoolean();
    EndPoint socket = (EndPoint) Proxy.newProxyInstance(
        EndPoint.class.getClassLoader(), new Class<?>[] {EndPoint.class}, (self, method, arguments) -> {
          String name = method.getName();
          if ("fillInterested".equals(name) || "tryFillInterested".equals(name)) {
            Callback registering = (Callback) arguments[0];
            if (!(registering instanceof InputDrain) && drainStarted.compareAndSet(false, true)) {
              wrapping.get()
                  .close(null);
            }
            boolean registered = socketInterest.compareAndSet(null, registering);
            if ("tryFillInterested".equals(name)) {
              return registered;
            }
            if (!registered) {
              throw new ReadPendingException();
            }
            return null;
          }
          return switch (name) {
            case "fill" -> 0;
            case "getConnection" -> connection.get();
            case "isFillInterested" -> socketInterest.get() != null;
            default -> method.getReturnType() == boolean.class ? false : null;
          };
        }
    );
    connection.set(new HttpConnection(new HttpConfiguration(), new ServerConnector(new Server()), socket));
    Utf8HostEndPoint draining = new Utf8HostEndPoint(
        socket, Runnable::run, WrappedEndPoints.STARTED, new Utf8HostRequestStream(8192, HttpCompliance.RFC9110)
    );
    wrapping.set(draining);
    AtomicInteger connectionWoken = new AtomicInteger();
    Callback waiting = Callback.from(connectionWoken::incrementAndGet);

    if (tryingOnly) {
      assertThat(draining.tryFillInterested(waiting))
          .isTrue();
    } else {
      draining.fillInterested(waiting);
    }

    assertThat(socketInterest.get())
        .isInstanceOf(InputDrain.class);
    assertThat(connectionWoken.get())
        .isEqualTo(1);
    assertThat(draining.fill(BufferUtil.allocate(8)))
        .isNegative();
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("answersThatEndaConnectionWhileItsClientStillWrites")
  @Timeout(120)
  void overlapsNoReadAndRegistersNoSecondFillInterestThroughTheServerOnceaDrainRuns(
      ProxyConnector connector,
      String shape,
      String head,
      @TempDir Path socketDirectory
  ) throws Exception {
    AtomicInteger overlappingReads = new AtomicInteger();
    AtomicInteger pendingReads = new AtomicInteger();
    AtomicInteger socketReads = new AtomicInteger();
    HttpConnectionFactory production = SandboxProxyServer.connectionFactory();
    HttpConnectionFactory watched = new HttpConnectionFactory(production.getHttpConfiguration()) {
      @Override
      public Connection newConnection(Connector listener, EndPoint endPoint) {
        return production.newConnection(listener, watchingReads(endPoint, overlappingReads, pendingReads, socketReads));
      }
    };
    Server server = new Server();
    AbstractConnector listening = switch (connector) {
      case TCP -> new ServerConnector(server, watched);
      case UNIX_DOMAIN -> new UnixDomainServerConnector(server, watched);
    };
    if (listening instanceof ServerConnector tcp) {
      tcp.setHost(InetAddress.getLoopbackAddress()
          .getHostAddress());
    }
    if (listening instanceof UnixDomainServerConnector unix) {
      unix.setUnixDomainPath(socketDirectory.resolve(ProxyConnector.PROXY_SOCKET));
    }
    server.addConnector(listening);
    server.setHandler(SandboxProxyServer.handlers(
        server,
        List.of(new NetworkRule("denied.example", Optional.empty(), Decision.DENY, "denied"), NetworkRule.allowHost("*", "every other")),
        Optional.empty(), "readers", line -> {
        }, ReportedResolver.of((host, port, context, promise) -> promise.failed(new UnknownHostException(host)))
    ));
    server.start();
    int port = listening instanceof ServerConnector tcp ? tcp.getLocalPort() : -1;
    try {
      for (int run = 0; run < READER_RUNS; run++) {
        try (ProxyConversation conversation = opened(connector, port, socketDirectory)) {
          conversation.send(head);
          writeOnAfterTheAnswer(conversation, run);
        }
      }
    } finally {
      server.stop();
    }

    assertThat(socketReads.get())
        .isPositive();
    assertThat(Map.of("overlapping reads", overlappingReads.get(), "fill interests refused as pending", pendingReads.get()))
        .containsOnly(entry("overlapping reads", 0), entry("fill interests refused as pending", 0));
  }

  static Stream<Arguments> answersThatEndaConnectionWhileItsClientStillWrites() {
    Map<String, String> heads = Map.of(
        "deny-unfinished-body", "POST http://denied.example/x HTTP/1.1\r\nHost: denied.example\r\nContent-Length: 70\r\n\r\nabc",
        "lookup-fails-unfinished-body", "POST http://a.example/x HTTP/1.1\r\nHost: a.example\r\nContent-Length: 70\r\n\r\nabc",
        "expect", "POST http://denied.example/x HTTP/1.1\r\nHost: denied.example\r\nExpect: 100-continue\r\nContent-Length: 70\r\n\r\n"
    );
    return Stream.of(ProxyConnector.values())
        .flatMap(connector -> heads.entrySet()
            .stream()
            .sorted(Map.Entry.comparingByKey())
            .map(head -> Arguments.of(connector, head.getKey(), head.getValue())));
  }

  private static void writeOnAfterTheAnswer(ProxyConversation conversation, int run) {
    String late = LATE_HEAD.repeat(LATE_HEADS);
    try {
      switch (run % 4) {
        case 0 -> conversation.send("x".repeat(70) + late + "z".repeat(run * 300));
        case 1 -> conversation.send(late);
        case 2 -> {
          conversation.input()
              .read();
          conversation.send(late);
        }
        default -> {
        }
      }
      conversation.readToEnd();
    } catch (IOException ended) {
      NoOp.ignore(ended);
    }
  }

  private static ProxyConversation opened(ProxyConnector connector, int port, Path socketDirectory) throws IOException {
    if (connector == ProxyConnector.TCP) {
      Socket socket = new Socket(InetAddress.getLoopbackAddress(), port);
      socket.setSoTimeout(CLIENT_READ_MILLIS);
      return new ProxyConversation(socket.getInputStream(), socket.getOutputStream(), socket);
    }
    SelectingUnixSocket socket = SelectingUnixSocket.connect(
        socketDirectory.resolve(ProxyConnector.PROXY_SOCKET), Duration.ofMillis(CLIENT_READ_MILLIS)
    );
    return new ProxyConversation(socket.input(), socket.output(), socket);
  }

  private static EndPoint watchingReads(EndPoint socket, AtomicInteger overlapping, AtomicInteger pending, AtomicInteger reads) {
    AtomicInteger reading = new AtomicInteger();
    return (EndPoint) Proxy.newProxyInstance(
        EndPoint.class.getClassLoader(), new Class<?>[] {EndPoint.class}, (self, method, arguments) -> {
          boolean fill = "fill".equals(method.getName());
          if (fill) {
            reads.incrementAndGet();
            if (reading.incrementAndGet() > 1) {
              overlapping.incrementAndGet();
            }
          }
          try {
            return method.invoke(socket, arguments);
          } catch (InvocationTargetException thrown) {
            if (thrown.getCause() instanceof ReadPendingException) {
              pending.incrementAndGet();
            }
            throw thrown.getCause();
          } finally {
            if (fill) {
              reading.decrementAndGet();
            }
          }
        }
    );
  }

  private Utf8HostEndPoint answeringOver(DrainFill socket) {
    EndPoint reading = (EndPoint) Proxy.newProxyInstance(
        EndPoint.class.getClassLoader(), new Class<?>[] {EndPoint.class}, (self, method, arguments) -> switch (method.getName()) {
          case "fill" -> socket.into((ByteBuffer) arguments[0]);
          case "getConnection" -> connection.get();
          default -> method.getReturnType() == boolean.class ? "tryFillInterested".equals(method.getName()) : null;
        }
    );
    connection.set(new HttpConnection(new HttpConfiguration(), new ServerConnector(new Server()), reading));
    return new Utf8HostEndPoint(reading, Runnable::run, WrappedEndPoints.STARTED, new Utf8HostRequestStream(8192, HttpCompliance.RFC9110));
  }

  @Test
  void wakesTheConnectionForItsFillBeforeAnyDrain() {
    AtomicInteger connectionWoken = new AtomicInteger();

    endPoint.fillInterested(Callback.from(connectionWoken::incrementAndGet));
    fillInterest.get()
        .succeeded();

    assertThat(connectionWoken.get())
        .isEqualTo(1);
  }
}
