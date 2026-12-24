package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxLimits;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.Channels;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class ControlPlaneRelayDiagnosticsTest {

  private Path directory;
  private final List<Throwable> uncaught = new CopyOnWriteArrayList<>();
  private Thread.UncaughtExceptionHandler handlerBefore;

  @BeforeEach
  void openTheSocketDirectoryAndCatchWhatThreadsHandOver() throws IOException {
    directory = Files.createTempDirectory(Path.of("/tmp"), "warden-relay-");
    handlerBefore = Thread.getDefaultUncaughtExceptionHandler();
    Thread.setDefaultUncaughtExceptionHandler((thread, failure) -> uncaught.add(failure));
  }

  @AfterEach
  void removeTheSocketDirectory() throws IOException {
    Thread.interrupted();
    Thread.setDefaultUncaughtExceptionHandler(handlerBefore);
    Files.deleteIfExists(directory.resolve("control.sock"));
    Files.delete(directory);
  }

  static Stream<Arguments> consumerFailures() {
    return Stream.of(
        Arguments.of("a runtime failure", new IllegalStateException("report refused")),
        Arguments.of("an error", new StubError()),
        Arguments.of("a checked failure", new CheckedFailure("a consumer written in Kotlin may throw this"))
    );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("consumerFailures")
  void acceptFailureWhoseReportFailsKeepsTheLoopAcceptingAndTheCloseHolds(String shape, Throwable reportFailure) throws Exception {
    ControlPlaneRelay relay = ControlPlaneRelay.start(directory.resolve("control.sock"), refusing("accept failed", reportFailure),
        Duration.ofSeconds(1), failingOnceOnAccept());

    assertThat(relayedThrough(relay))
        .isEqualTo("ping");
    int port = relay.port();
    relay.close();

    assertThat(listening(port))
        .isFalse();
    assertThat(uncaught)
        .contains(reportFailure);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("consumerFailures")
  void connectionFailureWhoseReportFailsReachesTheThreadsHandlerAndNeverTheClose(String shape, Throwable reportFailure)
      throws Exception {
    Path socket = directory.resolve("control.sock");
    ControlPlaneRelay relay = ControlPlaneRelay.start(socket, refusing("connection failed", reportFailure),
        Duration.ofSeconds(1), acceptingOnlyBrokenConnections());
    try (Socket client = new Socket(InetAddress.getLoopbackAddress(), relay.port());
        SocketChannel sandboxSide = SocketChannel.open(StandardProtocolFamily.UNIX)) {
      sandboxSide.connect(UnixDomainSocketAddress.of(socket));
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
      while (uncaught.isEmpty() && System.nanoTime() < deadline) {
        Thread.sleep(20);
      }

      assertThat(uncaught)
          .containsExactly(reportFailure);
      assertThat(catchThrowable(relay::close))
          .isNull();
    }
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void closeReturnsOnlyOnceTheAcceptLoopHasLeftItsListener(boolean interrupted) throws Exception {
    AtomicBoolean left = new AtomicBoolean();
    ControlPlaneRelay relay = ControlPlaneRelay.start(directory.resolve("control.sock"), message -> {},
        Duration.ofSeconds(5), leavingAcceptLate(left, Duration.ofMillis(300)));
    Thread.sleep(50);
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }

    relay.close();

    assertThat(Thread.interrupted())
        .isEqualTo(interrupted);
    assertThat(left)
        .isTrue();
  }

  @Test
  void interruptArrivingWhileCloseWaitsDoesNotEndTheWaitAndComesBack() throws Exception {
    AtomicBoolean left = new AtomicBoolean();
    ControlPlaneRelay relay = ControlPlaneRelay.start(directory.resolve("control.sock"), message -> {},
        Duration.ofSeconds(5), leavingAcceptLate(left, Duration.ofMillis(600)));
    Thread.sleep(50);
    AtomicBoolean statusAfter = new AtomicBoolean();
    AtomicBoolean leftAtReturn = new AtomicBoolean();
    Thread closer = new Thread(() -> {
      relay.close();
      leftAtReturn.set(left.get());
      statusAfter.set(Thread.currentThread()
          .isInterrupted());
    });

    closer.start();
    Thread.sleep(150);
    closer.interrupt();
    closer.join(TimeUnit.SECONDS.toMillis(10));

    assertThat(leftAtReturn)
        .isTrue();
    assertThat(statusAfter)
        .isTrue();
  }

  @Test
  void waitForAnAcceptLoopThatNeverLeavesEndsAtTheDrain() throws Exception {
    AtomicBoolean left = new AtomicBoolean();
    ControlPlaneRelay relay = ControlPlaneRelay.start(directory.resolve("control.sock"), message -> {},
        Duration.ofMillis(300), leavingAcceptLate(left, Duration.ofSeconds(4)));
    Thread.sleep(50);

    long started = System.nanoTime();
    relay.close();

    assertThat(Duration.ofNanos(System.nanoTime() - started))
        .isGreaterThanOrEqualTo(Duration.ofMillis(300))
        .isLessThan(Duration.ofSeconds(3));
    assertThat(left)
        .isFalse();
  }

  @Test
  void drainUnderOneMillisecondCannotMakeCloseWaitForever() throws Exception {
    AtomicBoolean left = new AtomicBoolean();
    ControlPlaneRelay relay = ControlPlaneRelay.start(directory.resolve("control.sock"), message -> {},
        Duration.ofNanos(1), leavingAcceptLate(left, Duration.ofSeconds(3)));
    Thread.sleep(50);

    CompletableFuture<Void> close = CompletableFuture.runAsync(relay::close);

    assertThat(catchThrowable(() -> close.get(2, TimeUnit.SECONDS)))
        .isNull();
  }

  @Test
  void closeFromTheAcceptThreadsOwnConsumerDoesNotWaitForItself() throws Exception {
    AtomicReference<ControlPlaneRelay> relay = new AtomicReference<>();
    CountDownLatch published = new CountDownLatch(1);
    CompletableFuture<Duration> closeTook = new CompletableFuture<>();
    Consumer<String> consumer = message -> {
      if (message.contains("accept failed")) {
        try {
          published.await();
        } catch (InterruptedException _) {
          return;
        }
        long started = System.nanoTime();
        relay.get()
            .close();
        closeTook.complete(Duration.ofNanos(System.nanoTime() - started));
      }
    };
    relay.set(ControlPlaneRelay.start(directory.resolve("control.sock"), consumer, Duration.ofSeconds(4), failingOnceOnAccept()));
    published.countDown();

    assertThat(closeTook.get(10, TimeUnit.SECONDS))
        .isLessThan(Duration.ofSeconds(2));
  }

  @Test
  void acceptFailingForGoodPausesBetweenItsReports() throws Exception {
    AtomicInteger reports = new AtomicInteger();
    ServerSocket failing = new ServerSocket(0, 50, InetAddress.getLoopbackAddress()) {
      @Override
      public Socket accept() throws IOException {
        throw new IOException("Too many open files");
      }
    };
    ControlPlaneRelay relay = ControlPlaneRelay.start(directory.resolve("control.sock"), message -> {
      if (message.contains("accept failed")) {
        reports.incrementAndGet();
      }
    }, Duration.ofSeconds(1), failing);

    Thread.sleep(500);
    long started = System.nanoTime();
    relay.close();

    assertThat(reports.get())
        .isBetween(2, 12);
    assertThat(Duration.ofNanos(System.nanoTime() - started))
        .isLessThan(Duration.ofMillis(900));
  }

  @Test
  void socketFailureWhileOpenIsReportedAndTheLoopKeepsAccepting() throws Exception {
    List<String> reported = new CopyOnWriteArrayList<>();
    AtomicBoolean failed = new AtomicBoolean();
    ServerSocket failingOnce = new ServerSocket(0, 50, InetAddress.getLoopbackAddress()) {
      @Override
      public Socket accept() throws IOException {
        if (!failed.getAndSet(true)) {
          throw new SocketException("Too many open files");
        }
        return super.accept();
      }
    };
    ControlPlaneRelay relay = ControlPlaneRelay.start(directory.resolve("control.sock"), reported::add, Duration.ofSeconds(1),
        failingOnce);

    assertThat(relayedThrough(relay))
        .isEqualTo("ping");
    relay.close();

    assertThat(reported)
        .anyMatch(message -> message.contains("accept failed"));
  }

  @Test
  void acceptFailingBecauseTheRelayClosesIsNotReported() throws Exception {
    List<String> reported = new CopyOnWriteArrayList<>();
    CountDownLatch closed = new CountDownLatch(1);
    CountDownLatch accepting = new CountDownLatch(1);
    ServerSocket failingOnClose = new ServerSocket(0, 50, InetAddress.getLoopbackAddress()) {
      @Override
      public Socket accept() throws IOException {
        accepting.countDown();
        try {
          closed.await();
        } catch (InterruptedException _) {
          Thread.currentThread()
              .interrupt();
        }
        throw new IOException("the listener went away");
      }

      @Override
      public void close() throws IOException {
        super.close();
        closed.countDown();
        LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(100));
      }
    };
    ControlPlaneRelay relay = ControlPlaneRelay.start(directory.resolve("control.sock"), reported::add, Duration.ofSeconds(2),
        failingOnClose);
    assertThat(accepting.await(5, TimeUnit.SECONDS))
        .isTrue();

    relay.close();

    assertThat(reported)
        .noneMatch(message -> message.contains("accept failed"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"relay-pairing", "relay-accept"})
  void loopThreadThatCannotStartClosesBothListenersEndsTheOtherAndThrows(String refused) throws Exception {
    List<Thread> built = new CopyOnWriteArrayList<>();
    StubError failure = new StubError();
    Path socket = directory.resolve("control.sock");
    ServerSocket tcp = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());

    Throwable thrown = catchThrowable(() -> ControlPlaneRelay.start(socket, message -> {}, Duration.ofSeconds(1), tcp,
        (name, body) -> {
          Thread thread = name.endsWith(refused) ? refusingToStart(body, failure) : SandboxThreads.namedDaemonThread(name, body);
          built.add(thread);
          return thread;
        }));

    assertThat(thrown)
        .isSameAs(failure);
    assertThat(tcp.isClosed())
        .isTrue();
    assertThat(catchThrowable(() -> {
      try (SocketChannel client = SocketChannel.open(StandardProtocolFamily.UNIX)) {
        client.connect(UnixDomainSocketAddress.of(socket));
      }
    }))
        .isInstanceOf(IOException.class);
    for (Thread loop : built) {
      loop.join(TimeUnit.SECONDS.toMillis(5));
    }
    assertThat(built)
        .hasSize(2)
        .noneMatch(Thread::isAlive);
  }

  @Test
  void connectionThreadThatCannotStartClosesThatConnectionReportsItAndKeepsAccepting() throws Exception {
    List<String> reported = new CopyOnWriteArrayList<>();
    AtomicBoolean failed = new AtomicBoolean();
    ControlPlaneRelay relay = ControlPlaneRelay.start(directory.resolve("control.sock"), reported::add, Duration.ofSeconds(2),
        new ServerSocket(0, 50, InetAddress.getLoopbackAddress()), (name, body) -> {
          Thread thread = SandboxThreads.namedDaemonThread(name, body);
          if (name.endsWith("relay-connection") && !failed.getAndSet(true)) {
            return refusingToStart(body, new StubError());
          }
          return thread;
        });

    try (Socket first = new Socket(InetAddress.getLoopbackAddress(), relay.port())) {
      first.setSoTimeout(5000);
      assertThat(first.getInputStream()
          .read())
          .isEqualTo(-1);
    }
    assertThat(relayedThrough(relay))
        .isEqualTo("ping");
    relay.close();

    assertThat(reported)
        .anyMatch(message -> message.contains("connection failed"));
  }

  @Test
  void closingAgainOrFromSeveralThreadsReportsStoppedOnce() throws Exception {
    List<String> reported = new CopyOnWriteArrayList<>();
    ControlPlaneRelay relay = ControlPlaneRelay.start(directory.resolve("control.sock"), reported::add, Duration.ofSeconds(1));

    List<CompletableFuture<Void>> closes = new ArrayList<>();
    for (int caller = 0; caller < 8; caller++) {
      closes.add(CompletableFuture.runAsync(relay::close));
    }
    for (CompletableFuture<Void> close : closes) {
      close.get(10, TimeUnit.SECONDS);
    }
    relay.close();

    assertThat(reported)
        .filteredOn(message -> message.startsWith("control-plane relay stopped"))
        .hasSize(1);
  }

  @Test
  void connectionWaitingWhenTheRelayClosesReportsNoFailure() throws Exception {
    List<String> reported = new CopyOnWriteArrayList<>();
    ControlPlaneRelay relay = ControlPlaneRelay.start(directory.resolve("control.sock"), reported::add, Duration.ofSeconds(1));
    try (Socket client = new Socket(InetAddress.getLoopbackAddress(), relay.port())) {
      Thread.sleep(200);

      relay.close();
      Thread.sleep(300);

      assertThat(reported)
          .noneMatch(message -> message.contains("connection failed"));
    }
  }

  @Test
  void callerNoBridgedConnectionTakesIsClosedWithNoByteOnceThePairingWaitPassesAndIsReported() throws Exception {
    List<String> reported = new CopyOnWriteArrayList<>();
    Duration pairingWait = SandboxTimeouts.MINIMUM_CONTROL_PLANE_PAIRING_WAIT;
    try (
        ControlPlaneRelay relay = ControlPlaneRelay.start(directory.resolve("control.sock"), reported::add, Duration.ofSeconds(1),
            pairingWait, SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS);
        Socket caller = new Socket(InetAddress.getLoopbackAddress(), relay.port())
    ) {
      caller.setSoTimeout((int) pairingWait.plusSeconds(5)
          .toMillis());
      long started = System.nanoTime();
      int first = caller.getInputStream()
          .read();
      Duration waited = Duration.ofNanos(System.nanoTime() - started);

      assertThat(first)
          .isEqualTo(-1);
      assertThat(waited)
          .isLessThan(pairingWait.plusSeconds(5));
      String line = "control-plane relay closed a caller no bridged connection took within " + pairingWait;
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
      while (!reported.contains(line) && System.nanoTime() < deadline) {
        Thread.sleep(20);
      }
      assertThat(reported)
          .contains(line);
    }
  }

  @Test
  void closeWhoseTcpListenerFailsToCloseStillClosesTheUnixListenerAndReportsAndThrowsTheFailure() throws Exception {
    List<String> reported = new CopyOnWriteArrayList<>();
    Path socket = directory.resolve("control.sock");
    ControlPlaneRelay relay = ControlPlaneRelay.start(socket, reported::add, Duration.ofSeconds(1), failingToClose());

    Throwable thrown = catchThrowable(relay::close);

    assertThat(thrown)
        .hasRootCauseMessage("close refused");
    assertThat(reported)
        .anyMatch(message -> message.startsWith("control-plane relay stopped"));
    Throwable connect = catchThrowable(() -> {
      try (SocketChannel client = SocketChannel.open(StandardProtocolFamily.UNIX)) {
        client.connect(UnixDomainSocketAddress.of(socket));
      }
    });
    assertThat(connect)
        .isInstanceOf(IOException.class);
  }

  @Test
  void closeLeavesNoListenerByTheTimeItReturns() throws Exception {
    Path socket = directory.resolve("control.sock");
    int stillListening = 0;
    for (int attempt = 0; attempt < 200; attempt++) {
      ControlPlaneRelay relay = ControlPlaneRelay.start(socket, message -> {}, Duration.ofSeconds(5));
      LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(2));
      relay.close();
      if (listening(relay.port())) {
        stillListening++;
      }
      Files.deleteIfExists(socket);
    }

    assertThat(stillListening)
        .isZero();
  }

  private static Thread refusingToStart(Runnable body, Error failure) {
    return new Thread(body) {
      @Override
      public synchronized void start() {
        throw failure;
      }
    };
  }

  private static Consumer<String> refusing(String part, Throwable failure) {
    return message -> {
      if (message.contains(part)) {
        rethrow(failure);
      }
    };
  }

  private static void rethrow(Throwable failure) {
    if (failure instanceof CheckedFailure checked) {
      checked.throwUndeclared();
    }
    if (failure instanceof Error error) {
      throw error;
    }
    throw (RuntimeException) failure;
  }

  private String relayedThrough(ControlPlaneRelay relay) throws Exception {
    try (Socket client = new Socket(InetAddress.getLoopbackAddress(), relay.port());
        SocketChannel sandboxSide = SocketChannel.open(StandardProtocolFamily.UNIX)) {
      sandboxSide.connect(UnixDomainSocketAddress.of(directory.resolve("control.sock")));
      client.getOutputStream()
          .write("ping".getBytes(StandardCharsets.US_ASCII));
      CompletableFuture<String> received = CompletableFuture.supplyAsync(() -> {
        try {
          return new String(Channels.newInputStream(sandboxSide)
              .readNBytes(4), StandardCharsets.US_ASCII);
        } catch (IOException failed) {
          return failed.toString();
        }
      });
      return received.get(5, TimeUnit.SECONDS);
    }
  }

  private static boolean listening(int port) {
    try (Socket probe = new Socket(InetAddress.getLoopbackAddress(), port)) {
      return probe.isConnected();
    } catch (IOException refused) {
      return false;
    }
  }

  private static ServerSocket leavingAcceptLate(AtomicBoolean left, Duration late) throws IOException {
    return new ServerSocket(0, 50, InetAddress.getLoopbackAddress()) {
      @Override
      public Socket accept() throws IOException {
        try {
          return super.accept();
        } catch (IOException closed) {
          try {
            Thread.sleep(late);
          } catch (InterruptedException _) {
            Thread.currentThread()
                .interrupt();
          }
          left.set(true);
          throw closed;
        }
      }
    };
  }

  private static ServerSocket acceptingOnlyBrokenConnections() throws IOException {
    return new ServerSocket(0, 50, InetAddress.getLoopbackAddress()) {
      @Override
      public Socket accept() throws IOException {
        Socket accepted = super.accept();
        return new Socket() {
          @Override
          public InputStream getInputStream() throws IOException {
            accepted.close();
            throw new IOException("this connection is broken");
          }
        };
      }
    };
  }

  private static ServerSocket failingOnceOnAccept() throws IOException {
    AtomicBoolean failed = new AtomicBoolean();
    return new ServerSocket(0, 50, InetAddress.getLoopbackAddress()) {
      @Override
      public Socket accept() throws IOException {
        if (!failed.getAndSet(true)) {
          throw new IOException("accept refused once");
        }
        return super.accept();
      }
    };
  }

  private static ServerSocket failingToClose() throws IOException {
    return new ServerSocket(0, 50, InetAddress.getLoopbackAddress()) {
      @Override
      public void close() throws IOException {
        super.close();
        throw new IOException("close refused");
      }
    };
  }
}
