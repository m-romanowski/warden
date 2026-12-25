package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxLimits;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiFunction;
import java.util.function.LongSupplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@Timeout(60)
class ControlPlaneRelayBoundTest {

  private static final Duration DRAIN = Duration.ofSeconds(1);
  private static final Duration LONG_DRAIN = Duration.ofSeconds(20);
  private static final Duration PAIRING_WAIT = Duration.ofSeconds(1);
  private static final Duration PAIRING_WAIT_OF_A_LOADED_MACHINE = Duration.ofSeconds(4);
  private static final Duration LONG_PAIRING_WAIT = Duration.ofMinutes(1);
  private static final int CONNECTIONS = 2;
  private static final int READ_TIMEOUT_MILLIS = 10_000;
  private static final int INTERRUPTED_ROUNDS = 400;
  private static final String CONNECTION_THREAD = "warden-sandbox-control-plane-relay-connection";
  private static final Duration GIVES_UP_AFTER = Duration.ofMillis(50);
  private static final Duration SETTLED = Duration.ofSeconds(10);
  private static final int POLLS = 5 * SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS;

  private final List<String> reported = new CopyOnWriteArrayList<>();
  private Path directory;
  private UnixDomainSocketAddress bridge;

  @BeforeEach
  void openTheSocketDirectoryOnceNoEarlierRelayThreadRuns() throws Exception {
    assertThat(settledAtMost(ControlPlaneRelayBoundTest::relayThreads, 0))
        .isZero();
    directory = Files.createTempDirectory(Path.of("/tmp"), "warden-relay-");
    bridge = UnixDomainSocketAddress.of(directory.resolve("control.sock"));
  }

  @AfterEach
  void removeTheSocketDirectory() throws IOException {
    Files.deleteIfExists(bridge.getPath());
    Files.delete(directory);
  }

  @Test
  void callersThatGaveUpOnSilentConnectionsOfThePayloadHoldNoMoreThanTheReservedShare() throws Exception {
    List<SocketChannel> silent = new ArrayList<>();
    try (ControlPlaneRelay relay = ControlPlaneRelay.start(bridge.getPath(), reported::add, DRAIN, PAIRING_WAIT,
        SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS)) {
      while (silent.size() < POLLS) {
        silent.add(SocketChannel.open(bridge));
      }
      final ProxyFixedShare reserved = reserved();
      final long threads = relayThreads();
      final long descriptors = RelayThreadCount.openDescriptors();
      for (int poll = 0; poll < POLLS; poll++) {
        giveUpOn(relay);
      }
      Thread.sleep(PAIRING_WAIT.toMillis());

      assertThat(settledAtMost(ControlPlaneRelayBoundTest::relayThreads,
          threads + SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS) - threads)
          .isEqualTo(SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS)
          .isLessThanOrEqualTo(reserved.threads());
      assertThat(settledAtMost(RelayThreadCount::openDescriptors, descriptors + reserved.descriptors()) - descriptors)
          .isLessThanOrEqualTo(reserved.descriptors());
    } finally {
      for (SocketChannel each : silent) {
        each.close();
      }
    }
  }

  @Test
  void servesItsNumberOfCallersAgainOnceThePayloadLetsGoOfItsSilentConnections() throws Exception {
    List<SocketChannel> silent = new ArrayList<>();
    try (ControlPlaneRelay relay = started(LONG_DRAIN, LONG_PAIRING_WAIT)) {
      try {
        while (silent.size() < 2 * CONNECTIONS) {
          silent.add(SocketChannel.open(bridge));
        }
        for (int poll = 0; poll < CONNECTIONS; poll++) {
          giveUpOn(relay);
        }
      } finally {
        for (SocketChannel each : silent) {
          each.close();
        }
      }

      assertServesItsNumberOfCallers(relay);
    }
  }

  @Test
  void callerWhoseWaitPassedBeforeAnyBridgedConnectionCameKeepsNone() throws Exception {
    try (ControlPlaneRelay relay = started(DRAIN, PAIRING_WAIT_OF_A_LOADED_MACHINE)) {
      for (int each = 0; each <= CONNECTIONS; each++) {
        assertClosedWithNoByte(relay);
        SocketChannel.open(bridge)
            .close();
      }

      assertServesItsNumberOfCallers(relay);
    }
  }

  @Test
  void callerWhoseWaitPassedWhileEveryConnectionWasTakenKeepsNone() throws Exception {
    try (ControlPlaneRelay relay = started(DRAIN, PAIRING_WAIT_OF_A_LOADED_MACHINE)) {
      try (RelayCallers holding = new RelayCallers(relay.port(), bridge, CONNECTIONS)) {
        assertThat(holding.servedOnceSettledAt(CONNECTIONS))
            .isEqualTo(CONNECTIONS);
        for (int each = 0; each <= CONNECTIONS; each++) {
          assertClosedWithNoByte(relay);
        }
      }

      assertServesItsNumberOfCallers(relay);
    }
  }

  @Test
  void exchangesThatEndedGaveTheirConnectionBackOnce() throws Exception {
    try (ControlPlaneRelay relay = started(DRAIN, LONG_PAIRING_WAIT)) {
      for (int exchange = 0; exchange < 3 * CONNECTIONS; exchange++) {
        servedAndEndedByThePayload(relay)
            .close();
      }

      assertServesItsNumberOfCallers(relay);
    }
  }

  @Test
  void callersThatKeepTheirSocketAfterThePayloadsEndTakeNoConnectionFromTheNext() throws Exception {
    List<Socket> lingering = new ArrayList<>();
    try (ControlPlaneRelay relay = started(LONG_DRAIN, LONG_PAIRING_WAIT)) {
      while (lingering.size() < CONNECTIONS) {
        lingering.add(servedAndEndedByThePayload(relay));
      }

      assertServesItsNumberOfCallers(relay);
    } finally {
      for (Socket caller : lingering) {
        caller.close();
      }
    }
  }

  @Test
  void callersThatHaveNotReadTheirAnswerKeepTheirConnectionFromTheNextUntilTheyHave() throws Exception {
    List<Socket> slow = new ArrayList<>();
    List<Long> written = new ArrayList<>();
    try (ControlPlaneRelay relay = started(LONG_DRAIN, LONG_PAIRING_WAIT)) {
      while (slow.size() < CONNECTIONS) {
        Socket caller = new Socket(InetAddress.getLoopbackAddress(), relay.port());
        caller.setSoTimeout(READ_TIMEOUT_MILLIS);
        slow.add(caller);
        written.add(answeredAndEndedByThePayloadWhileNobodyReads(caller));
      }
      try (RelayCallers next = new RelayCallers(relay.port(), bridge, CONNECTIONS)) {
        assertThat(next.servedOnceSettledAt(0))
            .isZero();

        assertThat(slow.getFirst()
            .getInputStream()
            .transferTo(OutputStream.nullOutputStream()))
            .isEqualTo(written.getFirst());

        assertThat(next.servedOnceSettledAt(1))
            .isEqualTo(1);
      }
    } finally {
      for (Socket caller : slow) {
        caller.close();
      }
    }
  }

  private long answeredAndEndedByThePayloadWhileNobodyReads(Socket caller) throws Exception {
    try (SocketChannel sandboxSide = SocketChannel.open(bridge)) {
      caller.getOutputStream()
          .write('x');
      assertThat(sandboxSide.read(ByteBuffer.allocate(1)))
          .isEqualTo(1);
      return RelayCallers.writtenUntilNobodyReads(sandboxSide);
    }
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void nextCallerIsServedOnlyOnceaFailedExchangeHasClosedItsBridgedConnection(boolean answeredAhead) throws Exception {
    CountDownLatch refused = new CountDownLatch(1);
    CountDownLatch released = new CountDownLatch(1);
    try (ControlPlaneRelay relay = ControlPlaneRelay.start(bridge.getPath(), reported::add, LONG_DRAIN, LONG_PAIRING_WAIT, 1,
        refusingBytesToTheFirstAndHoldingItsClose(refused, released), SandboxThreads::namedDaemonThread);
        SocketChannel failed = SocketChannel.open(bridge)) {
      if (answeredAhead) {
        failed.write(ByteBuffer.allocate(1));
      }
      try (Socket first = new Socket(InetAddress.getLoopbackAddress(), relay.port())) {
        if (!answeredAhead) {
          first.getOutputStream()
              .write('x');
          assertThat(failed.read(ByteBuffer.allocate(1)))
              .isEqualTo(1);
          failed.write(ByteBuffer.allocate(1));
        }
        refused.await();
        try (SocketChannel sandboxSide = SocketChannel.open(bridge);
            Socket next = new Socket(InetAddress.getLoopbackAddress(), relay.port())) {
          next.getOutputStream()
              .write('x');
          assertThat(sandboxSide.read(ByteBuffer.allocate(1)))
              .isEqualTo(1);
          failed.configureBlocking(false);
          assertThat(failed.read(ByteBuffer.allocate(1)))
              .isEqualTo(-1);
        }
      }
    } finally {
      released.countDown();
    }
  }

  @Test
  void bridgedConnectionIsClosedBeforeItsPermitIsGivenBack() throws Exception {
    AtomicBoolean openWhenGivenBack = new AtomicBoolean(true);
    try (SocketChannel bridged = SocketChannel.open()) {
      ControlPlanePermit permit = new ControlPlanePermit(new Semaphore(1) {
        @Override
        public void release() {
          openWhenGivenBack.set(bridged.isOpen());
          super.release();
        }
      });
      assertThat(permit.takenWithin(0))
          .isTrue();

      ControlPlaneBridged taken = new ControlPlaneBridged(bridged, ByteBuffer.allocate(1), permit);
      taken.release();

      assertThat(openWhenGivenBack)
          .isFalse();
    }
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void callersWhoseStreamsFailGiveTheirConnectionBack(boolean withAnError) throws Exception {
    try (ControlPlaneRelay relay = started(LONG_DRAIN, LONG_PAIRING_WAIT, withoutStreamsForTheFirst(CONNECTIONS, withAnError),
        SandboxThreads::namedDaemonThread)) {
      for (int each = 0; each < CONNECTIONS; each++) {
        try (SocketChannel sandboxSide = SocketChannel.open(bridge)) {
          assertClosedWithNoByte(relay);
          assertThat(sandboxSide.read(ByteBuffer.allocate(1)))
              .isEqualTo(-1);
        }
      }

      assertServesItsNumberOfCallers(relay);
    }
  }

  @Test
  void callersWhoseThreadDoesNotStartTakeNoConnection() throws Exception {
    AtomicBoolean refused = new AtomicBoolean();
    try (ControlPlaneRelay relay = started(LONG_DRAIN, LONG_PAIRING_WAIT, new ServerSocket(0, 50, InetAddress.getLoopbackAddress()),
        (name, body) -> name.equals(CONNECTION_THREAD) && !refused.getAndSet(true) ? refusingToStart(body)
            : SandboxThreads.namedDaemonThread(name, body))) {
      assertClosedWithNoByte(relay);

      assertServesItsNumberOfCallers(relay);
    }
  }

  @Test
  void callersInterruptedAroundTheMomentOfTheirPairingKeepNoConnection() throws Exception {
    AtomicReference<Thread> waiting = new AtomicReference<>();
    try (ControlPlaneRelay relay = started(DRAIN, LONG_PAIRING_WAIT, new ServerSocket(0, 50, InetAddress.getLoopbackAddress()),
        (name, body) -> {
          Thread thread = SandboxThreads.namedDaemonThread(name, body);
          if (name.equals(CONNECTION_THREAD)) {
            waiting.set(thread);
          }
          return thread;
        })) {
      for (int round = 0; round < INTERRUPTED_ROUNDS; round++) {
        waiting.set(null);
        try (Socket caller = new Socket(InetAddress.getLoopbackAddress(), relay.port())) {
          Thread connection = waitingForItsPairing(waiting);
          try (SocketChannel sandboxSide = SocketChannel.open(bridge)) {
            spin(Duration.ofNanos(1_000L * (round % 200)));
            connection.interrupt();
            connection.join();
          }
        }
      }

      assertServesItsNumberOfCallers(relay);
    }
  }

  @Test
  void closeWhileCallersWaitForaConnectionLeavesNoThreadBehind() throws Exception {
    ControlPlaneRelay relay = started(DRAIN, LONG_PAIRING_WAIT);
    try (RelayCallers holding = new RelayCallers(relay.port(), bridge, CONNECTIONS)) {
      assertThat(holding.servedOnceSettledAt(CONNECTIONS))
          .isEqualTo(CONNECTIONS);
      try (Socket waiting = new Socket(InetAddress.getLoopbackAddress(), relay.port())) {
        waiting.setSoTimeout(READ_TIMEOUT_MILLIS);

        relay.close();

        assertThat(waiting.getInputStream()
            .read())
            .isEqualTo(-1);
      }
      assertThat(settledAtMost(ControlPlaneRelayBoundTest::relayThreads, 0))
          .isZero();
    } finally {
      relay.close();
    }
  }

  private void assertServesItsNumberOfCallers(ControlPlaneRelay relay) throws Exception {
    try (RelayCallers callers = new RelayCallers(relay.port(), bridge, CONNECTIONS + 2)) {
      assertThat(callers.servedOnceSettledAt(CONNECTIONS))
          .isEqualTo(CONNECTIONS);
      callers.thePayloadEndsOneServed();
      assertThat(callers.servedOnceSettledAt(CONNECTIONS + 1))
          .isEqualTo(CONNECTIONS + 1);
    }
  }

  private static void assertClosedWithNoByte(ControlPlaneRelay relay) throws IOException {
    try (Socket caller = new Socket(InetAddress.getLoopbackAddress(), relay.port())) {
      caller.setSoTimeout(READ_TIMEOUT_MILLIS);
      assertThat(caller.getInputStream()
          .read())
          .isEqualTo(-1);
    }
  }

  private Socket servedAndEndedByThePayload(ControlPlaneRelay relay) throws IOException {
    Socket caller = new Socket(InetAddress.getLoopbackAddress(), relay.port());
    caller.setSoTimeout(READ_TIMEOUT_MILLIS);
    try (SocketChannel sandboxSide = SocketChannel.open(bridge)) {
      caller.getOutputStream()
          .write('x');
      assertThat(sandboxSide.read(ByteBuffer.allocate(1)))
          .isEqualTo(1);
    }
    assertThat(caller.getInputStream()
        .read())
        .isEqualTo(-1);
    return caller;
  }

  private ControlPlaneRelay started(Duration drain, Duration pairingWait) {
    return ControlPlaneRelay.start(bridge.getPath(), reported::add, drain, pairingWait, CONNECTIONS);
  }

  private ControlPlaneRelay started(Duration drain, Duration pairingWait, ServerSocket callers,
      BiFunction<String, Runnable, Thread> threads) {
    return ControlPlaneRelay.start(bridge.getPath(), reported::add, drain, pairingWait, CONNECTIONS, callers, threads);
  }

  private static ServerSocket withoutStreamsForTheFirst(int count, boolean withAnError) throws IOException {
    AtomicInteger accepted = new AtomicInteger();
    return new ServerSocket(0, 50, InetAddress.getLoopbackAddress()) {
      @Override
      public Socket accept() throws IOException {
        if (accepted.getAndIncrement() >= count) {
          return super.accept();
        }
        Socket broken = new Socket() {
          @Override
          public InputStream getInputStream() throws IOException {
            if (withAnError) {
              throw new StubError();
            }
            throw new IOException("this connection is broken");
          }
        };
        implAccept(broken);
        return broken;
      }
    };
  }

  private static ServerSocket refusingBytesToTheFirstAndHoldingItsClose(CountDownLatch refused, CountDownLatch released)
      throws IOException {
    AtomicBoolean accepted = new AtomicBoolean();
    return new ServerSocket(0, 50, InetAddress.getLoopbackAddress()) {
      @Override
      public Socket accept() throws IOException {
        if (accepted.getAndSet(true)) {
          return super.accept();
        }
        Socket refusing = new Socket() {
          @Override
          public OutputStream getOutputStream() {
            return refusingEveryByte(refused);
          }

          @Override
          public void close() throws IOException {
            awaitQuietly(released);
            super.close();
          }
        };
        implAccept(refusing);
        return refusing;
      }
    };
  }

  private static OutputStream refusingEveryByte(CountDownLatch refused) {
    return new OutputStream() {
      @Override
      public void write(int each) throws IOException {
        refused.countDown();
        throw new IOException("this caller takes no byte");
      }
    };
  }

  private static void awaitQuietly(CountDownLatch latch) {
    try {
      latch.await();
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static Thread refusingToStart(Runnable body) {
    return new Thread(body) {
      @Override
      public synchronized void start() {
        throw new StubError();
      }
    };
  }

  private static Thread waitingForItsPairing(AtomicReference<Thread> started) {
    while (true) {
      Thread thread = started.get();
      if (thread != null && thread.getState() == Thread.State.TIMED_WAITING) {
        return thread;
      }
      Thread.onSpinWait();
    }
  }

  private static void spin(Duration time) {
    long until = System.nanoTime() + time.toNanos();
    while (System.nanoTime() < until) {
      Thread.onSpinWait();
    }
  }

  private static void giveUpOn(ControlPlaneRelay relay) throws Exception {
    try (Socket caller = new Socket(InetAddress.getLoopbackAddress(), relay.port())) {
      caller.getOutputStream()
          .write('x');
      Thread.sleep(GIVES_UP_AFTER.toMillis());
    }
  }

  private static ProxyFixedShare reserved() {
    ProxyFixedShare without = ProxyFixedShare.onLinux(0);
    ProxyFixedShare with = ProxyFixedShare.onLinux(SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS);
    return new ProxyFixedShare(with.descriptors() - without.descriptors(), with.threads() - without.threads());
  }

  private static long settledAtMost(LongSupplier count, long expected) throws InterruptedException {
    long deadline = System.nanoTime() + SETTLED.toNanos();
    while (count.getAsLong() > expected && System.nanoTime() < deadline) {
      Thread.sleep(20);
    }
    return count.getAsLong();
  }

  private static long relayThreads() {
    return RelayThreadCount.now()
        .relay();
  }
}
