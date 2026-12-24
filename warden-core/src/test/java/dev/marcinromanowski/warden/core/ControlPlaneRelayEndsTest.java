package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxLimits;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketException;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@Timeout(60)
class ControlPlaneRelayEndsTest {

  private static final Duration DRAIN = Duration.ofSeconds(5);
  private static final Duration SHORT_DRAIN = Duration.ofSeconds(1);
  private static final Duration WELL_BEFORE_THE_DRAIN = Duration.ofMillis(2500);
  private static final Duration SLOW_CALLER_STARTS_AFTER = Duration.ofSeconds(1);
  private static final Duration SETTLED = Duration.ofSeconds(10);
  private static final Duration TRICKLE_GAP = Duration.ofMillis(100);
  private static final int TRICKLED_BYTES = 15;
  private static final Duration MARGIN = Duration.ofSeconds(2);
  private static final String PAIRING_THREAD = "warden-sandbox-control-plane-relay-pairing";
  private static final String CONNECTION_THREAD = "warden-sandbox-control-plane-relay-connection";
  private static final String PUMP_THREAD = "warden-sandbox-control-plane-relay-pump-out";
  private static final int SMALL_ANSWER_BYTES = 32 * 1024;
  private static final Duration INSIDE_THE_OPEN_WINDOW = Duration.ofMillis(50);
  private static final Duration PAST_THE_OPEN_WINDOW = Duration.ofSeconds(1);
  private static final int READ_TIMEOUT_MILLIS = 10_000;
  private static final int ENDED_CONNECTIONS = 20;
  private static final int SESSIONS = 5;
  private static final int CLOSES_WHILE_ACCEPTING = 50;
  private static final int CALLERS_PER_CLOSE = 20;
  private static final int LISTENING_RELAY_THREADS = 2;

  private final List<String> reported = new CopyOnWriteArrayList<>();
  private Path directory;
  private UnixDomainSocketAddress bridge;

  @BeforeEach
  void openTheSocketDirectoryOnceNoEarlierRelayThreadRuns() throws Exception {
    assertThat(settled(ControlPlaneRelayEndsTest::relayThreads, 0))
        .isZero();
    directory = Files.createTempDirectory(Path.of("/tmp"), "warden-relay-");
    bridge = UnixDomainSocketAddress.of(directory.resolve("control.sock"));
  }

  @AfterEach
  void removeTheSocketDirectory() throws IOException {
    Files.deleteIfExists(bridge.getPath());
    Files.delete(directory);
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void answerStillBeingWrittenWhenTheRelayClosesArrivesWhole(boolean anotherCallerWaits) throws Exception {
    ControlPlaneRelay relay = started(reported::add);
    List<Socket> others = new ArrayList<>();
    try (Socket caller = connect(relay)) {
      final long written = answerNobodyReadsYet(caller);
      if (anotherCallerWaits) {
        others.add(connect(relay));
        Thread.sleep(INSIDE_THE_OPEN_WINDOW.toMillis());
      }

      Duration firstClose = timed(relay::close);
      Duration secondClose = timed(relay::close);
      assertThat(List.of(firstClose, secondClose))
          .allMatch(took -> took.compareTo(WELL_BEFORE_THE_DRAIN) < 0);
      Thread.sleep(SLOW_CALLER_STARTS_AFTER.toMillis());
      long received = caller.getInputStream()
          .transferTo(OutputStream.nullOutputStream());

      assertThat(received)
          .isEqualTo(written);
    } finally {
      for (Socket other : others) {
        other.close();
      }
    }
  }

  @ParameterizedTest
  @ValueSource(ints = {SandboxLimits.MIN_CONTROL_PLANE_CONNECTIONS, SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS, 20,
      SandboxLimits.MAX_CONTROL_PLANE_CONNECTIONS})
  void everyCallerServedAtOnceHoldsTheThreadsAndDescriptorsLaunchReservesForIt(int connections) throws Exception {
    List<SocketChannel> bridged = new ArrayList<>();
    List<Socket> callers = new ArrayList<>();
    try (ControlPlaneRelay relay = startedFor(connections)) {
      while (callers.size() < connections) {
        serveOneMore(relay, bridged, callers);
      }
      long threads = settled(ControlPlaneRelayEndsTest::relayThreads, LISTENING_RELAY_THREADS + reservedThreads(connections));
      long held = RelayThreadCount.openDescriptors();
      for (int caller = 0; caller < connections; caller++) {
        callers.get(caller)
            .close();
        bridged.get(caller)
            .close();
      }
      long threadsLeft = settled(ControlPlaneRelayEndsTest::relayThreads, LISTENING_RELAY_THREADS);
      long descriptorsOfTheTest = 2L * connections;
      long released = held - settled(RelayThreadCount::openDescriptors, held - descriptorsOfTheTest - reservedDescriptors(connections));

      assertThat(threads)
          .isEqualTo(LISTENING_RELAY_THREADS + reservedThreads(connections));
      assertThat(threadsLeft)
          .isEqualTo(LISTENING_RELAY_THREADS);
      assertThat(released - descriptorsOfTheTest)
          .isEqualTo(reservedDescriptors(connections));
    } finally {
      closeAll(bridged);
      closeAll(callers);
    }
  }

  @Test
  void theMostBridgedConnectionsLaunchMayAskForWaitInTheRelaysQueueBeforeAnyCallerArrives() throws Exception {
    List<SocketChannel> bridged = new ArrayList<>();
    List<Socket> callers = new ArrayList<>();
    try (ControlPlaneRelay relay = startedFor(SandboxLimits.MAX_CONTROL_PLANE_CONNECTIONS)) {
      while (bridged.size() < SandboxLimits.MAX_CONTROL_PLANE_CONNECTIONS) {
        bridged.add(SocketChannel.open(bridge));
      }
      for (SocketChannel sandboxSide : bridged) {
        Socket caller = connect(relay);
        callers.add(caller);
        caller.getOutputStream()
            .write('x');
        assertThat(sandboxSide.read(ByteBuffer.allocate(1)))
            .isEqualTo(1);
      }
    } finally {
      closeAll(bridged);
      closeAll(callers);
    }
  }

  private void serveOneMore(ControlPlaneRelay relay, List<SocketChannel> bridged, List<Socket> callers) throws IOException {
    SocketChannel sandboxSide = SocketChannel.open(bridge);
    bridged.add(sandboxSide);
    Socket caller = connect(relay);
    callers.add(caller);
    caller.getOutputStream()
        .write('x');
    assertThat(sandboxSide.read(ByteBuffer.allocate(1)))
        .isEqualTo(1);
  }

  private static long reservedThreads(int connections) {
    return ProxyFixedShare.onLinux(connections)
        .threads() - ProxyFixedShare.onLinux(0)
        .threads();
  }

  private static long reservedDescriptors(int connections) {
    return ProxyFixedShare.onLinux(connections)
        .descriptors() - ProxyFixedShare.onLinux(0)
        .descriptors();
  }

  private static void closeAll(List<? extends Closeable> opened) throws IOException {
    for (Closeable each : opened) {
      each.close();
    }
  }

  @Test
  void callerThatStoppedReadingIsCutAtTheDrainAndTheCloseDoesNotWaitForIt() throws Exception {
    ControlPlaneRelay relay = started(reported::add);
    try (Socket caller = connect(relay)) {
      answerNobodyReadsYet(caller);

      long begun = System.nanoTime();
      Duration close = timed(relay::close);
      long rightAfterTheClose = relayThreads();
      long left = settled(ControlPlaneRelayEndsTest::relayThreads, 0);
      Duration released = Duration.ofNanos(System.nanoTime() - begun);

      assertThat(close)
          .isLessThan(WELL_BEFORE_THE_DRAIN);
      assertThat(rightAfterTheClose)
          .isPositive();
      assertThat(left)
          .isZero();
      assertThat(released)
          .isBetween(DRAIN, DRAIN.plus(SETTLED));
    }
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void callerCutAtTheDrainReadsaResetAndNotTheEndOfItsAnswer() throws Exception {
    ControlPlaneRelay relay = ControlPlaneRelay.start(bridge.getPath(), reported::add, SHORT_DRAIN);
    try (Socket caller = connect(relay)) {
      final long written = answerNobodyReadsYet(caller);
      relay.close();
      assertThat(settled(ControlPlaneRelayEndsTest::relayThreads, 0))
          .isZero();
      AtomicLong received = new AtomicLong();

      assertThat(catchThrowable(() -> readToTheEnd(caller, received)))
          .isInstanceOf(SocketException.class);
      assertThat(received.get())
          .isLessThan(written);
    }
  }

  @Test
  void answerThatEndedBeforeTheDrainPassedStaysWholeThoughTheDrainPassesBeforeItsEndIsSent() throws Exception {
    HeldSocket held = new HeldSocket(HeldSocket.END_OF_STREAM);
    ControlPlaneRelay relay = startedOn(held);
    try (Socket caller = connect(relay)) {
      answerAndEnd(caller);
      held.reached.await();
      relay.close();
      awaitNoThreadNamed(PAIRING_THREAD);
      held.released.countDown();

      assertThat(caller.getInputStream()
          .transferTo(OutputStream.nullOutputStream()))
          .isEqualTo(SMALL_ANSWER_BYTES);
      assertThat(settled(ControlPlaneRelayEndsTest::relayThreads, 0))
          .isZero();
      assertThat(held.calls)
          .containsExactly(HeldSocket.END_OF_STREAM, HeldSocket.CLOSE);
    } finally {
      held.released.countDown();
      relay.close();
    }
  }

  @Test
  void answerThatEndsOnceTheDrainCutItsCallerIsStillResetAndNeverEndedNormally() throws Exception {
    HeldSocket held = new HeldSocket(HeldSocket.LINGER);
    ControlPlaneRelay relay = startedOn(held);
    try (Socket caller = connect(relay); SocketChannel sandboxSide = SocketChannel.open(bridge)) {
      caller.getOutputStream()
          .write('x');
      sandboxSide.read(ByteBuffer.allocate(1));
      relay.close();
      held.reached.await();
      sandboxSide.close();
      awaitNoThreadNamed(CONNECTION_THREAD);
      List<String> beforeTheReset = List.copyOf(held.calls);
      held.released.countDown();

      assertThat(settled(ControlPlaneRelayEndsTest::relayThreads, 0))
          .isZero();
      assertThat(beforeTheReset)
          .containsExactly(HeldSocket.LINGER);
      assertThat(held.calls)
          .containsExactly(HeldSocket.LINGER, HeldSocket.CLOSE);
    } finally {
      held.released.countDown();
      relay.close();
    }
  }

  @Test
  void answerHandedOverBeforeTheDrainArrivesWholeAndEndsNormallyForaCallerThatReadsAfterIt() throws Exception {
    ControlPlaneRelay relay = ControlPlaneRelay.start(bridge.getPath(), reported::add, SHORT_DRAIN);
    try (Socket caller = connect(relay); SocketChannel sandboxSide = SocketChannel.open(bridge)) {
      answerAndEnd(caller, sandboxSide);
      relay.close();
      assertThat(settled(ControlPlaneRelayEndsTest::relayThreads, 0))
          .isZero();

      assertThat(caller.getInputStream()
          .transferTo(OutputStream.nullOutputStream()))
          .isEqualTo(SMALL_ANSWER_BYTES);
    }
  }

  @Test
  void bytesSentWithoutaLongPauseAfterThePayloadsEndAllReachItUntilTheDrain() throws Exception {
    try (ControlPlaneRelay relay = started(reported::add);
        SocketChannel sandboxSide = SocketChannel.open(bridge);
        Socket caller = connect(relay)) {
      caller.getOutputStream()
          .write('x');
      sandboxSide.read(ByteBuffer.allocate(1));
      sandboxSide.shutdownOutput();
      for (int sent = 0; sent < TRICKLED_BYTES; sent++) {
        Thread.sleep(TRICKLE_GAP.toMillis());
        caller.getOutputStream()
            .write('t');
      }
      caller.shutdownOutput();

      assertThat(Channels.newInputStream(sandboxSide)
          .readAllBytes())
          .hasSize(TRICKLED_BYTES);
    }
  }

  @Test
  void callerThatNeverStopsSendingHoldsItsBridgedConnectionNoLongerThanTheDrain() throws Exception {
    try (ControlPlaneRelay relay = ControlPlaneRelay.start(bridge.getPath(), reported::add, SHORT_DRAIN);
        SocketChannel sandboxSide = SocketChannel.open(bridge);
        Socket caller = connect(relay)) {
      caller.getOutputStream()
          .write('x');
      sandboxSide.read(ByteBuffer.allocate(1));
      final Thread sending = Thread.ofPlatform()
          .daemon()
          .start(() -> sendUntilRefused(caller, 1, TRICKLE_GAP));
      final long begun = System.nanoTime();
      sandboxSide.shutdownOutput();
      Channels.newInputStream(sandboxSide)
          .readAllBytes();
      sending.join();

      assertThat(Duration.ofNanos(System.nanoTime() - begun))
          .isBetween(SHORT_DRAIN, SHORT_DRAIN.plus(MARGIN));
    }
  }

  @Test
  void callerThatNeverStopsSendingToaPayloadThatNeverReadsIsRefusedByTheDrain() throws Exception {
    try (ControlPlaneRelay relay = ControlPlaneRelay.start(bridge.getPath(), reported::add, SHORT_DRAIN);
        SocketChannel sandboxSide = SocketChannel.open(bridge);
        Socket caller = connect(relay)) {
      caller.getOutputStream()
          .write('x');
      sandboxSide.read(ByteBuffer.allocate(1));
      long begun = System.nanoTime();
      sandboxSide.shutdownOutput();
      sendUntilRefused(caller, 64 * 1024, Duration.ZERO);

      assertThat(Duration.ofNanos(System.nanoTime() - begun))
          .isLessThan(SHORT_DRAIN.plus(MARGIN));
      assertThat(settled(() -> running(CONNECTION_THREAD) + running(PUMP_THREAD), 0))
          .isZero();
    }
  }

  @Test
  void closeEndsPairsWhoseCallersStoppedReadingAndLeavesNoThreadOrDescriptorOfThem() throws Exception {
    List<Socket> stillOpen = new ArrayList<>();
    try {
      stillOpen.add(callerLeftBehindByaClosedRelay());
      assertThat(settled(ControlPlaneRelayEndsTest::relayThreads, 0))
          .isZero();
      long expected = RelayThreadCount.openDescriptors() + SESSIONS;

      for (int session = 0; session < SESSIONS; session++) {
        stillOpen.add(callerLeftBehindByaClosedRelay());
      }

      assertThat(settled(RelayThreadCount::openDescriptors, expected))
          .isLessThanOrEqualTo(expected);
      assertThat(settled(ControlPlaneRelayEndsTest::relayThreads, 0))
          .isZero();
      assertThat(stillOpen)
          .noneMatch(Socket::isClosed);
    } finally {
      for (Socket caller : stillOpen) {
        caller.close();
      }
    }
  }

  @Test
  void callersAcceptedWhileTheRelayClosesLeaveNoThreadBehind() throws Exception {
    List<Socket> callers = new CopyOnWriteArrayList<>();
    try {
      for (int round = 0; round < CLOSES_WHILE_ACCEPTING; round++) {
        ControlPlaneRelay relay = started(reported::add);
        Thread connecting = Thread.ofPlatform()
            .start(() -> connectUntilRefused(relay.port(), callers));
        Thread.sleep(round % 5);
        relay.close();
        connecting.join();
        Files.deleteIfExists(bridge.getPath());
      }

      assertThat(callers)
          .isNotEmpty();
      assertThat(settled(ControlPlaneRelayEndsTest::relayThreads, 0))
          .isZero();
    } finally {
      for (Socket caller : callers) {
        caller.close();
      }
    }
  }

  @Test
  void bytesSentShortlyAfterThePayloadsEndReachIt() throws Exception {
    assertThat(receivedAfterThePayloadsEnd(INSIDE_THE_OPEN_WINDOW))
        .isEqualTo("after");
  }

  @Test
  void bytesSentOneSecondAfterThePayloadsEndDoNotReachIt() throws Exception {
    assertThat(receivedAfterThePayloadsEnd(PAST_THE_OPEN_WINDOW))
        .isEmpty();
  }

  @Test
  void oneLineCountsEveryBridgedConnectionDiscardedForaCaller() throws Exception {
    try (ControlPlaneRelay relay = started(reported::add)) {
      openAndEndConnections();
      try (SocketChannel sandboxSide = SocketChannel.open(bridge); Socket caller = connect(relay)) {
        caller.getOutputStream()
            .write('x');
        assertThat(sandboxSide.read(ByteBuffer.allocate(1)))
            .isEqualTo(1);
      }
      settled(this::exchangeLineCount, 1);
      Thread.sleep(INSIDE_THE_OPEN_WINDOW.toMillis());

      assertThat(exchangeLines())
          .containsExactly(
              "control-plane relay paired a caller, bridged connections discarded at end of stream: at least " + ENDED_CONNECTIONS
          );
    }
  }

  @Test
  void consumerThatStallsOnaDiscardLineDelaysNoOtherCaller() throws Exception {
    CountDownLatch stalled = new CountDownLatch(1);
    CountDownLatch released = new CountDownLatch(1);
    Consumer<String> stalling = line -> {
      if (line.contains("discarded")) {
        stalled.countDown();
        awaitQuietly(released);
      }
    };
    try (ControlPlaneRelay relay = started(stalling)) {
      openAndEndConnections();
      try (SocketChannel first = SocketChannel.open(bridge); Socket caller = connect(relay)) {
        caller.getOutputStream()
            .write('x');
        first.read(ByteBuffer.allocate(1));
      }
      stalled.await();

      try (SocketChannel second = SocketChannel.open(bridge); Socket caller = connect(relay)) {
        caller.getOutputStream()
            .write('y');
        assertThat(second.read(ByteBuffer.allocate(1)))
            .isEqualTo(1);
      }
    } finally {
      released.countDown();
    }
  }

  private Socket callerLeftBehindByaClosedRelay() throws Exception {
    ControlPlaneRelay relay = ControlPlaneRelay.start(bridge.getPath(), reported::add, SHORT_DRAIN);
    Socket caller = connect(relay);
    answerNobodyReadsYet(caller);
    relay.close();
    Files.deleteIfExists(bridge.getPath());
    return caller;
  }

  private long answerNobodyReadsYet(Socket caller) throws Exception {
    try (SocketChannel sandboxSide = SocketChannel.open(bridge)) {
      caller.getOutputStream()
          .write('x');
      sandboxSide.read(ByteBuffer.allocate(1));
      return RelayCallers.writtenUntilNobodyReads(sandboxSide);
    }
  }

  private void answerAndEnd(Socket caller) throws IOException {
    try (SocketChannel sandboxSide = SocketChannel.open(bridge)) {
      answerAndEnd(caller, sandboxSide);
    }
  }

  private static void answerAndEnd(Socket caller, SocketChannel sandboxSide) throws IOException {
    caller.getOutputStream()
        .write('x');
    sandboxSide.read(ByteBuffer.allocate(1));
    ByteBuffer answer = ByteBuffer.allocate(SMALL_ANSWER_BYTES);
    while (answer.hasRemaining()) {
      sandboxSide.write(answer);
    }
    sandboxSide.close();
  }

  private ControlPlaneRelay startedOn(HeldSocket held) throws IOException {
    return ControlPlaneRelay.start(bridge.getPath(), reported::add, SHORT_DRAIN, HeldSocket.accepting(held));
  }

  private static void awaitNoThreadNamed(String name) throws InterruptedException {
    assertThat(settled(() -> running(name), 0))
        .isZero();
  }

  private static long running(String name) {
    return Thread.getAllStackTraces()
        .keySet()
        .stream()
        .filter(thread -> thread.getName()
            .equals(name))
        .count();
  }

  private static void readToTheEnd(Socket caller, AtomicLong received) throws IOException {
    byte[] buffer = new byte[64 * 1024];
    InputStream in = caller.getInputStream();
    for (int read = in.read(buffer); read >= 0; read = in.read(buffer)) {
      received.addAndGet(read);
    }
  }

  private static void sendUntilRefused(Socket caller, int bytes, Duration gap) {
    try {
      while (true) {
        caller.getOutputStream()
            .write(new byte[bytes]);
        Thread.sleep(gap.toMillis());
      }
    } catch (IOException | InterruptedException refused) {
      NoOp.ignore(refused);
    }
  }

  private static Duration timed(Runnable step) {
    long begun = System.nanoTime();
    step.run();
    return Duration.ofNanos(System.nanoTime() - begun);
  }

  private String receivedAfterThePayloadsEnd(Duration pause) throws Exception {
    try (ControlPlaneRelay relay = started(reported::add);
        SocketChannel sandboxSide = SocketChannel.open(bridge);
        Socket caller = connect(relay)) {
      caller.getOutputStream()
          .write('x');
      assertThat(sandboxSide.read(ByteBuffer.allocate(1)))
          .isEqualTo(1);
      sandboxSide.shutdownOutput();
      assertThat(caller.getInputStream()
          .read())
          .isEqualTo(-1);
      Thread.sleep(pause.toMillis());
      caller.getOutputStream()
          .write("after".getBytes(StandardCharsets.US_ASCII));
      ByteBuffer received = ByteBuffer.allocate(16);
      if (sandboxSide.read(received) < 0) {
        return "";
      }
      return new String(received.array(), 0, received.position(), StandardCharsets.US_ASCII);
    }
  }

  private void openAndEndConnections() throws IOException {
    for (int ended = 0; ended < ENDED_CONNECTIONS; ended++) {
      SocketChannel.open(bridge)
          .close();
    }
  }

  private List<String> exchangeLines() {
    return reported.stream()
        .filter(line -> !line.contains("relay started") && !line.contains("relay stopped"))
        .toList();
  }

  private long exchangeLineCount() {
    return exchangeLines()
        .size();
  }

  private ControlPlaneRelay startedFor(int connections) {
    return ControlPlaneRelay.start(bridge.getPath(), reported::add, DRAIN, SandboxTimeouts.DEFAULT_CONTROL_PLANE_PAIRING_WAIT,
        connections);
  }

  private ControlPlaneRelay started(Consumer<String> diagnostics) {
    return ControlPlaneRelay.start(bridge.getPath(), diagnostics, DRAIN);
  }

  private static Socket connect(ControlPlaneRelay relay) throws IOException {
    Socket caller = new Socket(InetAddress.getLoopbackAddress(), relay.port());
    caller.setSoTimeout(READ_TIMEOUT_MILLIS);
    return caller;
  }

  private static void connectUntilRefused(int port, List<Socket> callers) {
    try {
      for (int caller = 0; caller < CALLERS_PER_CLOSE; caller++) {
        callers.add(new Socket(InetAddress.getLoopbackAddress(), port));
      }
    } catch (IOException refused) {
      NoOp.ignore(refused);
    }
  }

  private static void awaitQuietly(CountDownLatch latch) {
    try {
      latch.await();
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static long settled(LongSupplier count, long expected) throws InterruptedException {
    long deadline = System.nanoTime() + SETTLED.toNanos();
    while (count.getAsLong() != expected && System.nanoTime() < deadline) {
      Thread.sleep(20);
    }
    return count.getAsLong();
  }

  private static long relayThreads() {
    return RelayThreadCount.now()
        .relay();
  }
}
