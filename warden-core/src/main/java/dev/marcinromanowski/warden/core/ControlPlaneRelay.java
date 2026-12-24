package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLimits;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BiFunction;
import java.util.function.Consumer;

final class ControlPlaneRelay implements AutoCloseable {

  private static final int EPHEMERAL_PORT = 0;
  private static final int ACCEPT_BACKLOG = SandboxLimits.MAX_CONTROL_PLANE_CONNECTIONS;
  private static final Duration ACCEPT_FAILURE_PAUSE = Duration.ofMillis(100);
  private static final Duration SILENCE_AFTER_THE_PAYLOADS_END = Duration.ofMillis(500);

  private final ServerSocket serverSocket;
  private final ServerSocketChannel unixDomainListener;
  private final Consumer<String> diagnostics;
  private final Consumer<String> threadDiagnostics;
  private final BiFunction<String, Runnable, Thread> threads;
  private final Thread acceptThread;
  private final Thread pairingThread;
  private final Duration relayDrainTimeout;
  private final Duration pairingWait;
  private final ControlPlanePairings pairings;
  private final ControlPlaneExchanges exchanges = new ControlPlaneExchanges();
  private final AtomicBoolean closed = new AtomicBoolean();
  private volatile boolean closing;

  private ControlPlaneRelay(
      ServerSocket serverSocket,
      ServerSocketChannel unixDomainListener,
      Consumer<String> diagnostics,
      Duration relayDrainTimeout,
      Duration pairingWait,
      int connections,
      BiFunction<String, Runnable, Thread> threads
  ) {
    this.serverSocket = serverSocket;
    this.unixDomainListener = unixDomainListener;
    this.diagnostics = diagnostics;
    this.threadDiagnostics = new UnattendedDiagnostics(diagnostics);
    this.relayDrainTimeout = relayDrainTimeout;
    this.pairingWait = pairingWait;
    this.threads = threads;
    this.acceptThread = threads.apply("warden-sandbox-control-plane-relay-accept", this::acceptLoop);
    this.pairings = new ControlPlanePairings(unixDomainListener, connections);
    this.pairingThread = threads.apply("warden-sandbox-control-plane-relay-pairing", this::pairUntilClosedThenDrain);
  }

  static ControlPlaneRelay start(Path unixDomainSocketPath, Consumer<String> diagnostics, Duration relayDrainTimeout) {
    return start(unixDomainSocketPath, diagnostics, relayDrainTimeout, bind());
  }

  static ControlPlaneRelay start(
      Path unixDomainSocketPath,
      Consumer<String> diagnostics,
      Duration relayDrainTimeout,
      Duration pairingWait,
      int connections
  ) {
    return start(unixDomainSocketPath, diagnostics, relayDrainTimeout, pairingWait, connections, bind(),
        SandboxThreads::namedDaemonThread);
  }

  static ControlPlaneRelay start(
      Path unixDomainSocketPath,
      Consumer<String> diagnostics,
      Duration relayDrainTimeout,
      ServerSocket serverSocket
  ) {
    return start(unixDomainSocketPath, diagnostics, relayDrainTimeout, serverSocket, SandboxThreads::namedDaemonThread);
  }

  static ControlPlaneRelay start(
      Path unixDomainSocketPath,
      Consumer<String> diagnostics,
      Duration relayDrainTimeout,
      ServerSocket serverSocket,
      BiFunction<String, Runnable, Thread> threads
  ) {
    return start(
        unixDomainSocketPath,
        diagnostics,
        relayDrainTimeout,
        SandboxTimeouts.DEFAULT_CONTROL_PLANE_PAIRING_WAIT,
        SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS,
        serverSocket,
        threads
    );
  }

  static ControlPlaneRelay start(
      Path unixDomainSocketPath,
      Consumer<String> diagnostics,
      Duration relayDrainTimeout,
      Duration pairingWait,
      int connections,
      ServerSocket serverSocket,
      BiFunction<String, Runnable, Thread> threads
  ) {
    Path requiredSocketPath = Preconditions.nonNull(unixDomainSocketPath, "unixDomainSocketPath");
    Consumer<String> requiredDiagnostics = Preconditions.nonNull(diagnostics, "diagnostics");
    ServerSocketChannel unixDomainListener;
    try {
      unixDomainListener = bindUnixDomainListener(requiredSocketPath);
    } catch (RuntimeException | Error bindFailure) {
      LaunchCleanup.releaseOnto(bindFailure, () -> closeQuietlyOnto(bindFailure, serverSocket));
      throw bindFailure;
    }
    ControlPlaneRelay relay = new ControlPlaneRelay(
        serverSocket,
        unixDomainListener,
        requiredDiagnostics,
        relayDrainTimeout,
        Preconditions.nonNull(pairingWait, "pairingWait"),
        connections,
        threads
    );
    try {
      relay.pairingThread.start();
      relay.acceptThread.start();
      requiredDiagnostics.accept(
          "control-plane relay started port=" + relay.port() + " unixDomainSocket=" + requiredSocketPath
      );
    } catch (Throwable startFailure) {
      LaunchCleanup.releaseOnto(startFailure, relay::closeListeners);
      throw startFailure;
    }
    return relay;
  }

  int port() {
    return serverSocket.getLocalPort();
  }

  @Override
  public void close() {
    if (closed.compareAndSet(false, true)) {
      LaunchCleanup.runEach(this::closeListeners, () -> diagnostics.accept("control-plane relay stopped port=" + port()));
    }
  }

  private void closeListeners() {
    closing = true;
    LaunchCleanup.runEach(() -> closeListener(serverSocket), () -> closeListener(unixDomainListener), pairings::withdrawAll,
        pairingThread::interrupt, this::awaitTheAcceptLoop);
  }

  private void awaitTheAcceptLoop() {
    if (Thread.currentThread() == acceptThread) {
      return;
    }
    long deadline = System.nanoTime() + relayDrainTimeout.toNanos();
    boolean interrupted = false;
    while (acceptThread.isAlive() && deadline - System.nanoTime() > 0) {
      try {
        acceptThread.join(Duration.ofNanos(deadline - System.nanoTime()));
      } catch (InterruptedException _) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private void pairUntilClosedThenDrain() {
    try {
      pairings.run();
    } finally {
      exchanges.cutWhatRunsAfter(relayDrainTimeout);
    }
  }

  private static void closeListener(Closeable listener) {
    try {
      listener.close();
    } catch (IOException e) {
      throw new UncheckedIOException("Failed to close control-plane relay listener", e);
    }
  }

  private static ServerSocketChannel bindUnixDomainListener(Path socketPath) {
    ServerSocketChannel listener;
    try {
      listener = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
    } catch (IOException e) {
      throw new UncheckedIOException("Failed to open control-plane relay unix domain listener", e);
    }
    try {
      listener.bind(UnixDomainSocketAddress.of(socketPath), ACCEPT_BACKLOG);
      return listener;
    } catch (IOException e) {
      UncheckedIOException bindFailure = new UncheckedIOException("Failed to bind control-plane relay unix domain listener", e);
      closeQuietlyOnto(bindFailure, listener);
      throw bindFailure;
    } catch (RuntimeException | Error bindFailure) {
      closeQuietlyOnto(bindFailure, listener);
      throw bindFailure;
    }
  }

  private static void closeQuietlyOnto(Throwable failure, Closeable listener) {
    try {
      listener.close();
    } catch (IOException closeFailure) {
      failure.addSuppressed(closeFailure);
    }
  }

  private static ServerSocket bind() {
    try {
      return new ServerSocket(EPHEMERAL_PORT, ACCEPT_BACKLOG, InetAddress.getLoopbackAddress());
    } catch (IOException e) {
      throw new UncheckedIOException("Failed to bind control-plane relay listener", e);
    }
  }

  private void acceptLoop() {
    while (!closing) {
      Socket tcpConnection;
      try {
        tcpConnection = serverSocket.accept();
      } catch (IOException e) {
        if (!closing) {
          threadDiagnostics.accept("control-plane relay accept failed: " + e);
          LockSupport.parkNanos(ACCEPT_FAILURE_PAUSE.toNanos());
        }
        continue;
      }
      startRelayOf(tcpConnection);
    }
  }

  private void startRelayOf(Socket caller) {
    ControlPlaneExchange exchange = new ControlPlaneExchange(caller);
    exchanges.started(exchange);
    try {
      threads.apply("warden-sandbox-control-plane-relay-connection", () -> relay(exchange))
          .start();
    } catch (Throwable startFailure) {
      exchanges.ended(exchange);
      threadDiagnostics.accept("control-plane relay connection failed: " + startFailure);
    }
  }

  private void relay(ControlPlaneExchange exchange) {
    ControlPlanePairing pairing = pairings.enqueue(pairingWait);
    Optional<String> ending;
    try {
      ending = relayThrough(pairing, exchange);
    } catch (IOException failure) {
      ending = Optional.of("control-plane relay connection failed: " + failure);
    } catch (ExecutionException failure) {
      ending = Optional.of("control-plane relay connection failed: " + failure.getCause());
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
      return;
    } finally {
      exchanges.ended(exchange);
    }
    report(ending, pairing.discarded());
  }

  private Optional<String> relayThrough(ControlPlanePairing pairing, ControlPlaneExchange exchange)
      throws IOException, ExecutionException, InterruptedException {
    Optional<ControlPlaneBridged> paired = awaitPairing(pairing);
    if (paired.isEmpty()) {
      return Optional.of("control-plane relay closed a caller no bridged connection took within " + pairingWait);
    }
    ControlPlaneBridged bridged = paired.get();
    try {
      exchange.bridgedThrough(bridged.channel());
      pumpBothWays(exchange, bridged);
    } finally {
      bridged.release();
    }
    return Optional.empty();
  }

  private void report(Optional<String> ending, int discarded) {
    if (closing || (ending.isEmpty() && discarded == 0)) {
      return;
    }
    String line = ending.orElse("control-plane relay paired a caller");
    threadDiagnostics.accept(discarded == 0 ? line : line + ", bridged connections discarded at end of stream: at least " + discarded);
  }

  private Optional<ControlPlaneBridged> awaitPairing(ControlPlanePairing pairing) throws ExecutionException, InterruptedException {
    try {
      return Optional.of(pairing.await());
    } catch (TimeoutException | CancellationException _) {
      if (!pairing.withdraw()) {
        return Optional.of(pairing.settled());
      }
      pairings.leave(pairing);
      return Optional.empty();
    } catch (InterruptedException interrupted) {
      pairings.leave(pairing);
      if (!pairing.withdraw()) {
        pairing.settled()
            .release();
      }
      throw interrupted;
    }
  }

  private void pumpBothWays(ControlPlaneExchange exchange, ControlPlaneBridged paired) throws IOException, InterruptedException {
    Socket caller = exchange.caller();
    SocketChannel bridged = paired.channel();
    ByteBuffer firstBytes = paired.firstBytes();
    ControlPlaneOutbound outbound = new ControlPlaneOutbound(caller.getInputStream(), bridged);
    OutputStream callerOut = caller.getOutputStream();
    if (firstBytes.position() > 0) {
      callerOut.write(firstBytes.array(), 0, firstBytes.position());
    }
    Thread toSandbox = SandboxThreads.namedDaemonThread("warden-sandbox-control-plane-relay-pump-out", outbound);
    toSandbox.start();
    if (!pumpedToItsEnd(Channels.newInputStream(bridged), callerOut)) {
      return;
    }
    paired.permit()
        .giveBack();
    if (!exchange.answered()) {
      return;
    }
    long deadline = System.nanoTime() + relayDrainTimeout.toNanos();
    outbound.joinUntilSilentFor(SILENCE_AFTER_THE_PAYLOADS_END, toSandbox, deadline);
    outbound.endOfStreamTowardsThePayload();
    toSandbox.join(Duration.ofNanos(deadline - System.nanoTime()));
  }

  private static boolean pumpedToItsEnd(InputStream source, OutputStream destination) {
    try {
      source.transferTo(destination);
      return true;
    } catch (IOException _) {
      return false;
    }
  }
}
