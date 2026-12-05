package dev.marcinromanowski.warden.core;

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
import java.nio.channels.Channels;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BiFunction;
import java.util.function.Consumer;

final class ControlPlaneRelay implements AutoCloseable {

  private static final int EPHEMERAL_PORT = 0;
  private static final int ACCEPT_BACKLOG = 50;
  private static final Duration ACCEPT_FAILURE_PAUSE = Duration.ofMillis(100);

  private final ServerSocket serverSocket;
  private final ServerSocketChannel unixDomainListener;
  private final Path unixDomainSocketPath;
  private final Consumer<String> diagnostics;
  private final Consumer<String> threadDiagnostics;
  private final BiFunction<String, Runnable, Thread> threads;
  private final Thread acceptThread;
  private final Duration relayDrainTimeout;
  private final AtomicBoolean closed = new AtomicBoolean();
  private volatile boolean closing;

  private ControlPlaneRelay(
      ServerSocket serverSocket,
      ServerSocketChannel unixDomainListener,
      Path unixDomainSocketPath,
      Consumer<String> diagnostics,
      Duration relayDrainTimeout,
      BiFunction<String, Runnable, Thread> threads
  ) {
    this.serverSocket = serverSocket;
    this.unixDomainListener = unixDomainListener;
    this.unixDomainSocketPath = unixDomainSocketPath;
    this.diagnostics = diagnostics;
    this.threadDiagnostics = new UnattendedDiagnostics(diagnostics);
    this.relayDrainTimeout = relayDrainTimeout;
    this.threads = threads;
    this.acceptThread = threads.apply("warden-sandbox-control-plane-relay-accept", this::acceptLoop);
  }

  static ControlPlaneRelay start(Path unixDomainSocketPath, Consumer<String> diagnostics, Duration relayDrainTimeout) {
    return start(unixDomainSocketPath, diagnostics, relayDrainTimeout, bind());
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
        requiredSocketPath,
        requiredDiagnostics,
        relayDrainTimeout,
        threads
    );
    try {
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
    LaunchCleanup.runEach(() -> closeListener(serverSocket), () -> closeListener(unixDomainListener), this::awaitTheAcceptLoop);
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

  private void startRelayOf(Socket tcpConnection) {
    try {
      threads.apply("warden-sandbox-control-plane-relay-connection", () -> relay(tcpConnection))
          .start();
    } catch (Throwable startFailure) {
      threadDiagnostics.accept("control-plane relay connection failed: " + startFailure);
      closeQuietlyOnto(startFailure, tcpConnection);
    }
  }

  private void relay(Socket tcpConnection) {
    try (
        Socket closableTcpConnection = tcpConnection;
        SocketChannel udsChannel = unixDomainListener.accept()
    ) {
      InputStream tcpIn = closableTcpConnection.getInputStream();
      OutputStream tcpOut = closableTcpConnection.getOutputStream();
      InputStream udsIn = Channels.newInputStream(udsChannel);
      OutputStream udsOut = Channels.newOutputStream(udsChannel);

      Thread toSandbox = SandboxThreads.namedDaemonThread(
          "warden-sandbox-control-plane-relay-pump-out", () -> pumpUntilEitherSideCloses(tcpIn, udsOut)
      );
      toSandbox.start();
      pumpUntilEitherSideCloses(udsIn, tcpOut);
      toSandbox.join(relayDrainTimeout);
    } catch (IOException e) {
      if (!closing) {
        threadDiagnostics.accept("control-plane relay connection failed: " + e);
      }
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static void pumpUntilEitherSideCloses(InputStream source, OutputStream destination) {
    try {
      source.transferTo(destination);
    } catch (IOException _) {
      return;
    }
  }
}
