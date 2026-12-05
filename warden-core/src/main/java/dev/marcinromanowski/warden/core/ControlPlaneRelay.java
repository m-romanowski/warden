package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.Channels;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Path;
import java.time.Duration;
import java.util.function.Consumer;

final class ControlPlaneRelay implements AutoCloseable {

  private static final int EPHEMERAL_PORT = 0;
  private static final int ACCEPT_BACKLOG = 50;

  private final ServerSocket serverSocket;
  private final ServerSocketChannel unixDomainListener;
  private final Path unixDomainSocketPath;
  private final Consumer<String> diagnostics;
  private final Thread acceptThread;
  private final Duration relayDrainTimeout;
  private volatile boolean closing;

  private ControlPlaneRelay(
      ServerSocket serverSocket,
      ServerSocketChannel unixDomainListener,
      Path unixDomainSocketPath,
      Consumer<String> diagnostics,
      Duration relayDrainTimeout
  ) {
    this.serverSocket = serverSocket;
    this.unixDomainListener = unixDomainListener;
    this.unixDomainSocketPath = unixDomainSocketPath;
    this.diagnostics = diagnostics;
    this.relayDrainTimeout = relayDrainTimeout;
    this.acceptThread = SandboxThreads.namedDaemonThread("warden-sandbox-control-plane-relay-accept", this::acceptLoop);
  }

  static ControlPlaneRelay start(Path unixDomainSocketPath, Consumer<String> diagnostics, Duration relayDrainTimeout) {
    Path requiredSocketPath = Preconditions.nonNull(unixDomainSocketPath, "unixDomainSocketPath");
    Consumer<String> requiredDiagnostics = Preconditions.nonNull(diagnostics, "diagnostics");
    ServerSocket serverSocket = bind();
    ControlPlaneRelay relay = new ControlPlaneRelay(
        serverSocket,
        bindUnixDomainListener(requiredSocketPath),
        requiredSocketPath,
        requiredDiagnostics,
        relayDrainTimeout
    );
    relay.acceptThread.start();
    requiredDiagnostics.accept(
        "control-plane relay started port=" + relay.port() + " unixDomainSocket=" + requiredSocketPath
    );
    return relay;
  }

  int port() {
    return serverSocket.getLocalPort();
  }

  @Override
  public void close() {
    closing = true;
    try {
      serverSocket.close();
      unixDomainListener.close();
    } catch (IOException e) {
      throw new UncheckedIOException("Failed to close control-plane relay listener", e);
    }
    diagnostics.accept("control-plane relay stopped port=" + port());
  }

  private static ServerSocketChannel bindUnixDomainListener(Path socketPath) {
    try {
      ServerSocketChannel listener = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
      listener.bind(UnixDomainSocketAddress.of(socketPath), ACCEPT_BACKLOG);
      return listener;
    } catch (IOException e) {
      throw new UncheckedIOException("Failed to bind control-plane relay unix domain listener", e);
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
      } catch (SocketException _) {
        return;
      } catch (IOException e) {
        if (!closing) {
          diagnostics.accept("control-plane relay accept failed: " + e);
        }
        continue;
      }
      SandboxThreads.namedDaemonThread("warden-sandbox-control-plane-relay-connection", () -> relay(tcpConnection))
          .start();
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
      toSandbox.join(relayDrainTimeout.toMillis());
    } catch (IOException e) {
      diagnostics.accept("control-plane relay connection failed: " + e);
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
