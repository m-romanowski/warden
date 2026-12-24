package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.SocketChannel;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SandboxProxyServerStartTest {

  @Test
  void serverHoldingConnectorWithoutAcceptorThreadIsRefusedBeforeItListens() {
    Server server = new Server();
    ServerConnector connector = new ServerConnector(server, 0, 1);
    connector.setHost(InetAddress.getLoopbackAddress()
        .getHostAddress());
    server.addConnector(connector);

    Throwable thrown = catchThrowable(() -> SandboxProxyServer.startServer(server));

    assertThat(thrown)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("has no acceptor thread of its own");
    assertThat(server.isStarted())
        .isFalse();
    assertThat(connector.isOpen())
        .isFalse();
  }

  @Test
  void proxyStartsItsTcpAndUnixConnectorsEachWithAnAcceptorThread(@TempDir Path scratch) throws IOException {
    Path socket = scratch.resolve("proxy.sock");
    SandboxProxyServer overTcp = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(), "test",
        message -> {});
    SandboxProxyServer overUnix = SandboxProxyServer.startOnUnixSocket(socket, List.of(), Optional.empty(), "test", message -> {});
    try (SocketChannel probe = SocketChannel.open(UnixDomainSocketAddress.of(socket))) {
      assertThat(listening(overTcp.port()))
          .isTrue();
      assertThat(probe.isConnected())
          .isTrue();
    } finally {
      overTcp.close();
      overUnix.close();
    }
  }

  @Test
  void startWhoseDiagnosticsFailAfterItBoundStopsListeningBeforeItThrows() {
    List<Integer> ports = new ArrayList<>();
    IllegalStateException diagnosticsFailure = new IllegalStateException("embedder diagnostics failed");

    Throwable thrown = catchThrowable(() -> startOnLoopback(message -> {
      if (message.startsWith("proxy started port=")) {
        ports.add(Integer.parseInt(message.substring("proxy started port=".length())
            .split(" ")[0]));
        throw diagnosticsFailure;
      }
    }));

    assertThat(thrown)
        .isSameAs(diagnosticsFailure);
    assertThat(ports)
        .singleElement()
        .satisfies(port -> assertThat(listening(port))
            .isFalse());
  }

  private static SandboxProxyServer startOnLoopback(Consumer<String> diagnostics) {
    return SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(), "test", diagnostics);
  }

  private static void assertNoThreadOfPoolStartedSince(Set<String> poolsBefore) throws InterruptedException {
    Set<String> ownPools = JettyPoolThreads.startedSince(poolsBefore);
    JettyPoolThreads.join(ownPools, List.of());
    assertThat(JettyPoolThreads.liveIn(ownPools))
        .isEmpty();
  }

  private static boolean listening(int port) {
    try (Socket probe = new Socket(InetAddress.getLoopbackAddress(), port)) {
      return probe.isConnected();
    } catch (IOException refused) {
      return false;
    }
  }

  @Test
  void startWhoseUnixSocketConnectorFailsLeavesNoListenerAndNoJettyThreadBehind() throws Exception {
    List<String> before = ListeningPorts.ofThisJvm();
    Set<String> poolsBefore = JettyPoolThreads.names();

    Throwable thrown = catchThrowable(() -> SandboxProxyServer.startOnUnixSocket(Path.of("/nonexistent-warden-proxy/proxy.sock"),
        List.of(), Optional.empty(), "test",
        message -> {}));

    assertThat(thrown)
        .isNotNull();
    assertThat(ListeningPorts.ofThisJvm())
        .isEqualTo(before);
    assertNoThreadOfPoolStartedSince(poolsBefore);
  }

  @Test
  void startWhoseDiagnosticsFailWithAnErrorStopsListening() {
    List<Integer> ports = new ArrayList<>();
    StubError failure = new StubError();

    Throwable thrown = catchThrowable(() -> startOnLoopback(message -> {
      if (message.startsWith("proxy started port=")) {
        ports.add(Integer.parseInt(message.substring("proxy started port=".length())
            .split(" ")[0]));
        throw failure;
      }
    }));

    assertThat(thrown)
        .isSameAs(failure);
    assertThat(ports)
        .singleElement()
        .satisfies(port -> assertThat(listening(port))
            .isFalse());
  }

  @Test
  void startWhoseDiagnosticsFailWithCheckedFailureStopsListening() {
    List<Integer> ports = new ArrayList<>();
    CheckedFailure checked = new CheckedFailure("a consumer written in Kotlin may throw this");

    Throwable thrown = catchThrowable(() -> startOnLoopback(message -> {
      if (message.startsWith("proxy started port=")) {
        ports.add(Integer.parseInt(message.substring("proxy started port=".length())
            .split(" ")[0]));
      }
      checked.throwUndeclared();
    }));

    assertThat(thrown)
        .isSameAs(checked);
    assertThat(ports)
        .singleElement()
        .satisfies(port -> assertThat(listening(port))
            .isFalse());
  }

  @Test
  void startWhoseUnixSocketConnectorFailsWithAnErrorLeavesNoListenerAndNoJettyThreadBehind() throws Exception {
    List<String> before = ListeningPorts.ofThisJvm();
    Set<String> poolsBefore = JettyPoolThreads.names();
    StubError failure = new StubError();

    Throwable thrown = catchThrowable(() -> SandboxProxyServer.startOnUnixSocket(FailingPaths.failingWith(failure), List.of(),
        Optional.empty(), "test",
        message -> {}));

    assertThat(thrown)
        .isSameAs(failure);
    assertThat(ListeningPorts.ofThisJvm())
        .isEqualTo(before);
    assertNoThreadOfPoolStartedSince(poolsBefore);
  }

  @Test
  void startsWhoseUnixSocketConnectorFailsToBindLeaveOneUnixDescriptorEachThatJettyNeverCloses() throws IOException {
    Path missing = Path.of("/nonexistent-warden-proxy/proxy.sock");
    catchThrowable(() -> SandboxProxyServer.startOnUnixSocket(missing, List.of(), Optional.empty(), "test", message -> {}));
    long before = ListeningPorts.unixDescriptors();

    for (int start = 0; start < 40; start++) {
      catchThrowable(() -> SandboxProxyServer.startOnUnixSocket(missing, List.of(), Optional.empty(), "test", message -> {}));
    }

    assertThat(ListeningPorts.unixDescriptors())
        .isEqualTo(before + 40);
  }
}
