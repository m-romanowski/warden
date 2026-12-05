package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class ControlPlaneRelayStartTest {

  @Test
  void startWhoseDiagnosticsFailAfterItBoundStopsListeningBeforeItThrows() throws IOException {
    Path directory = Files.createTempDirectory(Path.of("/tmp"), "warden-relay-");
    List<Integer> ports = new ArrayList<>();
    IllegalStateException diagnosticsFailure = new IllegalStateException("embedder diagnostics failed");
    try {
      Throwable thrown = catchThrowable(() -> ControlPlaneRelay.start(directory.resolve("control.sock"), message -> {
        if (message.startsWith("control-plane relay started port=")) {
          ports.add(Integer.parseInt(message.substring("control-plane relay started port=".length())
              .split(" ")[0]));
          throw diagnosticsFailure;
        }
      }, Duration.ofSeconds(1)));

      assertThat(thrown)
          .isSameAs(diagnosticsFailure);
      assertThat(ports)
          .singleElement()
          .satisfies(port -> assertThat(listening(port))
              .isFalse());
    } finally {
      Files.deleteIfExists(directory.resolve("control.sock"));
      Files.delete(directory);
    }
  }

  private static boolean listening(int port) {
    try (Socket probe = new Socket(InetAddress.getLoopbackAddress(), port)) {
      return probe.isConnected();
    } catch (IOException refused) {
      return false;
    }
  }

  @Test
  void startWhoseUnixSocketBindFailsLeavesNoTcpListenerBehind() throws IOException {
    List<String> before = ListeningPorts.ofThisJvm();

    Throwable thrown = catchThrowable(() -> ControlPlaneRelay.start(Path.of("/nonexistent-warden-relay/control.sock"),
        message -> {}, Duration.ofSeconds(1)));

    assertThat(thrown)
        .isInstanceOf(UncheckedIOException.class);
    assertThat(ListeningPorts.ofThisJvm())
        .isEqualTo(before);
  }

  @Test
  void startWhoseDiagnosticsFailWithAnErrorStopsListening() throws IOException {
    Path directory = Files.createTempDirectory(Path.of("/tmp"), "warden-relay-");
    List<Integer> ports = new ArrayList<>();
    StubError failure = new StubError();
    try {
      Throwable thrown = catchThrowable(() -> ControlPlaneRelay.start(directory.resolve("control.sock"), message -> {
        if (message.startsWith("control-plane relay started port=")) {
          ports.add(Integer.parseInt(message.substring("control-plane relay started port=".length())
              .split(" ")[0]));
          throw failure;
        }
      }, Duration.ofSeconds(1)));

      assertThat(thrown)
          .isSameAs(failure);
      assertThat(ports)
          .singleElement()
          .satisfies(port -> assertThat(listening(port))
              .isFalse());
    } finally {
      Files.deleteIfExists(directory.resolve("control.sock"));
      Files.delete(directory);
    }
  }

  @Test
  void startWhoseDiagnosticsFailWithCheckedFailureStopsListening() throws IOException {
    Path directory = Files.createTempDirectory(Path.of("/tmp"), "warden-relay-");
    List<Integer> ports = new ArrayList<>();
    CheckedFailure checked = new CheckedFailure("a consumer written in Kotlin may throw this");
    try {
      Throwable thrown = catchThrowable(() -> ControlPlaneRelay.start(directory.resolve("control.sock"), message -> {
        ports.add(Integer.parseInt(message.substring("control-plane relay started port=".length())
            .split(" ")[0]));
        checked.throwUndeclared();
      }, Duration.ofSeconds(1)));

      assertThat(thrown)
          .isSameAs(checked);
      assertThat(ports)
          .singleElement()
          .satisfies(port -> assertThat(listening(port))
              .isFalse());
    } finally {
      Files.deleteIfExists(directory.resolve("control.sock"));
      Files.delete(directory);
    }
  }

  @Test
  void startWhoseDiagnosticsFailStopsItsUnixListenerToo() throws IOException {
    Path directory = Files.createTempDirectory(Path.of("/tmp"), "warden-relay-");
    Path socket = directory.resolve("control.sock");
    try {
      catchThrowable(() -> ControlPlaneRelay.start(socket, message -> {
        throw new IllegalStateException("diagnostics failed");
      }, Duration.ofSeconds(1)));
      boolean accepted;
      try (SocketChannel channel = SocketChannel.open(StandardProtocolFamily.UNIX)) {
        accepted = channel.connect(UnixDomainSocketAddress.of(socket));
      } catch (IOException refused) {
        accepted = false;
      }

      assertThat(accepted)
          .isFalse();
    } finally {
      Files.deleteIfExists(socket);
      Files.delete(directory);
    }
  }

  @Test
  void startWhoseUnixBindFailsWithAnErrorLeavesNoListenerOfEitherKindAndThrowsTheError() throws IOException {
    List<String> before = ListeningPorts.ofThisJvm();
    long unixBefore = ListeningPorts.unixDescriptors();
    StubError failure = new StubError();

    Throwable thrown = catchThrowable(() -> ControlPlaneRelay.start(FailingPaths.failingWith(failure), message -> {},
        Duration.ofSeconds(1)));

    assertThat(thrown)
        .isSameAs(failure);
    assertThat(ListeningPorts.ofThisJvm())
        .isEqualTo(before);
    assertThat(ListeningPorts.unixDescriptors())
        .isEqualTo(unixBefore);
  }

  @Test
  void startsWhoseUnixBindFailsLeaveNoUnixDescriptorBehind() throws IOException {
    Path missing = Path.of("/nonexistent-warden-relay/control.sock");
    catchThrowable(() -> ControlPlaneRelay.start(missing, message -> {}, Duration.ofSeconds(1)));
    long before = ListeningPorts.unixDescriptors();

    for (int start = 0; start < 40; start++) {
      catchThrowable(() -> ControlPlaneRelay.start(missing, message -> {}, Duration.ofSeconds(1)));
    }

    assertThat(ListeningPorts.unixDescriptors())
        .isEqualTo(before);
  }
}
