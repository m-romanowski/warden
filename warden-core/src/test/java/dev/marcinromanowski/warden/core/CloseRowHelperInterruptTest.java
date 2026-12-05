package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class CloseRowHelperInterruptTest {

  @ParameterizedTest
  @EnumSource(CloseRowHelper.class)
  @Timeout(60)
  void keepsTheTimeoutInterruptWhenaCloseRowHelperMeetsaSilentProxy(CloseRowHelper helper, @TempDir Path directory) throws Exception {
    Path socketPath = directory.resolve("silent.sock");
    AtomicBoolean interruptKept = new AtomicBoolean();
    try (ServerSocketChannel listener = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
      listener.bind(UnixDomainSocketAddress.of(socketPath));
      SelectingUnixSocket socket = SelectingUnixSocket.connect(socketPath, Duration.ofSeconds(10));
      try (SocketChannel accepted = listener.accept()) {
        ProxyConversation conversation = new ProxyConversation(socket.input(), socket.output(), socket);
        Thread row = Thread.ofPlatform()
            .start(() -> {
              helper.callOn(conversation);
              interruptKept.set(Thread.currentThread()
                  .isInterrupted());
            });
        Thread.sleep(500);
        row.interrupt();
        row.join();
      } finally {
        socket.close();
      }
    }

    assertThat(interruptKept)
        .isTrue();
  }

  @Test
  @Timeout(60)
  void countsaConnectionWhoseReadTimesOutAsNotEnded(@TempDir Path directory) throws Exception {
    Path socketPath = directory.resolve("silent.sock");
    boolean ended;
    try (ServerSocketChannel listener = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
      listener.bind(UnixDomainSocketAddress.of(socketPath));
      SelectingUnixSocket socket = SelectingUnixSocket.connect(socketPath, Duration.ofMillis(300));
      try (SocketChannel accepted = listener.accept()) {
        ended = SandboxProxyWrittenAnswerTest.ends(new ProxyConversation(socket.input(), socket.output(), socket));
      } finally {
        socket.close();
      }
    }

    assertThat(ended)
        .isFalse();
  }

  @Test
  @Timeout(60)
  void leavesTheThreadUninterruptedWhenaCloseRowReadTimesOut(@TempDir Path directory) throws Exception {
    Path socketPath = directory.resolve("quiet.sock");
    boolean interrupted;
    try (ServerSocketChannel listener = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
      listener.bind(UnixDomainSocketAddress.of(socketPath));
      SelectingUnixSocket socket = SelectingUnixSocket.connect(socketPath, Duration.ofMillis(300));
      try (SocketChannel accepted = listener.accept()) {
        SandboxProxyWrittenAnswerTest.ends(new ProxyConversation(socket.input(), socket.output(), socket));
        interrupted = Thread.interrupted();
      } finally {
        socket.close();
      }
    }

    assertThat(interrupted)
        .isFalse();
  }
}
