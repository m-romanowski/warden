package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.SocketTimeoutException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

@Timeout(10)
class SelectingUnixSocketTest {

  private static final Duration READ_TIMEOUT = Duration.ofMillis(300);
  private static final int SLOWLY_DRAINED_BYTES = 8 * 1024 * 1024;
  private static final int SLOW_DRAIN_PART_BYTES = 4096;
  private static final long SLOW_DRAIN_PAUSE_MILLIS = 20;

  @Test
  void givesUpReadingFromPeerThatNeverAnswers(@TempDir Path socketDirectory) throws Exception {
    Path socketPath = socketDirectory.resolve("silent.sock");
    try (
        ServerSocketChannel listener = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
        SelectingUnixSocket socket = connect(listener, socketPath);
        SocketChannel accepted = listener.accept()
    ) {
      assertThatThrownBy(() -> socket.input()
          .read())
          .isInstanceOf(SocketTimeoutException.class);
    }
  }

  @Test
  void stopsReadingOnceItsThreadIsInterrupted(@TempDir Path socketDirectory) throws Exception {
    Path socketPath = socketDirectory.resolve("silent.sock");
    try (
        ServerSocketChannel listener = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
        SelectingUnixSocket socket = SelectingUnixSocket.connect(bound(listener, socketPath), Duration.ofSeconds(30));
        SocketChannel accepted = listener.accept()
    ) {
      Thread.currentThread()
          .interrupt();
      try {
        assertThatThrownBy(() -> socket.input()
            .read())
            .isInstanceOf(InterruptedIOException.class);
      } finally {
        Thread.interrupted();
      }
    }
  }

  @Test
  void givesUpWritingToPeerThatDrainsSlowerThanOneDeadlineAllows(@TempDir Path socketDirectory) throws Exception {
    Path socketPath = socketDirectory.resolve("slow.sock");
    AtomicBoolean draining = new AtomicBoolean(true);
    try (
        ServerSocketChannel listener = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
        SelectingUnixSocket socket = connect(listener, socketPath);
        SocketChannel accepted = listener.accept()
    ) {
      Thread drain = Thread.ofPlatform()
          .daemon()
          .start(() -> drainSlowly(accepted, draining));
      try {
        assertThatThrownBy(() -> socket.output()
            .write(new byte[SLOWLY_DRAINED_BYTES]))
            .isInstanceOf(SocketTimeoutException.class);
      } finally {
        draining.set(false);
        drain.join();
      }
    }
  }

  private static void drainSlowly(SocketChannel accepted, AtomicBoolean draining) {
    ByteBuffer part = ByteBuffer.allocate(SLOW_DRAIN_PART_BYTES);
    try {
      while (draining.get()) {
        part.clear();
        accepted.read(part);
        Thread.sleep(SLOW_DRAIN_PAUSE_MILLIS);
      }
    } catch (IOException | InterruptedException ended) {
      Thread.onSpinWait();
    }
  }

  private static SelectingUnixSocket connect(ServerSocketChannel listener, Path socketPath) throws Exception {
    return SelectingUnixSocket.connect(bound(listener, socketPath), READ_TIMEOUT);
  }

  private static Path bound(ServerSocketChannel listener, Path socketPath) throws Exception {
    listener.bind(UnixDomainSocketAddress.of(socketPath));
    return socketPath;
  }
}
