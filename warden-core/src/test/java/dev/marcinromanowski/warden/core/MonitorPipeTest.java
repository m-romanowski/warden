package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class MonitorPipeTest {

  private static final int OWNER_ONLY = 0600;
  private static final int CLOSE_ON_EXEC = 1;
  private static final Duration BLOCK_LIMIT = Duration.ofSeconds(5);

  @TempDir
  private Path temporary;

  @Test
  void pipeOpensItsFifoCloseOnExec() throws Exception {
    MonitorPipe pipe = MonitorPipe.open(fifo("closes-on-exec"));
    try {
      int flags = FifoCalls.link()
          .descriptorFlags(pipe.descriptor());

      assertThat(flags)
          .isNotNegative();
      assertThat(flags & CLOSE_ON_EXEC)
          .isEqualTo(CLOSE_ON_EXEC);
    } finally {
      pipe.close();
    }
  }

  @Test
  void bytesWrittenIntoThePipeAreReadBackInOrder() throws Exception {
    MonitorPipe pipe = MonitorPipe.open(fifo("round-trip"));
    try {
      pipe.write("CLOSE\n".getBytes(StandardCharsets.US_ASCII));
      byte[] buffer = new byte[16];
      int count = pipe.read(buffer);

      assertThat(new String(Arrays.copyOf(buffer, count), StandardCharsets.US_ASCII))
          .isEqualTo("CLOSE\n");
    } finally {
      pipe.close();
    }
  }

  @Test
  void readBlockedWhileThePipeClosesReturnsItsWakeupAndEveryLaterCallAnswersTheEnd() throws Exception {
    MonitorPipe pipe = MonitorPipe.open(fifo("closed-while-read"));
    CompletableFuture<Integer> blocked = readInFlight(pipe);

    pipe.write(new byte[] {'\n'});
    pipe.close();

    assertThat(blocked.get(5, TimeUnit.SECONDS))
        .isEqualTo(1);
    assertThat(pipe.read(new byte[16]))
        .isEqualTo(-1);
    assertThatThrownBy(() -> pipe.write(new byte[] {'\n'}))
        .isInstanceOf(IOException.class);
  }

  @Test
  void closeDuringaReadKeepsTheDescriptorOpenUntilThatReadReturnsAndThenClosesIt() throws Exception {
    MonitorPipe pipe = MonitorPipe.open(fifo("deferred-close"));
    FifoCalls calls = FifoCalls.link();
    final CompletableFuture<Integer> blocked = readInFlight(pipe);

    pipe.close();

    assertThat(calls.descriptorFlags(pipe.descriptor()))
        .isNotNegative();
    assertThat(calls.writeOne(pipe.descriptor(), (byte) '\n'))
        .isEqualTo(1);
    assertThat(blocked.get(5, TimeUnit.SECONDS))
        .isEqualTo(1);
    assertThat(calls.descriptorFlags(pipe.descriptor()))
        .isEqualTo(-Errno.EBADF);
  }

  private static CompletableFuture<Integer> readInFlight(MonitorPipe pipe) {
    CompletableFuture<Integer> blocked = new CompletableFuture<>();
    Thread reader = Thread.ofPlatform()
        .daemon()
        .start(() -> {
          try {
            blocked.complete(pipe.read(new byte[16]));
          } catch (IOException | RuntimeException unread) {
            blocked.completeExceptionally(unread);
          }
        });
    awaitInsideTheNativeRead(reader);
    return blocked;
  }

  private static void awaitInsideTheNativeRead(Thread reader) {
    MonotonicDeadline deadline = MonotonicDeadline.after(BLOCK_LIMIT);
    while (Arrays.stream(reader.getStackTrace())
        .noneMatch(frame -> frame.getClassName()
            .equals(FifoCalls.class.getName()) && frame.getMethodName()
            .equals("read"))) {
      assertThat(deadline.ahead())
          .isTrue();
      Thread.onSpinWait();
    }
  }

  private Path fifo(String name) {
    Path path = temporary.resolve(name);
    assertThat(FifoCalls.link()
        .mkfifo(path, OWNER_ONLY))
        .isZero();
    return path;
  }
}
