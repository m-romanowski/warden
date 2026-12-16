package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MacOsShutdownHookExitTest {

  private static final Duration SHUTDOWN_WAIT = Duration.ofSeconds(1);
  private static final Duration PROTOCOL_LIMIT = Duration.ofSeconds(30);

  @TempDir
  private Path temporary;

  @Test
  void jvmWhoseOnlyShutdownWorkerNeverReturnsExitsWithinItsShutdownWaitAndaSecond() throws Exception {
    Path protocol = temporary.resolve("protocol");
    Path closing = temporary.resolve("closing");
    Process child = TestProcesses.start(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "-cp", System.getProperty("java.class.path"), MacOsShutdownHookExitMain.class.getName(), protocol.toString(),
        Long.toString(SHUTDOWN_WAIT.toMillis()), closing.toString()));
    assertThat(child.pid())
        .isGreaterThan(1);
    TestProcessOutput printed = TestProcessOutput.of(child);
    try {
      boolean ended = child.waitFor(PROTOCOL_LIMIT.toSeconds(), TimeUnit.SECONDS);
      long endedAt = System.nanoTime();
      String said = awaitLine(protocol);
      Duration took = Duration.ofNanos(endedAt - Long.parseLong(said.substring(MacOsShutdownHookExitMain.EXITING.length())));
      System.out.println("child JVM ended " + ended + " " + took + " after its System.exit, worker said " + (Files.exists(closing)
          ? Files.readString(closing)
          .strip() : "nothing") + ", printed " + printed.readSoFar());

      assertThat(ended)
          .isTrue();
      assertThat(child.exitValue())
          .isZero();
      assertThat(Files.readString(closing))
          .isEqualTo(MacOsShutdownHookExitMain.ENTERED + " warden-shutdown-close true\n");
      assertThat(took)
          .isGreaterThanOrEqualTo(SHUTDOWN_WAIT)
          .isLessThanOrEqualTo(SHUTDOWN_WAIT.plusSeconds(1));
    } finally {
      child.destroyForcibly();
      child.waitFor(PROTOCOL_LIMIT.toSeconds(), TimeUnit.SECONDS);
    }
  }

  private static String awaitLine(Path protocol) throws Exception {
    MonotonicDeadline deadline = MonotonicDeadline.after(PROTOCOL_LIMIT);
    while (deadline.ahead()) {
      if (Files.exists(protocol)) {
        String written = Files.readString(protocol);
        if (written.endsWith("\n")) {
          return written.strip();
        }
      }
      LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(10));
    }
    throw new IllegalStateException("no exiting line in " + protocol);
  }
}
