package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.LockSupport;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsSessionRecordKillEnforcementTest {

  private static final int KILLS = 60;
  private static final int PORT = 4100;
  private static final long MOST_MICROS_BEFORE_THE_KILL = 30_000;
  private static final Duration PROTOCOL_LIMIT = Duration.ofSeconds(15);
  private static final Duration END_LIMIT = Duration.ofSeconds(10);
  private static final long POLL_NANOS = TimeUnit.MICROSECONDS.toNanos(100);
  private static final String WRITING = "writing ";

  @TempDir
  private Path temporary;

  @Test
  void recordWhoseWriterIsKilledMidLoopReadsAsOneOfItsTwoImagesAtItsFixedLength() throws Exception {
    Path root = temporary.toRealPath();
    List<WriterKill> kills = new ArrayList<>();
    boolean measured = true;
    for (int kill = 0; kill < KILLS && measured; kill++) {
      Path parent = Files.createDirectory(root.resolve("kill-" + kill));
      Path protocol = root.resolve("protocol-" + kill);
      Process writer = TestProcesses.start(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
          .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
          MacOsSessionRecordWriterMain.class.getName(), parent.toString(), Integer.toString(PORT), protocol.toString()));
      final TestProcessOutput printed = TestProcessOutput.of(writer);
      Optional<String> ready = protocolLine(writer, protocol);
      if (ready.isPresent()) {
        LockSupport.parkNanos(TimeUnit.MICROSECONDS.toNanos(MOST_MICROS_BEFORE_THE_KILL * kill / KILLS));
      }
      boolean aliveAtTheKill = writer.isAlive();
      writer.destroyForcibly();
      writer.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS);
      measured = ready.isPresent() && aliveAtTheKill;
      kills.add(new WriterKill(outcome(ready, aliveAtTheKill ? OptionalInt.empty() : OptionalInt.of(writer.exitValue())),
          printed(printed)));
    }

    assertThat(kills)
        .hasSize(KILLS)
        .allSatisfy(kill -> assertThat(kill.outcome())
            .isIn("pending " + MacOsSessionMetadata.RECORD_BYTES, "bound " + MacOsSessionMetadata.RECORD_BYTES));
  }

  private static Optional<String> protocolLine(Process writer, Path protocol) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(PROTOCOL_LIMIT);
    Optional<String> line = completeLine(protocol);
    while (line.isEmpty() && writer.isAlive() && deadline.ahead()) {
      LockSupport.parkNanos(POLL_NANOS);
      line = completeLine(protocol);
    }
    return line;
  }

  private static Optional<String> completeLine(Path protocol) throws IOException {
    if (!Files.exists(protocol)) {
      return Optional.empty();
    }
    String written = Files.readString(protocol);
    return written.endsWith("\n") ? Optional.of(written.substring(0, written.length() - 1)) : Optional.empty();
  }

  private static String printed(TestProcessOutput output) throws InterruptedException {
    try {
      return output.whole()
          .get(END_LIMIT.toSeconds(), TimeUnit.SECONDS);
    } catch (ExecutionException | TimeoutException unread) {
      return output.readSoFar() + " (unread: " + unread + ")";
    }
  }

  private static String outcome(Optional<String> ready, OptionalInt endedBeforeTheKill) throws IOException {
    if (ready.isEmpty()) {
      return "no protocol line before the kill";
    }
    if (endedBeforeTheKill.isPresent()) {
      return "writer ended before the kill with exit " + endedBeforeTheKill.getAsInt();
    }
    if (!ready.get()
        .startsWith(WRITING)) {
      return "protocol said " + ready.get();
    }
    Path directory = Path.of(ready.get()
        .substring(WRITING.length()));
    try (MacOsSessionLease lease = MacOsSessionLease.acquire(directory)
        .orElseThrow()) {
      long size = lease.channel()
          .size();
      MacOsSessionMetadata read = MacOsSessionMetadata.read(directory, lease, new MacOsDirectoryAcl());
      if (read.ports()
          .isEmpty()) {
        return "pending " + size;
      }
      return read.ports()
          .get()
          .equals(new MacOsSessionPorts(PORT, OptionalInt.empty())) ? "bound " + size : "other ports " + read.ports();
    } catch (IOException | RuntimeException unreadable) {
      return "unreadable " + unreadable;
    }
  }
}
