package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.SplittableRandom;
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
  private static final int REWRITE_RUNS = 100;
  private static final int CONTROL_RUNS = 5;
  private static final int CONTROL_PLANE = 4101;
  private static final String PENDING = "pending";
  private static final String BOUND = "bound";
  private static final String TORN = "torn";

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

  @Test
  void recordRewriteRacingHaltNeverLeavesaTornImage() throws Exception {
    long seed = System.nanoTime();
    SplittableRandom delays = new SplittableRandom(seed);
    System.out.println("R8 seed " + seed);
    Path root = temporary.toRealPath();
    List<Path> parents = new ArrayList<>();
    List<String> killed = new ArrayList<>();
    List<String> halted = new ArrayList<>();
    List<String> killedUnforced = new ArrayList<>();
    List<String> haltedUnforced = new ArrayList<>();
    List<String> controls = new ArrayList<>();
    try {
      for (int run = 0; run < REWRITE_RUNS; run++) {
        killed.add(rewriteRun(root, MacOsSessionRecordRewriteMain.KILLED, run, delays.nextLong(MOST_MICROS_BEFORE_THE_KILL + 1),
            parents));
      }
      for (int run = 0; run < REWRITE_RUNS; run++) {
        halted.add(rewriteRun(root, MacOsSessionRecordRewriteMain.HALTED, run, delays.nextLong(MOST_MICROS_BEFORE_THE_KILL + 1),
            parents));
      }
      for (int run = 0; run < REWRITE_RUNS; run++) {
        killedUnforced.add(rewriteRun(root, MacOsSessionRecordRewriteMain.KILLED_UNFORCED, run,
            delays.nextLong(MOST_MICROS_BEFORE_THE_KILL + 1), parents));
      }
      for (int run = 0; run < REWRITE_RUNS; run++) {
        haltedUnforced.add(rewriteRun(root, MacOsSessionRecordRewriteMain.HALTED_UNFORCED, run,
            delays.nextLong(MOST_MICROS_BEFORE_THE_KILL + 1), parents));
      }
      for (int run = 0; run < CONTROL_RUNS; run++) {
        controls.add(rewriteRun(root, MacOsSessionRecordRewriteMain.HALVES, run, 0, parents));
      }
    } finally {
      for (Path parent : parents) {
        sweep(parent);
      }
    }
    List<String> ended = new ArrayList<>(killed);
    ended.addAll(halted);
    List<String> unforced = new ArrayList<>(killedUnforced);
    unforced.addAll(haltedUnforced);
    System.out.println("R8 killed " + tally(killed) + " halted " + tally(halted) + " killed unforced " + tally(killedUnforced)
        + " halted unforced " + tally(haltedUnforced) + " controls " + tally(controls));

    assertThat(killed)
        .hasSize(REWRITE_RUNS)
        .allMatch(outcome -> outcome.equals(PENDING) || outcome.equals(BOUND));
    assertThat(halted)
        .hasSize(REWRITE_RUNS)
        .allMatch(outcome -> outcome.equals(PENDING) || outcome.equals(BOUND));
    assertThat(ended)
        .contains(PENDING, BOUND);
    assertThat(killedUnforced)
        .hasSize(REWRITE_RUNS)
        .allMatch(outcome -> outcome.equals(PENDING) || outcome.equals(BOUND));
    assertThat(haltedUnforced)
        .hasSize(REWRITE_RUNS)
        .allMatch(outcome -> outcome.equals(PENDING) || outcome.equals(BOUND));
    assertThat(unforced)
        .contains(PENDING, BOUND);
    assertThat(controls)
        .hasSize(CONTROL_RUNS)
        .allMatch(outcome -> outcome.startsWith(TORN + " "));
  }

  private static String rewriteRun(Path root, String mode, int run, long micros, List<Path> parents) throws Exception {
    Path parent = Files.createDirectory(root.resolve(mode + "-" + run));
    parents.add(parent);
    Path protocol = root.resolve("protocol-" + mode + "-" + run);
    Process writer = TestProcesses.start(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        MacOsSessionRecordRewriteMain.class.getName(), parent.toString(), protocol.toString(), mode, Long.toString(micros),
        Integer.toString(PORT), Integer.toString(CONTROL_PLANE)));
    if (writer.pid() <= 1) {
      throw new IllegalStateException("the record writer started with pid " + writer.pid());
    }
    TestProcessOutput printed = TestProcessOutput.of(writer);
    String outcome;
    try {
      outcome = endedRewrite(writer, protocol, mode, micros);
    } finally {
      writer.destroyForcibly();
      writer.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS);
    }
    boolean whole = outcome.equals(PENDING) || outcome.equals(BOUND) || outcome.startsWith(TORN + " ");
    System.out.println("R8 " + mode + " run " + run + " delay " + micros + " us: " + outcome + (whole ? "" : " printed "
        + printed(printed)));
    return outcome;
  }

  private static String endedRewrite(Process writer, Path protocol, String mode, long micros) throws Exception {
    Optional<String> ready = protocolLine(writer, protocol);
    if (ready.isEmpty() || !ready.get()
        .startsWith(WRITING)) {
      return "no writing line, read " + ready + ", writer alive " + writer.isAlive();
    }
    Path directory = Path.of(ready.get()
        .substring(WRITING.length()));
    if (mode.equals(MacOsSessionRecordRewriteMain.HALTED) || mode.equals(MacOsSessionRecordRewriteMain.HALTED_UNFORCED)) {
      if (!writer.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS)) {
        return "writer alive " + END_LIMIT + " after a halt due in " + micros + " us";
      }
      if (writer.exitValue() != MacOsSessionRecordRewriteMain.HALT_STATUS) {
        return "writer exit " + writer.exitValue() + " is not the halt, image " + imageOutcome(directory, protocol);
      }
      return imageOutcome(directory, protocol);
    }
    if (mode.equals(MacOsSessionRecordRewriteMain.KILLED) || mode.equals(MacOsSessionRecordRewriteMain.KILLED_UNFORCED)) {
      LockSupport.parkNanos(TimeUnit.MICROSECONDS.toNanos(micros));
    }
    if (!writer.isAlive()) {
      return "writer ended with exit " + writer.exitValue() + " before the kill";
    }
    writer.destroyForcibly();
    if (!writer.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS)) {
      return "writer alive " + END_LIMIT + " after the kill";
    }
    return imageOutcome(directory, protocol);
  }

  private static String imageOutcome(Path directory, Path protocol) throws IOException {
    byte[] file = Files.readAllBytes(directory.resolve(MacOsSessionMetadata.FILE_NAME));
    byte[] pending = Files.readAllBytes(MacOsSessionRecordRewriteMain.imageOf(protocol, MacOsSessionRecordRewriteMain.PENDING_IMAGE));
    byte[] bound = Files.readAllBytes(MacOsSessionRecordRewriteMain.imageOf(protocol, MacOsSessionRecordRewriteMain.BOUND_IMAGE));
    if (Arrays.equals(file, pending)) {
      return PENDING;
    }
    if (Arrays.equals(file, bound)) {
      return BOUND;
    }
    return TORN + " " + file.length + " bytes, first differing from pending at " + Arrays.mismatch(file, pending)
        + " and from bound at " + Arrays.mismatch(file, bound);
  }

  private static String tally(List<String> outcomes) {
    long pending = outcomes.stream()
        .filter(PENDING::equals)
        .count();
    long bound = outcomes.stream()
        .filter(BOUND::equals)
        .count();
    return PENDING + " " + pending + " " + BOUND + " " + bound + " other " + (outcomes.size() - pending - bound);
  }

  private static void sweep(Path parent) {
    Path sessions = parent.resolve(LauncherSessionDirectory.NAME);
    if (Files.isDirectory(sessions)) {
      MacOsSessionStore.sweep(sessions, MacOsLaunchServices.defaults()
          .rootedAt(parent), SandboxTimeouts.defaults(), line -> System.out.println("R8 sweep " + parent.getFileName() + ": "
          + line));
    }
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
    try {
      MacOsSessionLease lease = MacOsSessionLease.acquire(directory)
          .orElseThrow();
      try {
        return readThrough(directory, lease);
      } finally {
        lease.release();
      }
    } catch (IOException | RuntimeException unreadable) {
      return "unreadable " + unreadable;
    }
  }

  private static String readThrough(Path directory, MacOsSessionLease lease) throws IOException {
    long size = lease.size();
    MacOsSessionMetadata read = MacOsSessionMetadata.read(directory, lease, new MacOsDirectoryAcl());
    if (read.ports()
        .isEmpty()) {
      return "pending " + size;
    }
    return read.ports()
        .get()
        .equals(new MacOsSessionPorts(PORT, OptionalInt.empty())) ? "bound " + size : "other ports " + read.ports();
  }
}
