package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BwrapSessionSweepRaceTest {

  private static final Duration PROBE_LIMIT = Duration.ofSeconds(120);
  private static final Duration EMPTY_LIMIT = Duration.ofSeconds(60);
  private static final int ROUNDS = 6;
  private static final int SESSIONS_PER_ROUND = 300;

  @TempDir
  private Path scratch;

  @Test
  void twoJvmsSweepingTheSameSessionsReclaimEachOnceReportNoFalseFailureAndLeaveNothing() throws Exception {
    Path sessions = Files.createDirectory(scratch.resolve("sessions"));
    Path stop = scratch.resolve("stop");
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "-cp", System.getProperty("java.class.path"), SessionSweepRaceProbe.class.getName(), sessions.toString(),
        stop.toString());
    List<Process> sweepers = new ArrayList<>(List.of(
        TestProcesses.start(command, scratch, Map.of()),
        TestProcesses.start(command, scratch, Map.of())
    ));
    List<String> output = new ArrayList<>();

    try {
      for (int round = 0; round < ROUNDS; round++) {
        for (int session = 0; session < SESSIONS_PER_ROUND; session++) {
          Files.createDirectory(sessions.resolve(AppArmorSessionProfileNames.forNewSession()
              .sessionId()));
        }
        awaitEmptied(sessions);
      }
    } finally {
      Files.writeString(stop, "");
      for (Process sweeper : sweepers) {
        output.add(TestProcesses.completed(sweeper, PROBE_LIMIT, command)
            .output());
      }
    }

    assertThat(output)
        .allSatisfy(reports -> assertThat(reports.strip())
            .startsWith("done reclaimed="));
    assertThat(output.stream()
        .mapToInt(reports -> Integer.parseInt(reports.strip()
            .substring("done reclaimed=".length())))
        .sum())
        .isEqualTo(ROUNDS * SESSIONS_PER_ROUND);
    assertThat(entries(sessions))
        .isEmpty();
  }

  private static void awaitEmptied(Path sessions) throws IOException, InterruptedException {
    long deadline = System.nanoTime() + EMPTY_LIMIT.toNanos();
    while (hasEntries(sessions) && System.nanoTime() < deadline) {
      Thread.sleep(Duration.ofMillis(5));
    }
  }

  private static boolean hasEntries(Path sessions) throws IOException {
    List<Path> listed = entries(sessions);
    return !listed.isEmpty();
  }

  private static List<Path> entries(Path sessions) throws IOException {
    try (Stream<Path> listed = Files.list(sessions)) {
      return listed.toList();
    }
  }
}
