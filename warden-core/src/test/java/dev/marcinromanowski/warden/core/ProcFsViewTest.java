package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.OptionalLong;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ProcFsViewTest {

  @TempDir
  private Path proc;

  @Test
  void nowIsTheUptimeCountedInHundredthsOfSecond() throws IOException {
    Files.writeString(proc.resolve("uptime"), "12345.67 98765.43\n");

    assertThat(new ProcFsView(proc).now())
        .isEqualTo(1_234_567L);
  }

  @Test
  void startIsTheTwentySecondFieldCountedPastTheProcessNameWhateverItHolds() throws IOException {
    Path task = Files.createDirectories(proc.resolve(String.valueOf(ProcessHandle.current()
        .pid())));
    Files.writeString(task.resolve("stat"), "4242 (a) b ) 7 9) S 1 4242 4242 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 987654 1 1\n");

    assertThat(new ProcFsView(proc).startOf(ProcessHandle.current()))
        .isEqualTo(OptionalLong.of(987_654L));
  }

  @Test
  void lastPidIsWhatTheKernelLastHandedOut() throws IOException {
    Files.createDirectories(proc.resolve("sys/kernel"));
    Files.writeString(proc.resolve("sys/kernel/ns_last_pid"), "48213\n");

    assertThat(new ProcFsView(proc).lastPid())
        .isEqualTo(OptionalLong.of(48_213L));
  }

  @Test
  void childrenAreReadFromTheInitsOwnTaskAndAnEmptyFileIsNoChild() throws IOException {
    long pid = ProcessHandle.current()
        .pid();
    Path task = Files.createDirectories(proc.resolve(pid + "/task/" + pid));
    ProcFsView view = new ProcFsView(proc);
    Files.writeString(task.resolve("children"), "");

    assertThat(view.childrenOf(ProcessHandle.current()))
        .contains(List.of());
    Files.writeString(task.resolve("children"), "4242 4243 ");
    assertThat(view.childrenOf(ProcessHandle.current()))
        .contains(List.of(4242L, 4243L));
  }

  @Test
  void unreadableUptimeStatOrLastPidReadsAsNothing() {
    ProcFsView ticks = new ProcFsView(proc);

    assertThat(ticks.now())
        .isEqualTo(Long.MIN_VALUE);
    assertThat(ticks.startOf(ProcessHandle.current()))
        .isEmpty();
    assertThat(ticks.lastPid())
        .isEmpty();
    assertThat(ticks.childrenOf(ProcessHandle.current()))
        .isEmpty();
  }
}
