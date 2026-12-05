package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;

final class ProcFsView implements ProcessView {

  private static final Path PROC = Path.of("/proc");
  private static final BigDecimal TICKS_PER_SECOND = BigDecimal.valueOf(100);
  private static final int SYSCTL_VALUE_IN_ONE_READ = 64;

  private final Path proc;

  ProcFsView(Path proc) {
    this.proc = proc;
  }

  static ProcFsView onThisHost() {
    return new ProcFsView(PROC);
  }

  @Override
  public long now() {
    try {
      String uptime = Files.readString(proc.resolve("uptime"), StandardCharsets.ISO_8859_1)
          .trim();
      BigDecimal seconds = new BigDecimal(uptime.split("\\s+")[0]);
      return seconds.multiply(TICKS_PER_SECOND)
          .longValue();
    } catch (IOException | RuntimeException unreadable) {
      return Long.MIN_VALUE;
    }
  }

  @Override
  public OptionalLong lastPid() {
    try (InputStream sysctl = Files.newInputStream(proc.resolve("sys")
        .resolve("kernel")
        .resolve("ns_last_pid"))) {
      String last = new String(sysctl.readNBytes(SYSCTL_VALUE_IN_ONE_READ), StandardCharsets.ISO_8859_1);
      return OptionalLong.of(Long.parseLong(last.trim()));
    } catch (IOException | RuntimeException unreadable) {
      return OptionalLong.empty();
    }
  }

  @Override
  public Optional<List<Long>> childrenOf(ProcessHandle handle) {
    String pid = String.valueOf(handle.pid());
    try {
      String children = Files.readString(proc.resolve(pid)
          .resolve("task")
          .resolve(pid)
          .resolve("children"), StandardCharsets.ISO_8859_1)
          .trim();
      if (children.isEmpty()) {
        return Optional.of(List.of());
      }
      return Optional.of(Arrays.stream(children.split("\\s+"))
          .map(Long::valueOf)
          .toList());
    } catch (IOException | RuntimeException unreadable) {
      return Optional.empty();
    }
  }

  @Override
  public OptionalLong startOf(ProcessHandle handle) {
    return ProcStat.read(proc, handle.pid())
        .map(stat -> OptionalLong.of(stat.startTicks()))
        .orElse(OptionalLong.empty());
  }
}
