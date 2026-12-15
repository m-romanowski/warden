package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.List;
import java.util.OptionalInt;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

final class ProcessBackendExit implements BackendExit {

  private final Process process;

  ProcessBackendExit(Process process) {
    this.process = Preconditions.nonNull(process, "process");
  }

  @Override
  public long pid() {
    return process.pid();
  }

  @Override
  public boolean ended() {
    return !process.isAlive();
  }

  @Override
  public void signal(BackendSignal signal) {
    if (signal == BackendSignal.KILL) {
      process.destroyForcibly();
    } else {
      process.destroy();
    }
  }

  @Override
  public OptionalInt exitStatus() {
    if (process.isAlive()) {
      return OptionalInt.empty();
    }
    try {
      return OptionalInt.of(process.exitValue());
    } catch (IllegalThreadStateException _) {
      return OptionalInt.empty();
    }
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    List<ProcessHandle> listed = process.descendants()
        .toList();
    return listed.isEmpty() || !process.toHandle()
        .isAlive() ? Stream.empty() : listed.stream();
  }

  @Override
  public boolean awaitEnded(Duration bound) throws InterruptedException {
    return process.waitFor(bound.toNanos(), TimeUnit.NANOSECONDS);
  }
}
