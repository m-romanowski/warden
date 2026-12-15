package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.stream.Stream;

final class HandleBackendExit implements BackendExit {

  private final long pid;
  private final Optional<ProcessHandle> handle;

  HandleBackendExit(long pid, Optional<ProcessHandle> handle) {
    this.pid = pid;
    this.handle = Preconditions.nonNull(handle, "handle");
  }

  static HandleBackendExit gone(long pid) {
    return new HandleBackendExit(pid, Optional.empty());
  }

  @Override
  public long pid() {
    return pid;
  }

  @Override
  public boolean ended() {
    return handle.map(started -> !started.isAlive())
        .orElse(true);
  }

  @Override
  public void signal(BackendSignal signal) {
    handle.filter(ProcessHandle::isAlive)
        .ifPresent(started -> {
          if (signal == BackendSignal.KILL) {
            started.destroyForcibly();
          } else {
            started.destroy();
          }
        });
  }

  @Override
  public OptionalInt exitStatus() {
    return OptionalInt.empty();
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    return handle.stream()
        .flatMap(started -> {
          List<ProcessHandle> listed = started.descendants()
              .toList();
          return started.isAlive() ? listed.stream() : Stream.empty();
        });
  }
}
