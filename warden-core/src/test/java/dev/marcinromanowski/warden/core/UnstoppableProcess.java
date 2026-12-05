package dev.marcinromanowski.warden.core;

import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Stream;

final class UnstoppableProcess implements ProcessHandle {

  private final long pid;
  private final String command;
  private final int killsToEnd;
  private final CompletableFuture<ProcessHandle> exit = new CompletableFuture<>();
  private int kills;

  UnstoppableProcess(long pid, String command) {
    this(pid, command, Integer.MAX_VALUE);
  }

  UnstoppableProcess(long pid, String command, int killsToEnd) {
    this.pid = pid;
    this.command = command;
    this.killsToEnd = killsToEnd;
  }

  @Override
  public long pid() {
    return pid;
  }

  @Override
  public Optional<ProcessHandle> parent() {
    return Optional.empty();
  }

  @Override
  public Stream<ProcessHandle> children() {
    return Stream.empty();
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    return Stream.empty();
  }

  @Override
  public Info info() {
    return new FixedProcessInfo(Optional.of(command));
  }

  @Override
  public CompletableFuture<ProcessHandle> onExit() {
    return exit;
  }

  @Override
  public boolean supportsNormalTermination() {
    return true;
  }

  @Override
  public boolean destroy() {
    return false;
  }

  @Override
  public synchronized boolean destroyForcibly() {
    kills++;
    if (kills >= killsToEnd) {
      exit.complete(this);
    }
    return true;
  }

  @Override
  public synchronized boolean isAlive() {
    return kills < killsToEnd;
  }

  @Override
  public int compareTo(ProcessHandle other) {
    return Long.compare(pid, other.pid());
  }
}
