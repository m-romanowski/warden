package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

record FixedProcessInfo(Optional<String> command) implements ProcessHandle.Info {

  @Override
  public Optional<String> commandLine() {
    return command;
  }

  @Override
  public Optional<String[]> arguments() {
    return Optional.empty();
  }

  @Override
  public Optional<Instant> startInstant() {
    return Optional.empty();
  }

  @Override
  public Optional<Duration> totalCpuDuration() {
    return Optional.empty();
  }

  @Override
  public Optional<String> user() {
    return Optional.empty();
  }
}
