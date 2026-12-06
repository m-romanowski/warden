package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;

final class ChildlessView implements ProcessView {

  @Override
  public long now() {
    return System.nanoTime();
  }

  @Override
  public OptionalLong startOf(ProcessHandle handle) {
    return OptionalLong.of(0);
  }

  @Override
  public OptionalLong lastPid() {
    return OptionalLong.empty();
  }

  @Override
  public Optional<List<Long>> childrenOf(ProcessHandle handle) {
    return Optional.of(List.of());
  }

  @Override
  public boolean isNamespaceInit(ProcessHandle handle) {
    return false;
  }
}
