package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;

interface ProcessView {

  long now();

  OptionalLong startOf(ProcessHandle handle);

  OptionalLong lastPid();

  Optional<List<Long>> childrenOf(ProcessHandle handle);

  default void asking(List<ProcessHandle> handles) {
  }

  default void termSent(ProcessHandle handle) {
  }

  default void gateShut() {
  }

  default boolean isNamespaceInit(ProcessHandle handle) {
    return NamespaceInit.onThisHost()
        .is(handle);
  }
}
