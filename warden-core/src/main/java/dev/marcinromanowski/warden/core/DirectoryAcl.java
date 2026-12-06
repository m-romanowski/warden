package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.List;

interface DirectoryAcl {

  boolean hasEntries(Path directory);

  default boolean hasEntries(List<Path> paths) {
    return paths.stream()
        .anyMatch(this::hasEntries);
  }

  void removeInherited(Path directory);

}
