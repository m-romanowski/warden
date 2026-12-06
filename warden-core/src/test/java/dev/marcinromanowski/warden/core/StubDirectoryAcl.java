package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;

final class StubDirectoryAcl implements DirectoryAcl {

  final Set<Path> entries = new HashSet<>();

  @Override
  public boolean hasEntries(Path directory) {
    return entries.contains(directory);
  }

  @Override
  public void removeInherited(Path directory) {
    entries.remove(directory);
  }
}
