package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.function.Consumer;

final class HookedDirectoryAcl implements DirectoryAcl {

  private final DirectoryAcl delegate;
  Consumer<Path> afterRead = _ -> {};
  Consumer<Path> beforeClear = _ -> {};

  HookedDirectoryAcl(DirectoryAcl delegate) {
    this.delegate = delegate;
  }

  @Override
  public boolean hasEntries(Path directory) {
    boolean result = delegate.hasEntries(directory);
    afterRead.accept(directory);
    return result;
  }

  @Override
  public void removeInherited(Path directory) {
    beforeClear.accept(directory);
    delegate.removeInherited(directory);
  }
}
