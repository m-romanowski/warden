package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicInteger;

final class InterruptingDirectoryAcl implements DirectoryAcl {

  private final DirectoryAcl delegate = new MacOsDirectoryAcl();
  private final String stage;
  private final AtomicInteger hasEntriesCalls = new AtomicInteger();

  InterruptingDirectoryAcl(String stage) {
    this.stage = stage;
  }

  @Override
  public boolean hasEntries(Path directory) {
    int call = hasEntriesCalls.incrementAndGet();
    if (stage.equals("acl-hasEntries-" + call)) {
      Thread.currentThread()
          .interrupt();
    }
    return delegate.hasEntries(directory);
  }

  @Override
  public void removeInherited(Path directory) {
    if (stage.equals("acl-removeInherited")) {
      Thread.currentThread()
          .interrupt();
    }
    delegate.removeInherited(directory);
  }
}
