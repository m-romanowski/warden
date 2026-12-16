package dev.marcinromanowski.warden.core;

import java.nio.file.Path;

record ClosingDirectory(SessionSocketDirectory directory) implements AutoCloseable {

  Path path() {
    return directory.path();
  }

  @Override
  public void close() {
    TestSessions.deleteOwnerless(directory.path());
  }
}
