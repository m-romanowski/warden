package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.UUID;

final class MacOsOwnershipProcessAccess implements MacOsProcessAccess {

  private final MacOsProcessAccess delegate = MacOsNativeProcessAccess.open();
  private final Path fixture;

  MacOsOwnershipProcessAccess(Path fixture) {
    this.fixture = fixture;
  }

  @Override
  public UUID bootSession() {
    return delegate.bootSession();
  }

  @Override
  public List<Integer> ownUserProcesses() {
    if (Files.exists(fixture.resolve("leaf.json"))) {
      verifyReapedAncestry();
    }
    return delegate.ownUserProcesses();
  }

  private void verifyReapedAncestry() {
    try {
      int root = Math.toIntExact(MacOsOwnershipFixtures.number(fixture.resolve("root.json"), "pid"));
      int middle = Integer.parseInt(Files.readString(fixture.resolve("middle-reaped")));
      MacOsOwnershipFixtures.await(() -> delegate.identity(root) == null && delegate.identity(middle) == null,
          "Native cleanup began before the complete ancestry was reaped");
      MacOsOwnershipFixtures.report(fixture.resolve("ancestry-before-cleanup.json"), Map.of("root_reaped", true,
          "middle_reaped", true, "observer_pid", ProcessHandle.current()
              .pid()));
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    } catch (InterruptedException failure) {
      Thread.currentThread()
          .interrupt();
      throw new IllegalStateException(failure);
    }
  }

  @Override
  public MacOsProcessRead read(int pid) {
    return delegate.read(pid);
  }

  @Override
  public int sandboxed(int pid) {
    return delegate.sandboxed(pid);
  }

  @Override
  public int matchingPrefix(int pid, MacOsSessionSignature signature) {
    return delegate.matchingPrefix(pid, signature);
  }

  @Override
  public int signal(MacOsProcessSnapshot identity, int signal) {
    return delegate.signal(identity, signal);
  }

  @Override
  public List<ProcessHandle> descendants(int pid) {
    return delegate.descendants(pid);
  }
}
