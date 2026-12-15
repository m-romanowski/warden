package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

final class LaunchdListedFirst implements MacOsProcessAccess {
  static final int LAUNCHD = 1;
  private final MacOsProcessAccess delegate;
  int launchdReads;

  LaunchdListedFirst(MacOsProcessAccess delegate) {
    this.delegate = delegate;
  }

  @Override
  public UUID bootSession() {
    return delegate.bootSession();
  }

  @Override
  public List<Integer> ownUserProcesses() {
    return Stream.concat(Stream.of(LAUNCHD), delegate.ownUserProcesses()
        .stream())
        .toList();
  }

  @Override
  public MacOsProcessRead read(int pid) {
    if (pid == LAUNCHD) {
      launchdReads++;
    }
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
