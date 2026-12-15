package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.UUID;

final class StubMacOsLaunchAccess implements MacOsProcessAccess {
  @Override
  public UUID bootSession() {
    return StubMacOsProcessAccess.BOOT;
  }

  @Override
  public List<Integer> ownUserProcesses() {
    return List.of();
  }

  @Override
  public MacOsProcessRead read(int pid) {
    return MacOsProcessRead.answered(new MacOsProcessSnapshot(pid, 501, 2, pid == 42 ? 200 : 100, 1));
  }

  @Override
  public int sandboxed(int pid) {
    throw new IllegalStateException("Launcher wiring must not inspect real processes");
  }

  @Override
  public int matchingPrefix(int pid, MacOsSessionSignature signature) {
    throw new IllegalStateException("Launcher wiring must not inspect real profiles");
  }

  @Override
  public int signal(MacOsProcessSnapshot identity, int signal) {
    throw new IllegalStateException("Launcher wiring must not send real signals");
  }

  @Override
  public List<ProcessHandle> descendants(int pid) {
    throw new IllegalStateException("Launcher wiring must not list real descendants");
  }
}
