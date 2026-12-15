package dev.marcinromanowski.warden.core;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.UUID;

final class ScriptedProcessReads implements MacOsProcessAccess {
  private final Deque<MacOsProcessRead> reads;

  ScriptedProcessReads(MacOsProcessRead... reads) {
    this.reads = new ArrayDeque<>(List.of(reads));
  }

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
    return reads.size() > 1 ? reads.removeFirst() : reads.getFirst();
  }

  @Override
  public int sandboxed(int pid) {
    throw new IllegalStateException("the exit read inspects no sandbox");
  }

  @Override
  public int matchingPrefix(int pid, MacOsSessionSignature signature) {
    throw new IllegalStateException("the exit read inspects no profile");
  }

  @Override
  public int signal(MacOsProcessSnapshot identity, int signal) {
    throw new IllegalStateException("these rows send no signal");
  }

  @Override
  public List<ProcessHandle> descendants(int pid) {
    throw new IllegalStateException("these rows list no descendants");
  }
}
