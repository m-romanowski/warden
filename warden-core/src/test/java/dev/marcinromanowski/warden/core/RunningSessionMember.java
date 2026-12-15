package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.UUID;

final class RunningSessionMember implements MacOsProcessAccess {

  static final int MEMBER = 4545;
  private static final int UID = 501;
  private static final int EPERM = 1;

  private final boolean refusesItsKill;
  private volatile boolean alive = true;
  private volatile int kills;

  RunningSessionMember(boolean refusesItsKill) {
    this.refusesItsKill = refusesItsKill;
  }

  boolean alive() {
    return alive;
  }

  int kills() {
    return kills;
  }

  @Override
  public UUID bootSession() {
    return StubMacOsProcessAccess.BOOT;
  }

  @Override
  public List<Integer> ownUserProcesses() {
    return alive ? List.of(MEMBER) : List.of();
  }

  @Override
  public MacOsProcessRead read(int pid) {
    if (pid == MEMBER) {
      return alive ? MacOsProcessRead.answered(new MacOsProcessSnapshot(MEMBER, UID, 2, 300, 1)) : MacOsProcessRead.gone();
    }
    return MacOsProcessRead.answered(new MacOsProcessSnapshot(pid, UID, 2, pid == TestLaunchServices.ENROLLED_ROOT ? 200 : 100, 1));
  }

  @Override
  public int sandboxed(int pid) {
    return 1;
  }

  @Override
  public int matchingPrefix(int pid, MacOsSessionSignature signature) {
    return MacOsSessionSignature.BITS;
  }

  @Override
  public synchronized int signal(MacOsProcessSnapshot identity, int signal) {
    kills++;
    if (refusesItsKill) {
      return EPERM;
    }
    alive = false;
    return 0;
  }

  @Override
  public List<ProcessHandle> descendants(int pid) {
    throw new IllegalStateException("the session cleanup lists no descendants");
  }
}
