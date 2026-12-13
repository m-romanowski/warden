package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.util.OptionalInt;

final class ProcInfoBackendExit implements BackendExit {

  private static final int SIGTERM = 15;
  private static final int SIGKILL = 9;

  private final MacOsProcessAccess access;
  private final int pid;
  private final MacOsProcessSnapshot launched;
  private volatile boolean ended;

  private ProcInfoBackendExit(MacOsProcessAccess access, int pid, MacOsProcessSnapshot launched) {
    this.access = access;
    this.pid = pid;
    this.launched = launched;
    this.ended = launched == null || launched.zombie();
  }

  static ProcInfoBackendExit at(long pid, MacOsProcessAccess access) {
    int read = Math.toIntExact(pid);
    return new ProcInfoBackendExit(Preconditions.nonNull(access, "access"), read, access.read(read)
        .observedIdentity());
  }

  @Override
  public long pid() {
    return pid;
  }

  @Override
  public boolean ended() {
    if (ended) {
      return true;
    }
    MacOsProcessRead read = access.read(pid);
    if (read.refusal() != null && read.identity() == null) {
      throw new SandboxEstablishmentException(read.refusal());
    }
    MacOsProcessSnapshot now = read.identity();
    if (now == null || !now.sameProcess(launched) || now.zombie()) {
      ended = true;
    }
    return ended;
  }

  @Override
  public void signal(BackendSignal signal) {
    if (ended()) {
      return;
    }
    access.signal(launched, signal == BackendSignal.KILL ? SIGKILL : SIGTERM);
  }

  @Override
  public OptionalInt exitStatus() {
    return OptionalInt.empty();
  }
}
