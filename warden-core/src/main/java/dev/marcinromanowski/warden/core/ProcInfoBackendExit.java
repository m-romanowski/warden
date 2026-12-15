package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.util.List;
import java.util.OptionalInt;
import java.util.stream.Stream;

final class ProcInfoBackendExit implements BackendExit {

  private static final int SIGTERM = 15;
  private static final int SIGKILL = 9;
  private static final int NO_SUCH_PROCESS = 3;

  private final MacOsProcessAccess access;
  private final int pid;
  private final MacOsProcessSnapshot launched;
  private volatile MacOsProcessSnapshot lastAnswered;
  private volatile boolean ended;

  private ProcInfoBackendExit(MacOsProcessAccess access, int pid, MacOsProcessSnapshot launched) {
    this.access = access;
    this.pid = pid;
    this.launched = launched;
    this.lastAnswered = launched;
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
  public String identity() {
    return launched == null ? BackendExit.super.identity() : "pid=" + pid + " uniqueId=" + Long.toUnsignedString(launched.uniqueId());
  }

  @Override
  public boolean ended() {
    return current() == null;
  }

  private MacOsProcessSnapshot current() {
    if (ended) {
      return null;
    }
    MacOsProcessRead read = access.read(pid);
    if (read.refusal() != null && read.identity() == null) {
      throw new SandboxEstablishmentException(read.refusal());
    }
    MacOsProcessSnapshot now = read.identity();
    if (now == null || now.pid() != launched.pid() || now.uniqueId() != launched.uniqueId() || now.zombie()) {
      ended = true;
      return null;
    }
    lastAnswered = now;
    return now;
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    if (launched == null) {
      return Stream.empty();
    }
    List<ProcessHandle> listed = access.descendants(pid);
    return listed.isEmpty() || !heldByTheLaunchedProcess() ? Stream.empty() : listed.stream();
  }

  private boolean heldByTheLaunchedProcess() {
    MacOsProcessSnapshot now = access.read(pid)
        .observedIdentity();
    return now != null && now.pid() == launched.pid() && now.uniqueId() == launched.uniqueId();
  }

  @Override
  public void signal(BackendSignal signal) {
    int number = signal == BackendSignal.KILL ? SIGKILL : SIGTERM;
    MacOsProcessSnapshot now;
    try {
      now = current();
    } catch (RuntimeException | Error unread) {
      signalTheLastAnsweredImage(unread, number);
      throw unread;
    }
    if (now == null) {
      return;
    }
    int result = access.signal(now, number);
    if (result == NO_SUCH_PROCESS) {
      result = signalAfterAnExec(now, number);
    }
    if (result != 0 && result != NO_SUCH_PROCESS) {
      throw refused(number, result);
    }
  }

  private int signalAfterAnExec(MacOsProcessSnapshot stale, int number) {
    MacOsProcessSnapshot again = current();
    if (again == null || again.version() == stale.version()) {
      return NO_SUCH_PROCESS;
    }
    return access.signal(again, number);
  }

  private void signalTheLastAnsweredImage(Throwable unread, int number) {
    try {
      int result = access.signal(lastAnswered, number);
      if (result != 0) {
        unread.addSuppressed(refused(number, result));
      }
    } catch (RuntimeException | Error refused) {
      unread.addSuppressed(refused);
    }
  }

  private SandboxEstablishmentException refused(int number, int errno) {
    return new SandboxEstablishmentException("macOS refused signal " + number + " to " + identity() + " with errno=" + errno);
  }

  @Override
  public OptionalInt exitStatus() {
    return OptionalInt.empty();
  }
}
