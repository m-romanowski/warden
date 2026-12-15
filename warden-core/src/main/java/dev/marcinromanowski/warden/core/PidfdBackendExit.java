package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.stream.Stream;

final class PidfdBackendExit implements BackendExit {

  private static final int SIGTERM = 15;
  private static final int SIGKILL = 9;
  private static final int NO_WAIT = 0;
  private static final int NO_SIGNAL = 0;
  private static final int POLLIN = 0x1;
  private static final int POLLHUP = 0x10;

  private final PidfdBinding binding;
  private final long pid;
  private final int descriptor;
  private boolean ended;
  private boolean closed;

  private PidfdBackendExit(PidfdBinding binding, long pid, int descriptor) {
    this.binding = binding;
    this.pid = pid;
    this.descriptor = descriptor;
  }

  static Optional<PidfdBackendExit> openIfRunning(long pid, Optional<ProcessHandle> retained, PidfdBinding binding) {
    long opened = Preconditions.nonNull(binding, "binding")
        .open(pid);
    if (opened == -Errno.ESRCH) {
      return Optional.empty();
    }
    if (opened < 0) {
      throw refused(pid, opened);
    }
    PidfdBackendExit exit = new PidfdBackendExit(binding, pid, (int) opened);
    if (!sameStart(pid, retained)) {
      exit.close();
      return Optional.empty();
    }
    return Optional.of(exit);
  }

  static PidfdBackendExit open(long pid, Optional<ProcessHandle> retained, PidfdBinding binding) {
    long opened = Preconditions.nonNull(binding, "binding")
        .open(pid);
    if (opened < 0) {
      throw refused(pid, opened);
    }
    PidfdBackendExit exit = new PidfdBackendExit(binding, pid, (int) opened);
    if (!sameStart(pid, retained)) {
      exit.close();
      throw new SandboxEstablishmentException("the embedded backend pid " + pid + " is no longer the process its starter"
          + " returned, so warden let no payload go");
    }
    return exit;
  }

  private static SandboxEstablishmentException refused(long pid, long opened) {
    return new SandboxEstablishmentException("warden could not open a pidfd on the embedded backend pid " + pid + ": "
        + PidfdRefusedException.failed("pidfd_open", (int) -opened)
            .getMessage());
  }

  private static boolean sameStart(long pid, Optional<ProcessHandle> retained) {
    if (retained.isEmpty()) {
      return true;
    }
    Optional<ProcessHandle> now = PidResolution.handleOf(pid);
    return now.isEmpty() || now.orElseThrow()
        .info()
        .startInstant()
        .equals(retained.orElseThrow()
            .info()
            .startInstant());
  }

  @Override
  public long pid() {
    return pid;
  }

  @Override
  public synchronized boolean ended() {
    if (ended || closed) {
      return ended;
    }
    int polled = PidfdState.pollRetrying(binding, descriptor, NO_WAIT);
    if (polled < 0) {
      throw PidfdRefusedException.failed("poll", -polled);
    }
    ended = (polled & (POLLIN | POLLHUP)) != 0;
    return ended;
  }

  @Override
  public synchronized void signal(BackendSignal signal) {
    if (ended || closed) {
      return;
    }
    int sent = PidfdState.sendSignalRetrying(binding, descriptor, signal == BackendSignal.KILL ? SIGKILL : SIGTERM);
    if (sent < 0 && -sent != Errno.ESRCH) {
      throw PidfdRefusedException.failed("pidfd_send_signal", -sent);
    }
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    List<ProcessHandle> listed = PidResolution.handleOf(pid)
        .stream()
        .flatMap(ProcessHandle::descendants)
        .toList();
    return listed.isEmpty() || !heldUnderItsDescriptor() ? Stream.empty() : listed.stream();
  }

  private synchronized boolean heldUnderItsDescriptor() {
    if (closed) {
      return false;
    }
    int sent = PidfdState.sendSignalRetrying(binding, descriptor, NO_SIGNAL);
    if (sent == 0) {
      return true;
    }
    if (-sent == Errno.ESRCH) {
      return false;
    }
    throw PidfdRefusedException.failed("pidfd_send_signal", -sent);
  }

  @Override
  public OptionalInt exitStatus() {
    return OptionalInt.empty();
  }

  @Override
  public synchronized void close() {
    if (closed) {
      return;
    }
    closed = true;
    PidfdState.closeDescriptor(binding, descriptor);
  }
}
