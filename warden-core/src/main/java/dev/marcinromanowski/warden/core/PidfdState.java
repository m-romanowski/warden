package dev.marcinromanowski.warden.core;

import java.lang.ref.Cleaner;

final class PidfdState implements Runnable {

  private static final int SIGKILL = 9;
  private static final int PROBE_SIGNAL = 0;
  private static final int NO_WAIT = 0;
  private static final int POLLIN = 0x1;
  private static final int POLLHUP = 0x10;

  private final PidfdBinding binding;
  private final int descriptor;
  private final long pid;
  private final LineSink diagnostics;
  private int inFlight;
  private boolean closing;
  private boolean closed;
  private boolean ended;
  private boolean published;
  private boolean pollReported;
  private boolean closeReported;
  private PidfdCloseReason why = PidfdCloseReason.CLEANER;

  private PidfdState(PidfdBinding binding, int descriptor, long pid, LineSink diagnostics) {
    this.binding = binding;
    this.descriptor = descriptor;
    this.pid = pid;
    this.diagnostics = diagnostics;
  }

  static InitPidfd open(PidfdBinding binding, Cleaner cleaner, long pid, LineSink diagnostics) {
    return open(binding, cleaner, pid, diagnostics, () -> {});
  }

  static InitPidfd open(PidfdBinding binding, Cleaner cleaner, long pid, LineSink diagnostics, Runnable beforeTheState) {
    long opened = binding.open(pid);
    if (opened < 0) {
      throw PidfdRefusedException.failed("pidfd_open", (int) -opened);
    }
    int descriptor = (int) opened;
    PidfdState state = null;
    try {
      beforeTheState.run();
      state = new PidfdState(binding, descriptor, pid, diagnostics);
      return new GatedInitPidfd(state, cleaner);
    } catch (RuntimeException | Error failure) {
      if (state == null) {
        int closed = closeDescriptor(binding, descriptor);
        emit(diagnostics, closeFailure(pid, closed));
      } else {
        state.closeFor(PidfdCloseReason.REFUSED_BEFORE_PUBLISH);
      }
      throw failure;
    }
  }

  long pid() {
    return pid;
  }

  KillAnswer kill() {
    if (!enter()) {
      return closedKill();
    }
    try {
      int sent = sendSignalRetrying(binding, descriptor, SIGKILL);
      if (sent == 0) {
        return KillAnswer.SENT;
      }
      return -sent == Errno.ESRCH ? KillAnswer.ENDED : KillAnswer.failed(-sent);
    } finally {
      leave();
    }
  }

  PollOutcome poll() {
    if (!enter()) {
      return closedPoll();
    }
    String report = null;
    PollOutcome outcome;
    try {
      int polled = pollRetrying(binding, descriptor, NO_WAIT);
      synchronized (this) {
        if (polled > 0 && (polled & (POLLIN | POLLHUP)) != 0) {
          ended = true;
          outcome = PollOutcome.READABLE;
        } else if (polled == 0) {
          outcome = ended ? PollOutcome.READABLE : PollOutcome.CLEAN;
        } else {
          outcome = ended ? PollOutcome.READABLE : PollOutcome.FAILED;
          report = pollFailureOnce(polled);
        }
      }
    } finally {
      leave();
    }
    emit(diagnostics, report);
    return outcome;
  }

  private String pollFailureOnce(int polled) {
    if (pollReported) {
      return null;
    }
    pollReported = true;
    return "polling the pidfd of the sandbox's pid-namespace init " + pid + " gave " + (polled < 0 ? Errno.named(-polled)
        : "events 0x" + Integer.toHexString(polled)) + ", so its end is not seen until a poll reads it";
  }

  synchronized void published() {
    published = true;
  }

  void closeFor(PidfdCloseReason reason) {
    synchronized (this) {
      why = reason;
    }
    run();
  }

  synchronized void recordWhy(PidfdCloseReason reason) {
    why = reason;
  }

  @Override
  public void run() {
    String report;
    synchronized (this) {
      assert why != PidfdCloseReason.CONFIRMED || ended : "the pidfd of init " + pid + " closed as confirmed, its end never read";
      assert why != PidfdCloseReason.REFUSED_BEFORE_PUBLISH || !published : "the pidfd of init " + pid + " closed as refused, published";
      closing = true;
      report = closeIfDue();
    }
    emit(diagnostics, report);
  }

  private synchronized boolean enter() {
    if (closing) {
      return false;
    }
    inFlight++;
    return true;
  }

  private void leave() {
    String report;
    synchronized (this) {
      inFlight--;
      report = closeIfDue();
    }
    emit(diagnostics, report);
  }

  private String closeIfDue() {
    if (!closing || inFlight != 0 || closed) {
      return null;
    }
    closed = true;
    String failure = closeFailure(pid, binding.close(descriptor));
    if (failure == null || closeReported) {
      return null;
    }
    closeReported = true;
    return failure;
  }

  private synchronized KillAnswer closedKill() {
    return ended ? KillAnswer.ENDED : KillAnswer.CLOSED;
  }

  private synchronized PollOutcome closedPoll() {
    return ended ? PollOutcome.READABLE : PollOutcome.CLEAN;
  }

  static int closeDescriptor(PidfdBinding binding, int descriptor) {
    return binding.close(descriptor);
  }

  private static String closeFailure(long pid, int closed) {
    if (closed >= 0 || -closed == Errno.EINTR) {
      return null;
    }
    return "closing the pidfd of the sandbox's pid-namespace init " + pid + " gave " + Errno.named(-closed)
        + ", and its number counts as released";
  }

  private static void emit(LineSink diagnostics, String report) {
    if (report != null) {
      diagnostics.unattended(report);
    }
  }

  static void warmUp(PidfdBinding binding) {
    long opened = binding.open(ProcessHandle.current()
        .pid());
    if (opened < 0) {
      throw PidfdRefusedException.failed("pidfd_open", (int) -opened);
    }
    int descriptor = (int) opened;
    PidfdRefusedException failure = signalAndPoll(binding, descriptor);
    int closed = binding.close(descriptor);
    if (failure == null && closed < 0 && -closed != Errno.EINTR) {
      failure = PidfdRefusedException.failed("close", -closed);
    }
    if (failure != null) {
      throw failure;
    }
  }

  private static PidfdRefusedException signalAndPoll(PidfdBinding binding, int descriptor) {
    int sent = sendSignalRetrying(binding, descriptor, PROBE_SIGNAL);
    if (sent < 0) {
      return PidfdRefusedException.failed("pidfd_send_signal", -sent);
    }
    int polled = pollRetrying(binding, descriptor, NO_WAIT);
    if (polled < 0) {
      return PidfdRefusedException.failed("poll", -polled);
    }
    if (polled != 0) {
      return new PidfdRefusedException("poll", "found the JVM's own pidfd readable", false, 0);
    }
    return null;
  }

  static int sendSignalRetrying(PidfdBinding binding, int descriptor, int signal) {
    int sent = binding.sendSignal(descriptor, signal);
    while (sent == -Errno.EINTR) {
      sent = binding.sendSignal(descriptor, signal);
    }
    return sent;
  }

  static int pollRetrying(PidfdBinding binding, int descriptor, int timeoutMillis) {
    int polled = binding.poll(descriptor, timeoutMillis);
    while (polled == -Errno.EINTR) {
      polled = binding.poll(descriptor, timeoutMillis);
    }
    return polled;
  }
}
