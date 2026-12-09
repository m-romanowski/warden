package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.function.LongSupplier;

final class MacOsSessionStop {
  private static final int STOP = 17;
  private static final int CONTINUE = 19;
  private static final int KILL = 9;
  private static final int NO_SUCH_PROCESS = 3;
  private final MacOsProcessAccess kernel;
  private final MacOsSessionMembership membership;
  private final MacOsProcessSnapshot original;
  private final long deadline;
  private final LongSupplier clock;
  private MacOsProcessSnapshot token;
  private boolean killSent;
  private boolean interrupted;
  private boolean disappeared;
  private int retries;
  private int mismatches;

  MacOsSessionStop(MacOsProcessAccess kernel, MacOsSessionMembership membership, MacOsProcessSnapshot original,
      long deadline, LongSupplier clock) {
    this.kernel = kernel;
    this.membership = membership;
    this.original = original;
    this.deadline = deadline;
    this.clock = clock;
  }

  boolean run() {
    Throwable failure = null;
    try {
      if (!sendStop(original) || !freeze()) {
        return false;
      }
      int result = kernel.signal(token, KILL);
      requireSignal(result, "KILL");
      killSent = result == 0;
      return killSent;
    } catch (RuntimeException | Error thrown) {
      failure = thrown;
      throw thrown;
    } finally {
      try {
        release(failure);
      } finally {
        if (interrupted | Thread.interrupted()) {
          Thread.currentThread()
              .interrupt();
        }
      }
    }
  }

  int retries() {
    return retries;
  }

  int mismatches() {
    return mismatches;
  }

  private boolean freeze() {
    long nextRetry = clock.getAsLong() + TimeUnit.MILLISECONDS.toNanos(1);
    while (true) {
      requireTime();
      MacOsProcessSnapshot current = kernel.read(original.pid())
          .observedIdentity();
      if (current == null || current.zombie()) {
        return false;
      }
      requireOriginalEffectiveUid(current);
      if (!original.sameProcess(current)) {
        mismatches++;
        return false;
      }
      if (current.stopped() && token.sameEpoch(current) && verifyStopped()) {
        return true;
      }
      if (disappeared) {
        return false;
      }
      boolean due = clock.getAsLong() >= nextRetry || !token.sameEpoch(current);
      if (due && !retryStop()) {
        return false;
      }
      if (due) {
        nextRetry = clock.getAsLong() + TimeUnit.MILLISECONDS.toNanos(1);
      }
      interrupted |= Thread.interrupted();
      LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(1));
    }
  }

  private boolean verifyStopped() {
    MacOsSessionObservation rechecked = membership.observe(original.pid());
    if (rechecked.identity() == null || rechecked.identity()
        .zombie()) {
      disappeared = true;
      return false;
    }
    requireOriginalEffectiveUid(rechecked.identity());
    if (!original.sameProcess(rechecked.identity())) {
      mismatches++;
      disappeared = true;
      return false;
    }
    if (!rechecked.member() && rechecked.match() != MacOsSessionMatch.RETRY) {
      throw new SandboxEstablishmentException("macOS session signature changed under the stopped process identity");
    }
    return rechecked.member() && rechecked.identity()
        .stopped() && token.sameEpoch(rechecked.identity());
  }

  private boolean retryStop() {
    MacOsSessionObservation fresh = membership.observe(original.pid());
    if (fresh.identity() == null || fresh.identity()
        .zombie()) {
      return false;
    }
    requireOriginalEffectiveUid(fresh.identity());
    if (!original.sameProcess(fresh.identity())) {
      mismatches++;
      return false;
    }
    if (fresh.match() == MacOsSessionMatch.RETRY) {
      return true;
    }
    if (!fresh.member()) {
      throw new SandboxEstablishmentException("macOS session signature changed before stop acknowledgement");
    }
    retries++;
    sendStop(fresh.identity());
    return true;
  }

  private void requireOriginalEffectiveUid(MacOsProcessSnapshot seen) {
    if (seen.pid() == original.pid() && seen.uniqueId() == original.uniqueId() && seen.uid() != original.uid()) {
      throw new SandboxEstablishmentException("macOS verified session process pid=" + seen.pid() + " uniqueId="
          + Long.toUnsignedString(seen.uniqueId()) + " changed its effective uid from " + original.uid() + " to " + seen.uid());
    }
  }

  private boolean sendStop(MacOsProcessSnapshot identity) {
    requireTime();
    int result = kernel.signal(identity, STOP);
    requireSignal(result, "STOP");
    if (result == NO_SUCH_PROCESS) {
      return false;
    }
    token = identity;
    return true;
  }

  private void release(Throwable failure) {
    if (token == null || killSent) {
      return;
    }
    Runnable resume = () -> requireSignal(kernel.signal(token, CONTINUE), "CONT");
    if (failure == null) {
      resume.run();
      return;
    }
    ResourceCleanup.afterFailure(failure, resume);
  }

  private void requireTime() {
    if (clock.getAsLong() >= deadline) {
      throw new SandboxEstablishmentException("macOS session stop was not acknowledged before its cleanup deadline");
    }
  }

  private static void requireSignal(int result, String name) {
    if (result != 0 && result != NO_SUCH_PROCESS) {
      throw new SandboxEstablishmentException("macOS verified process " + name + " refused errno=" + result);
    }
  }
}
