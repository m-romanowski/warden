package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.time.Duration;
import java.util.HashSet;
import java.util.Set;
import java.util.function.LongSupplier;

final class MacOsSessionReaper {
  private final MacOsProcessAccess kernel;
  private final MacOsSessionMembership membership;
  private final MacOsSessionRoot root;
  private final long deadline;
  private final LongSupplier clock;
  private final Set<Long> killed = new HashSet<>();
  private int scans;
  private int mismatches;
  private int retries;
  private MacOsProcessSnapshot retried;
  private boolean interrupted;

  MacOsSessionReaper(MacOsProcessAccess kernel, MacOsSessionRoot root, MacOsSessionSignature signature, Duration budget) {
    this(kernel, root, signature, budget, System::nanoTime);
  }

  MacOsSessionReaper(MacOsProcessAccess kernel, MacOsSessionRoot root, MacOsSessionSignature signature,
      Duration budget, LongSupplier clock) {
    this.kernel = kernel;
    this.root = root;
    this.membership = new MacOsSessionMembership(kernel, root, signature);
    this.clock = clock;
    deadline = clock.getAsLong() + budget.toNanos();
  }

  MacOsSessionReapResult run() {
    if (!root.bootSession()
        .equals(kernel.bootSession())) {
      return new MacOsSessionReapResult(0, 0, 0, 0);
    }
    interrupted = Thread.interrupted();
    try {
      while (scan()) {
        requireTime();
      }
      return new MacOsSessionReapResult(scans, killed.size(), mismatches, retries);
    } finally {
      if (interrupted | Thread.interrupted()) {
        Thread.currentThread()
            .interrupt();
      }
    }
  }

  private boolean scan() {
    requireTime();
    scans++;
    boolean found = false;
    for (int pid : kernel.ownUserProcesses()) {
      MacOsSessionObservation observation = membership.observe(pid);
      if (observation.match() == MacOsSessionMatch.RETRY) {
        found = true;
        retried = observation.identity();
        continue;
      }
      if (!observation.member()) {
        continue;
      }
      found = true;
      MacOsSessionStop stop = new MacOsSessionStop(kernel, membership, observation.identity(), deadline, clock);
      try {
        if (stop.run()) {
          killed.add(observation.identity()
              .uniqueId());
        }
      } finally {
        mismatches += stop.mismatches();
        retries += stop.retries();
        interrupted |= Thread.interrupted();
      }
    }
    return found;
  }

  private void requireTime() {
    if (clock.getAsLong() >= deadline) {
      throw new SandboxEstablishmentException("macOS session cleanup did not reach an empty session before its deadline"
          + (retried == null ? "" : ", last inconclusive read " + retried));
    }
  }
}
