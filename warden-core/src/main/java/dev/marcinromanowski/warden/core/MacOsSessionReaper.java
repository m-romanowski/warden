package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.LongSupplier;

final class MacOsSessionReaper {
  private static final int KILL = 9;
  private static final int NO_SUCH_PROCESS = 3;
  private final MacOsProcessAccess kernel;
  private final MacOsSessionMembership membership;
  private final MacOsSessionRoot root;
  private final long deadline;
  private final LongSupplier clock;
  private final Set<Long> killed = new HashSet<>();
  private final List<Integer> signalled = new ArrayList<>();
  private final List<Integer> stale = new ArrayList<>();
  private final List<MacOsProcessSnapshot> retried = new ArrayList<>();
  private final Set<String> sightings = new LinkedHashSet<>();
  private int scans;
  private int mismatches;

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
      return new MacOsSessionReapResult(0, 0, 0);
    }
    while (scan()) {
      requireTime();
    }
    if (!sightings.isEmpty()) {
      throw new SandboxEstablishmentException(sighted());
    }
    return new MacOsSessionReapResult(scans, killed.size(), mismatches);
  }

  private boolean scan() {
    requireTime();
    scans++;
    signalled.clear();
    stale.clear();
    retried.clear();
    boolean found = false;
    try {
      for (int pid : kernel.ownUserProcesses()) {
        found |= visit(pid);
      }
    } catch (RuntimeException failure) {
      if (sightings.isEmpty()) {
        throw failure;
      }
      throw new SandboxEstablishmentException(failure.getMessage() + ", after " + sighted(), failure);
    }
    return found;
  }

  private boolean visit(int pid) {
    MacOsSessionObservation observation = membership.observe(pid);
    if (observation.match() == MacOsSessionMatch.RETRY) {
      retried.add(observation.identity());
      return true;
    }
    return observation.member() && kill(observation.identity());
  }

  private boolean kill(MacOsProcessSnapshot listed) {
    MacOsSessionObservation fresh = membership.observe(listed.pid());
    MacOsProcessSnapshot current = fresh.identity();
    if (current == null || current.zombie()) {
      return true;
    }
    if (current.pid() == listed.pid() && current.uniqueId() == listed.uniqueId() && current.uid() != listed.uid()) {
      return sight(current, "changed its effective uid from " + listed.uid() + " to " + current.uid());
    }
    if (!listed.sameProcess(current)) {
      mismatches++;
      return true;
    }
    if (fresh.match() == MacOsSessionMatch.RETRY) {
      retried.add(current);
      return true;
    }
    if (!fresh.member()) {
      return sight(current, "changed its signature under a verified process identity");
    }
    int result = kernel.signal(current, KILL);
    if (result == 0) {
      killed.add(current.uniqueId());
      signalled.add(current.pid());
      return true;
    }
    if (result == NO_SUCH_PROCESS) {
      stale.add(current.pid());
      return true;
    }
    return sight(current, "refused its KILL with errno=" + result);
  }

  private boolean sight(MacOsProcessSnapshot process, String change) {
    sightings.add("pid=" + process.pid() + " uniqueId=" + Long.toUnsignedString(process.uniqueId()) + " " + change);
    return false;
  }

  private String sighted() {
    return "macOS verified session process " + CappedList.joined(List.copyOf(sightings), ", ");
  }

  private void requireTime() {
    if (clock.getAsLong() >= deadline) {
      throw new SandboxEstablishmentException("macOS session cleanup did not reach an empty session before its deadline"
          + lastScan() + (sightings.isEmpty() ? "" : ", and " + sighted()));
    }
  }

  private String lastScan() {
    List<String> named = new ArrayList<>();
    if (!signalled.isEmpty()) {
      named.add("signalled " + pids(signalled));
    }
    if (!stale.isEmpty()) {
      named.add("found a stale token for " + pids(stale));
    }
    if (!retried.isEmpty()) {
      named.add("could not decide [" + CappedList.joined(retried.stream()
          .map(String::valueOf)
          .toList(), ", ") + "]");
    }
    return named.isEmpty() ? "" : ", its last scan " + String.join(", ", named);
  }

  private static String pids(List<Integer> pids) {
    return "[" + CappedList.joined(pids.stream()
        .map(pid -> "pid=" + pid)
        .toList(), ", ") + "]";
  }
}
