package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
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
  private final MacOsSessionSignature signature;
  private MacOsSessionMembership membership;
  private final MacOsSessionRoot root;
  private final long deadline;
  private final LongSupplier clock;
  private final Set<Long> killed = new HashSet<>();
  private final List<Integer> signalled = new ArrayList<>();
  private final List<Integer> stale = new ArrayList<>();
  private final List<MacOsProcessSnapshot> retried = new ArrayList<>();
  private final Set<MacOsSighting> sightings = new LinkedHashSet<>();
  private int scans;
  private int completed;
  private int mismatches;

  MacOsSessionReaper(MacOsProcessAccess kernel, MacOsSessionRoot root, MacOsSessionSignature signature, Duration budget) {
    this(kernel, root, signature, budget, System::nanoTime);
  }

  MacOsSessionReaper(MacOsProcessAccess kernel, MacOsSessionRoot root, MacOsSessionSignature signature,
      Duration budget, LongSupplier clock) {
    this.kernel = kernel;
    this.root = root;
    this.signature = signature;
    this.clock = clock;
    deadline = clock.getAsLong() + budget.toNanos();
  }

  MacOsReapOutcome run() {
    boolean sameBoot;
    try {
      sameBoot = root.bootSession()
          .equals(kernel.bootSession());
    } catch (RuntimeException unreadable) {
      return new ReapUnreadable(SandboxEndScanOutcome.unreadable("Cannot read the macOS boot session: " + unreadable.getMessage(),
          unreadable), List.of(), unreadable);
    }
    if (!sameBoot) {
      return new ReapEnded(SandboxEndScanOutcome.empty(), new MacOsSessionReapResult(0, 0, 0));
    }
    membership = new MacOsSessionMembership(kernel, root, signature);
    boolean found = true;
    while (found) {
      if (clock.getAsLong() >= deadline) {
        return deadlineReached();
      }
      try {
        found = scan();
      } catch (RuntimeException failure) {
        String reason = failure.getMessage() + (sightings.isEmpty() ? "" : ", after " + sighted());
        return new ReapUnreadable(SandboxEndScanOutcome.unreadable(reason, failure), sightedPids(), failure);
      }
      completed++;
    }
    if (!sightings.isEmpty()) {
      return new ReapSighted(SandboxEndScanOutcome.carrying(sightedPids(), sighted()), sightedPids());
    }
    return new ReapEnded(SandboxEndScanOutcome.empty(), new MacOsSessionReapResult(scans, killed.size(), mismatches));
  }

  private boolean scan() {
    scans++;
    signalled.clear();
    stale.clear();
    retried.clear();
    boolean found = false;
    for (int pid : kernel.ownUserProcesses()) {
      found |= visit(pid);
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
    sightings.add(new MacOsSighting(process.pid(), process.uniqueId(), change));
    return false;
  }

  private String sighted() {
    return "macOS verified session process " + CappedList.joined(sightings.stream()
        .map(MacOsSighting::toString)
        .toList(), ", ");
  }

  private List<Long> sightedPids() {
    return sightings.stream()
        .map(sighting -> (long) sighting.pid())
        .distinct()
        .toList();
  }

  private ReapDeadline deadlineReached() {
    if (completed == 0) {
      return new ReapDeadline(SandboxEndScanOutcome.notRun(), sightedPids());
    }
    Set<Long> left = new LinkedHashSet<>();
    signalled.forEach(pid -> left.add((long) pid));
    stale.forEach(pid -> left.add((long) pid));
    retried.forEach(process -> left.add((long) process.pid()));
    List<Long> scanned = List.copyOf(left);
    left.addAll(sightedPids());
    String reason = "macOS session cleanup did not reach an empty session before its deadline" + lastScan()
        + (sightings.isEmpty() ? "" : ", and " + sighted());
    return new ReapDeadline(SandboxEndScanOutcome.carrying(scanned, reason), List.copyOf(left));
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
