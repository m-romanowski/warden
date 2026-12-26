package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.locks.LockSupport;
import java.util.function.LongConsumer;
import java.util.function.LongSupplier;
import java.util.stream.Stream;

final class MacOsSessionReaper {
  private static final int KILL = 9;
  private static final int NO_SUCH_PROCESS = 3;
  private static final long POLL_NANOS = Duration.ofMillis(2)
      .toNanos();
  private final MacOsProcessAccess kernel;
  private final MacOsSessionSignature signature;
  private MacOsSessionMembership membership;
  private final MacOsSessionRoot root;
  private final long deadline;
  private final LongSupplier clock;
  private final LongConsumer park;
  private final Map<Integer, MacOsProcessSnapshot> verified;
  private final Map<Integer, MacOsSighting> undecided = new LinkedHashMap<>();
  private final Set<Long> killed = new HashSet<>();
  private final List<Integer> unseen = new ArrayList<>();
  private final List<Integer> signalled = new ArrayList<>();
  private final List<Integer> stale = new ArrayList<>();
  private final List<MacOsProcessSnapshot> retried = new ArrayList<>();
  private final Set<MacOsSighting> sightings = new LinkedHashSet<>();
  private int scans;
  private int completed;
  private int mismatches;
  private int signatureRecoveries;

  MacOsSessionReaper(MacOsProcessAccess kernel, MacOsSessionRoot root, MacOsSessionSignature signature, Duration budget) {
    this(kernel, root, signature, budget, System::nanoTime);
  }

  MacOsSessionReaper(MacOsProcessAccess kernel, MacOsSessionRoot root, MacOsSessionSignature signature,
      Duration budget, Map<Integer, MacOsProcessSnapshot> verified) {
    this(kernel, root, signature, budget, verified, System::nanoTime, LockSupport::parkNanos);
  }

  MacOsSessionReaper(MacOsProcessAccess kernel, MacOsSessionRoot root, MacOsSessionSignature signature,
      Duration budget, LongSupplier clock) {
    this(kernel, root, signature, budget, new LinkedHashMap<>(), clock, LockSupport::parkNanos);
  }

  MacOsSessionReaper(MacOsProcessAccess kernel, MacOsSessionRoot root, MacOsSessionSignature signature,
      Duration budget, Map<Integer, MacOsProcessSnapshot> verified, LongSupplier clock, LongConsumer park) {
    this.kernel = kernel;
    this.root = root;
    this.signature = signature;
    this.clock = clock;
    this.park = park;
    this.verified = verified;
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
        String reason = failure.getMessage() + (hasSightings() ? ", after " + sighted() : "");
        return new ReapUnreadable(SandboxEndScanOutcome.unreadable(reason, failure), sightedPids(), failure);
      }
      completed++;
      if (found && signalled.isEmpty() && stale.isEmpty()) {
        long pause = Math.min(POLL_NANOS, Math.max(0, deadline - clock.getAsLong()));
        LaunchInterrupts.setAside(() -> park.accept(pause));
      }
    }
    if (hasSightings()) {
      return new ReapSighted(SandboxEndScanOutcome.carrying(sightedPids(), sighted()), sightedPids());
    }
    return new ReapEnded(SandboxEndScanOutcome.empty(), new MacOsSessionReapResult(scans, killed.size(), mismatches,
        signatureRecoveries));
  }

  private boolean scan() {
    scans++;
    signalled.clear();
    stale.clear();
    retried.clear();
    unseen.clear();
    Set<Integer> looked = new HashSet<>();
    Set<Integer> candidates = new LinkedHashSet<>(kernel.ownUserProcesses());
    candidates.addAll(verified.keySet());
    while (!candidates.isEmpty()) {
      if (visitAll(candidates)) {
        return true;
      }
      looked.addAll(candidates);
      candidates = new LinkedHashSet<>(kernel.ownUserProcesses());
      candidates.removeAll(looked);
      if (!candidates.isEmpty() && clock.getAsLong() >= deadline) {
        unseen.addAll(candidates);
        return true;
      }
    }
    return false;
  }

  private boolean visitAll(Set<Integer> candidates) {
    boolean found = false;
    for (int pid : candidates) {
      found |= visit(pid);
    }
    return found;
  }

  private boolean visit(int pid) {
    MacOsSessionObservation observation = membership.observe(pid);
    remember(pid, observation);
    if (observation.match() == MacOsSessionMatch.RETRY) {
      retried.add(observation.identity());
      return true;
    }
    if (observation.member()) {
      return kill(observation.identity());
    }
    MacOsProcessSnapshot known = verified.get(pid);
    if (known == null) {
      return false;
    }
    MacOsProcessSnapshot current = observation.identity();
    if (current.uid() != known.uid()) {
      return sight(current, "changed its effective uid from " + known.uid() + " to " + current.uid());
    }
    return undecided(known, observation);
  }

  private boolean kill(MacOsProcessSnapshot listed) {
    MacOsSessionObservation fresh = membership.observe(listed.pid());
    remember(listed.pid(), fresh);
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
      return undecided(listed, fresh);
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

  private void remember(int pid, MacOsSessionObservation observation) {
    MacOsProcessSnapshot current = observation.identity();
    if (current == null) {
      verified.remove(pid);
      undecided.remove(pid);
      return;
    }
    MacOsProcessSnapshot known = verified.get(current.pid());
    if (current.zombie() || known != null && known.uniqueId() != current.uniqueId()) {
      verified.remove(current.pid());
      undecided.remove(current.pid());
    }
    if (!observation.member()) {
      return;
    }
    verified.put(current.pid(), current);
    if (undecided.remove(current.pid()) != null) {
      signatureRecoveries++;
    }
  }

  private boolean undecided(MacOsProcessSnapshot known, MacOsSessionObservation observation) {
    undecided.put(known.pid(), MacOsSighting.signature(known, observation));
    return true;
  }

  private boolean sight(MacOsProcessSnapshot process, String change) {
    sightings.add(new MacOsSighting(process.pid(), process.uniqueId(), change));
    return false;
  }

  private String sighted() {
    return "macOS verified session process " + CappedList.joined(allSightings()
        .map(MacOsSighting::toString)
        .toList(), ", ");
  }

  private List<Long> sightedPids() {
    return allSightings()
        .map(sighting -> (long) sighting.pid())
        .distinct()
        .toList();
  }

  private Stream<MacOsSighting> allSightings() {
    return Stream.concat(sightings.stream(), undecided.values()
        .stream());
  }

  private boolean hasSightings() {
    return !sightings.isEmpty() || !undecided.isEmpty();
  }

  private ReapDeadline deadlineReached() {
    if (completed == 0) {
      return new ReapDeadline(SandboxEndScanOutcome.notRun(), sightedPids());
    }
    Set<Long> left = new LinkedHashSet<>();
    signalled.forEach(pid -> left.add((long) pid));
    stale.forEach(pid -> left.add((long) pid));
    retried.forEach(process -> left.add((long) process.pid()));
    undecided.keySet()
        .forEach(pid -> left.add((long) pid));
    List<Long> scanned = List.copyOf(left);
    left.addAll(sightedPids());
    String reason = "macOS session cleanup did not reach an empty session before its deadline" + lastScan()
        + (hasSightings() ? ", and " + sighted() : "");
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
    if (!unseen.isEmpty()) {
      named.add("had no time to look at " + pids(unseen));
    }
    return named.isEmpty() ? "" : ", its last scan " + String.join(", ", named);
  }

  private static String pids(List<Integer> pids) {
    return "[" + CappedList.joined(pids.stream()
        .map(pid -> "pid=" + pid)
        .toList(), ", ") + "]";
  }
}
