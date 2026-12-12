package dev.marcinromanowski.warden.core;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class HeldLines {

  private final List<HeldLine> lines = new ArrayList<>();
  private final Map<DiagnosticsClaim, Integer> kept = new HashMap<>();
  private final Map<DiagnosticsClaim, Integer> dropped = new HashMap<>();

  void add(DiagnosticsClaim owner, DiagnosticLine line) {
    if (kept.getOrDefault(owner, 0) < CloseDiagnosticsSeams.CAP) {
      kept.merge(owner, 1, Integer::sum);
      lines.add(new HeldLine(owner, line));
    } else {
      dropped.merge(owner, 1, Integer::sum);
    }
  }

  List<DiagnosticLine> takeInArrivalOrder(Set<DiagnosticsClaim> owners) {
    List<DiagnosticLine> taken = new ArrayList<>();
    Iterator<HeldLine> each = lines.iterator();
    while (each.hasNext()) {
      HeldLine next = each.next();
      if (owners.contains(next.owner())) {
        taken.add(next.line());
        each.remove();
      }
    }
    owners.forEach(kept::remove);
    return taken;
  }

  int takeDropped(DiagnosticsClaim owner) {
    Integer count = dropped.remove(owner);
    return count == null ? 0 : count;
  }
}
