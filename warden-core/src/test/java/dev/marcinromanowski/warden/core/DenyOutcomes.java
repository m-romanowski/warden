package dev.marcinromanowski.warden.core;

import java.util.EnumSet;
import java.util.List;
import java.util.Set;

final class DenyOutcomes {

  private DenyOutcomes() {
  }

  static List<String> markersOf(Set<DenyOutcome> outcomes) {
    return outcomes.stream()
        .map(DenyOutcome::marker)
        .sorted()
        .toList();
  }

  static Set<DenyOutcome> everyProbeBut(Set<DenyOutcome> answered, Set<DenyOutcome> unprobeable) {
    EnumSet<DenyOutcome> rest = EnumSet.noneOf(DenyOutcome.class);
    rest.addAll(everyProbe(unprobeable));
    rest.removeAll(answered);
    return Set.copyOf(rest);
  }

  static Set<DenyOutcome> everyProbe(Set<DenyOutcome> unprobeable) {
    EnumSet<DenyOutcome> probes = EnumSet.noneOf(DenyOutcome.class);
    for (DenyOutcome outcome : DenyOutcome.values()) {
      if (outcome.printed() && !unprobeable.contains(outcome)) {
        probes.add(outcome);
      }
    }
    return Set.copyOf(probes);
  }

  static Set<DenyOutcome> probeable(Set<DenyOutcome> declared, Set<DenyOutcome> unprobeable) {
    EnumSet<DenyOutcome> narrowed = EnumSet.noneOf(DenyOutcome.class);
    for (DenyOutcome outcome : declared) {
      if (outcome.printed() && !unprobeable.contains(outcome)) {
        narrowed.add(outcome);
      }
    }
    return Set.copyOf(narrowed);
  }
}
