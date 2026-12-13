package dev.marcinromanowski.warden.core;

import java.util.ArrayList;
import java.util.List;

record DeliveredFailures(List<Throwable> attended, List<Throwable> unattended) {

  Throwable primaryOver(Throwable thrown) {
    List<Throwable> all = new ArrayList<>();
    if (thrown != null) {
      all.add(thrown);
    }
    all.addAll(attended);
    if (all.isEmpty()) {
      return null;
    }
    Throwable primary = all.stream()
        .filter(Error.class::isInstance)
        .findFirst()
        .orElse(all.getFirst());
    all.stream()
        .filter(failure -> failure != primary)
        .forEach(failure -> LaunchCleanup.suppressOnto(primary, failure));
    return primary;
  }
}
