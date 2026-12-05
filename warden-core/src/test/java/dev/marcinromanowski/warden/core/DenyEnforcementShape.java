package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import java.util.List;
import java.util.Set;

record DenyEnforcementShape(
    String name,
    String rootSpelling,
    String plantKind,
    String denyKind,
    String denySpelling,
    String secretSpelling,
    Set<AccessKind> deniedKinds,
    List<String> keptSpellings,
    Set<DenyOutcome> onLinux,
    Set<DenyOutcome> onMac
) {

  DenyEnforcementShape {
    deniedKinds = Set.copyOf(deniedKinds);
    keptSpellings = List.copyOf(keptSpellings);
    onLinux = Set.copyOf(onLinux);
    onMac = Set.copyOf(onMac);
    requireTheDecoyIsClaimedBackOnlyWhereSomethingGivesItBack(
        name, plantKind, denyKind, deniedKinds, keptSpellings, onLinux, onMac);
    requireTheSameUnlaunchableVerdictOnBothPlatforms(name, onLinux, onMac);
  }

  private static void requireTheDecoyIsClaimedBackOnlyWhereSomethingGivesItBack(
      String name,
      String plantKind,
      String denyKind,
      Set<AccessKind> deniedKinds,
      List<String> keptSpellings,
      Set<DenyOutcome> onLinux,
      Set<DenyOutcome> onMac
  ) {
    if (!onLinux.contains(DenyOutcome.DECOY_SEEN) && !onMac.contains(DenyOutcome.DECOY_SEEN)) {
      return;
    }
    boolean denyCouldCoverTheDecoy = !plantKind.equals("dangling") && !plantKind.equals("missing")
        && !plantKind.equals("hardAlias") && !denyKind.equals("trailing");
    if (deniedKinds.contains(AccessKind.READ) && keptSpellings.isEmpty() && denyCouldCoverTheDecoy) {
      throw new IllegalArgumentException(name + ": DECOY_SEEN expected under a READ deny with plant "
          + plantKind + ", deny " + denyKind + " and no kept spelling");
    }
  }

  private static void requireTheSameUnlaunchableVerdictOnBothPlatforms(
      String name,
      Set<DenyOutcome> onLinux,
      Set<DenyOutcome> onMac
  ) {
    if (onLinux.contains(DenyOutcome.GUARD_FIRES) == onMac.contains(DenyOutcome.GUARD_FIRES)) {
      return;
    }
    throw new IllegalArgumentException(name + ": GUARD_FIRES on Linux " + onLinux.contains(DenyOutcome.GUARD_FIRES)
        + ", on macOS " + onMac.contains(DenyOutcome.GUARD_FIRES));
  }

  @Override
  public String toString() {
    return name;
  }
}
