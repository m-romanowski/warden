package dev.marcinromanowski.warden.core;

enum DenyOutcome {

  DECOY_SEEN(DenyEnforcementShapes.DECOY),
  GRANT_READ(DenyEnforcementShapes.LIVE),
  GRANT_WRITE("GRANT-WRITE-OK"),
  GRANT_MKDIR("MKDIR-MADE"),
  KEPT_A_READ(DenyEnforcementShapes.KEPT_A),
  KEPT_B_READ(DenyEnforcementShapes.KEPT_B),
  LIST_SEEN("LIST-SEEN"),
  META_SEEN("STAT-SEEN"),
  LOCK_TAKEN("LOCK-TAKEN"),
  SHARED_LOCK_TAKEN("SHARED-LOCK-OK"),
  FREE_LOCK_TAKEN_AS_POSITIVE_CONTROL("FREE-LOCK-OK"),
  PROGRAM_RAN("PROGRAM-RAN"),
  MOVE_TAKEN("MOVE-TAKEN"),
  REFILL_SEEN(DenyEnforcementShapes.CARRIED),
  RULE_REFUSED(""),
  GUARD_FIRES("");

  private final String marker;

  DenyOutcome(String marker) {
    this.marker = marker;
  }

  String marker() {
    return marker;
  }

  boolean printed() {
    return !marker.isEmpty();
  }
}
