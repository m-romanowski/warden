package dev.marcinromanowski.warden.core;

enum LineClass {
  PAYLOAD(CloseDiagnosticsSeams.CAP, "payload exchange lines"),
  REPEATING(GuardReports.KEPT_WHILE_BLOCKED, "repeating bind guard reports"),
  EVENT(1000, "warden lines");

  private final int bound;
  private final String dropped;

  LineClass(int bound, String dropped) {
    this.bound = bound;
    this.dropped = dropped;
  }

  int bound() {
    return bound;
  }

  String droppedHere(int count) {
    return count + " " + dropped + " were dropped here, at the bound of " + bound + " undelivered";
  }
}
