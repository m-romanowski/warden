package dev.marcinromanowski.warden.core;

record MacOsSighting(int pid, long uniqueId, String change) {
  static MacOsSighting signature(MacOsProcessSnapshot verified, MacOsSessionObservation observation) {
    return new MacOsSighting(verified.pid(), verified.uniqueId(),
        "changed its signature under a verified process identity: " + observation.answer()
            + ", verified pidVersion=" + verified.version() + ", pidVersion=" + observation.identity()
            .version());
  }

  @Override
  public String toString() {
    return "pid=" + pid + " uniqueId=" + Long.toUnsignedString(uniqueId) + " " + change;
  }
}
