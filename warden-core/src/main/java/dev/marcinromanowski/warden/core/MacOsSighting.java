package dev.marcinromanowski.warden.core;

record MacOsSighting(int pid, long uniqueId, String change) {

  @Override
  public String toString() {
    return "pid=" + pid + " uniqueId=" + Long.toUnsignedString(uniqueId) + " " + change;
  }
}
