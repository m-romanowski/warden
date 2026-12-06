package dev.marcinromanowski.warden.core;

record MacOsProcessSnapshot(int pid, int uid, int state, long uniqueId, int version) {
  boolean sameProcess(MacOsProcessSnapshot other) {
    return other != null && pid == other.pid && uid == other.uid && uniqueId == other.uniqueId;
  }

  boolean sameEpoch(MacOsProcessSnapshot other) {
    return sameProcess(other) && version == other.version;
  }

  boolean stopped() {
    return state == 4;
  }

  boolean zombie() {
    return state == 5;
  }
}
