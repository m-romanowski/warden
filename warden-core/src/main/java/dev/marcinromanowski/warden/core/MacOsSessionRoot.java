package dev.marcinromanowski.warden.core;

import java.util.UUID;

record MacOsSessionRoot(int pid, int uid, long uniqueId, UUID bootSession) {
  boolean matches(MacOsProcessSnapshot snapshot) {
    return snapshot != null && pid == snapshot.pid() && uid == snapshot.uid() && uniqueId == snapshot.uniqueId();
  }
}
