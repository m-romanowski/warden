package dev.marcinromanowski.warden.core;

record MacOsSessionObservation(MacOsProcessSnapshot identity, MacOsSessionMatch match) {
  boolean member() {
    return match == MacOsSessionMatch.ROOT || match == MacOsSessionMatch.DESCENDANT;
  }
}
