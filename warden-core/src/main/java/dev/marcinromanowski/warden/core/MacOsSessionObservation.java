package dev.marcinromanowski.warden.core;

record MacOsSessionObservation(MacOsProcessSnapshot identity, MacOsSessionMatch match, String answer) {
  MacOsSessionObservation(MacOsProcessSnapshot identity, MacOsSessionMatch match) {
    this(identity, match, "");
  }

  boolean member() {
    return match == MacOsSessionMatch.ROOT || match == MacOsSessionMatch.DESCENDANT;
  }
}
