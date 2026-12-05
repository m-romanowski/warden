package dev.marcinromanowski.warden.core;

record GuardSeams(GuardClock clock, GuardActs acts) {

  static final GuardSeams SYSTEM = new GuardSeams(GuardClock.SYSTEM, GuardActs.SYSTEM);

  GuardSeams {
    Preconditions.nonNull(clock, "clock");
    Preconditions.nonNull(acts, "acts");
  }
}
