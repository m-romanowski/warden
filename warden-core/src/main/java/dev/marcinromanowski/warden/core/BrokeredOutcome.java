package dev.marcinromanowski.warden.core;

record BrokeredOutcome(BrokeredState state, int status, String words) {

  static final BrokeredOutcome WAITING = new BrokeredOutcome(BrokeredState.WAITING, 0, "");
  static final BrokeredOutcome HEAD = new BrokeredOutcome(BrokeredState.HEAD, 0, "");

  boolean settled() {
    return this != WAITING && this != HEAD;
  }
}
