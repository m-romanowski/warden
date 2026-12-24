package dev.marcinromanowski.warden.core;

enum PolicyDecision {
  ALLOW("allow"),
  EXCEPTION("priority=1 allow"),
  DENY("deny"),
  LOCK("priority=2 deny");

  private final String spelling;

  PolicyDecision(String spelling) {
    this.spelling = spelling;
  }

  String spelling() {
    return spelling;
  }

  boolean permits() {
    return this == ALLOW || this == EXCEPTION;
  }
}
