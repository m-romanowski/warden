package dev.marcinromanowski.warden.core;

enum ExchangeRacingTheClose {
  ASK_ALLOW_FORWARD,
  ASK_DENY_FORWARD,
  ASK_ALLOW_TUNNEL,
  ASK_DENY_TUNNEL,
  LOOKUP_FORWARD,
  LOOKUP_TUNNEL,
  LOOKUP_FAILS_FORWARD,
  LOOKUP_FAILS_TUNNEL,
  ORIGIN_ANSWERS_FORWARD,
  TUNNEL_CONNECTS,
  RULE_DENIES_FORWARD,
  RULE_DENIES_TUNNEL,
  UPLOAD_FORWARD;

  boolean tunnel() {
    return name()
        .endsWith("_TUNNEL") || this == TUNNEL_CONNECTS;
  }

  boolean asks() {
    return name()
        .startsWith("ASK_");
  }

  boolean allowed() {
    return !name()
        .contains("DENY") && !name()
        .contains("DENIES");
  }

  boolean looksUp() {
    return name()
        .startsWith("LOOKUP_");
  }

  boolean lookupFails() {
    return name()
        .startsWith("LOOKUP_FAILS_");
  }

  boolean decidedByRule() {
    return name()
        .startsWith("RULE_DENIES_");
  }

  boolean originMarksTheEvent() {
    return this == ORIGIN_ANSWERS_FORWARD || this == UPLOAD_FORWARD;
  }
}
