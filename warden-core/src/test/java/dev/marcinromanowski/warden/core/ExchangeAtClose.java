package dev.marcinromanowski.warden.core;

enum ExchangeAtClose {
  FORWARD_BEFORE_HEAD(false, "nothing", "failed-without-answer the sandbox proxy closed"),
  FORWARD_AFTER_HEAD(false, "200", "failed-after-head 200 the sandbox proxy closed"),
  FORWARD_ASKING(false, "nothing", "failed-without-answer the sandbox proxy closed"),
  FORWARD_LOOKING_UP(false, "nothing", "failed-without-answer the sandbox proxy closed"),
  FORWARD_LOOKING_UP_THROUGH_AN_INTERRUPT(false, "nothing", "failed-without-answer the sandbox proxy closed"),
  TUNNEL_ASKING(true, "nothing", "failed-without-answer the sandbox proxy closed"),
  TUNNEL_LOOKING_UP(true, "nothing", "failed-without-answer the sandbox proxy closed"),
  TUNNEL_LOOKING_UP_THROUGH_AN_INTERRUPT(true, "nothing", "failed-without-answer the sandbox proxy closed"),
  TUNNEL_CONNECTING(true, "nothing", "failed-without-answer the sandbox proxy closed"),
  TUNNEL_OPEN(true, "200", "");

  private final boolean tunnel;
  private final String clientGets;
  private final String line;

  ExchangeAtClose(boolean tunnel, String clientGets, String line) {
    this.tunnel = tunnel;
    this.clientGets = clientGets;
    this.line = line;
  }

  boolean tunnel() {
    return tunnel;
  }

  boolean asks() {
    return this == FORWARD_ASKING || this == TUNNEL_ASKING;
  }

  boolean looksUp() {
    return this == FORWARD_LOOKING_UP || this == TUNNEL_LOOKING_UP;
  }

  boolean looksUpThroughAnInterrupt() {
    return this == FORWARD_LOOKING_UP_THROUGH_AN_INTERRUPT || this == TUNNEL_LOOKING_UP_THROUGH_AN_INTERRUPT;
  }

  boolean readsHead() {
    return this == FORWARD_AFTER_HEAD || this == TUNNEL_OPEN;
  }

  String outcome() {
    return "client=" + clientGets + " line=" + line;
  }
}
