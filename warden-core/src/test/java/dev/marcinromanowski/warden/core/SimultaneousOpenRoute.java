package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.net.StandardProtocolFamily;

enum SimultaneousOpenRoute {
  IPV6_WILDCARD(StandardProtocolFamily.INET6, "::1", "127.0.0.1", "::"),
  MAPPED_IPV4_WILDCARD(StandardProtocolFamily.INET, "127.0.0.1", "::1", "::ffff:0.0.0.0");

  private final StandardProtocolFamily pendingFamily;
  private final String held;
  private final String productPrimary;
  private final String besideAddress;

  SimultaneousOpenRoute(StandardProtocolFamily pendingFamily, String held, String productPrimary, String besideAddress) {
    this.pendingFamily = pendingFamily;
    this.held = held;
    this.productPrimary = productPrimary;
    this.besideAddress = besideAddress;
  }

  StandardProtocolFamily pendingFamily() {
    return pendingFamily;
  }

  InetAddress held() {
    return InetAddress.ofLiteral(held);
  }

  String heldSpelling() {
    return held;
  }

  String childFamily() {
    return pendingFamily == StandardProtocolFamily.INET6 ? "inet6" : "inet";
  }

  InetAddress productPrimary() {
    return InetAddress.ofLiteral(productPrimary);
  }

  ForeignBind beside(boolean reuseAddress, boolean reusePort) {
    return new ForeignBind("inet6", 0, besideAddress, reuseAddress, reusePort);
  }

  String besideTarget() {
    return pendingFamily == StandardProtocolFamily.INET6 ? held : "::ffff:" + held;
  }
}
