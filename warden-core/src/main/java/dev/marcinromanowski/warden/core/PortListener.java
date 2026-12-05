package dev.marcinromanowski.warden.core;

import java.net.InetAddress;

record PortListener(String address) {

  private static final String WILDCARD_ADDRESS = "*";

  BoundAddressCheck check() {
    if (WILDCARD_ADDRESS.equals(address)) {
      return new BoundAddressCheck(false, "wildcard address \"*\"");
    }
    try {
      InetAddress literal = InetAddress.ofLiteral(address);
      return new BoundAddressCheck(literal.isLoopbackAddress(), literal.getHostAddress());
    } catch (IllegalArgumentException _) {
      return new BoundAddressCheck(false, "unreadable address \"" + address + "\"");
    }
  }
}
