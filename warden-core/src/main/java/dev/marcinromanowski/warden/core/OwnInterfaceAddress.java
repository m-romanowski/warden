package dev.marcinromanowski.warden.core;

import java.net.InetAddress;

record OwnInterfaceAddress(String interfaceName, InetAddress address, int prefixLength) {

  OwnInterfaceAddress {
    Preconditions.nonNull(interfaceName, "interfaceName");
    Preconditions.nonNull(address, "address");
  }
}
