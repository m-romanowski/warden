package dev.marcinromanowski.warden.core;

import java.util.OptionalInt;

record ProxyListener(OptionalInt port, String name, int held) {

  static ProxyListener tcp(int port, int held) {
    return new ProxyListener(OptionalInt.of(port), "port=" + port, held);
  }

  static ProxyListener unixDomainSocket(String escapedPath) {
    return new ProxyListener(OptionalInt.empty(), "unixDomainSocket=" + escapedPath, 0);
  }
}
