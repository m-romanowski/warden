package dev.marcinromanowski.warden.core;

import java.util.OptionalInt;

record MacOsSessionPorts(int proxy, OptionalInt controlPlane) {

  MacOsSessionPorts {
    validPort(proxy);
    controlPlane.ifPresent(MacOsSessionPorts::validPort);
  }

  boolean reaches(int port) {
    return proxy == port || controlPlane.isPresent() && controlPlane.getAsInt() == port;
  }

  private static void validPort(int port) {
    if (port < 1 || port > 65_535) {
      throw new IllegalArgumentException("a session port must be between 1 and 65535, not " + port);
    }
  }
}
