package dev.marcinromanowski.warden.core;

record PortKeeperRead(MacOsPortKeeperToken token, int status) {

  private static final int STOPPED = 4;
  private static final int ZOMBIE = 5;

  PortKeeperRead {
    Preconditions.nonNull(token, "token");
  }

  boolean zombie() {
    return status == ZOMBIE;
  }

  boolean stopped() {
    return status == STOPPED;
  }
}
