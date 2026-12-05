package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.util.List;

record PortHoldTargets(List<InetAddress> otherLoopback, List<InetAddress> offLoopback, WildcardHolds wildcards) {

  PortHoldTargets {
    otherLoopback = List.copyOf(otherLoopback);
    offLoopback = List.copyOf(offLoopback);
    Preconditions.nonNull(wildcards, "wildcards");
  }
}
