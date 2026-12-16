package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;
import java.util.Optional;

record HoldSnapshot(HoldKind kind, Optional<InetAddress> address, Map<HoldSocketOption, Boolean> options) {

  HoldSnapshot {
    Preconditions.nonNull(kind, "kind");
    Preconditions.nonNull(address, "address");
    Map<HoldSocketOption, Boolean> ordered = new EnumMap<>(HoldSocketOption.class);
    ordered.putAll(Preconditions.nonNull(options, "options"));
    options = Collections.unmodifiableMap(ordered);
  }
}
