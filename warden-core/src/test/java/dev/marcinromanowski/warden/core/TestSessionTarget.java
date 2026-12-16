package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

record TestSessionTarget(MacOsSessionOwner owner, SessionHolds holds, Path directory, Optional<ControlPlaneMarker> marker)
    implements MacOsSessionTarget {

  TestSessionTarget(MacOsSessionOwner owner) {
    this(owner, new SessionHolds(), owner.metadata()
        .directory());
  }

  TestSessionTarget(MacOsSessionOwner owner, SessionHolds holds, Path directory) {
    this(owner, holds, directory, Optional.empty());
  }

  static TestSessionTarget passing(MacOsSessionOwner owner, HoldSocketBinding binding, int... descriptors) {
    List<HeldAddress> held = Arrays.stream(descriptors)
        .mapToObj(descriptor -> new HeldAddress(binding, InetAddress.getLoopbackAddress(), descriptor))
        .toList();
    return new TestSessionTarget(owner, new SessionHolds(held, List.of(), List.of()), owner.metadata()
        .directory());
  }

  static TestSessionTarget holding(MacOsSessionOwner owner, SessionHolds holds) {
    return new TestSessionTarget(owner, holds, owner.metadata()
        .directory());
  }

  TestSessionTarget withMarker(ControlPlaneMarker made) {
    return new TestSessionTarget(owner, holds, directory, Optional.of(made));
  }

  @Override
  public void portKeeperEnded(MacOsPortKeeperToken keeper) {
  }
}
