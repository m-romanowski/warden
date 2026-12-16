package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.Optional;

interface MacOsSessionTarget {

  MacOsSessionOwner owner();

  SessionHolds holds();

  Path directory();

  Optional<ControlPlaneMarker> marker();

  void portKeeperEnded(MacOsPortKeeperToken keeper);
}
