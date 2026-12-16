package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxResource;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

final class TeardownRun {

  final Map<SandboxResource, Throwable> failures = new EnumMap<>(SandboxResource.class);
  EndProof proof;
  Throwable stopFailure;
  MacOsSessionTeardown.PortsReleased portsReleased;
  boolean leaseReleasedHere;

  void failed(SandboxResource resource, Throwable failure) {
    failures.merge(resource, failure, LaunchCleanup::carried);
  }

  List<Throwable> everyFailure() {
    List<Throwable> every = new ArrayList<>();
    if (stopFailure != null) {
      every.add(stopFailure);
    }
    every.addAll(failures.values());
    return every;
  }

  Error firstError() {
    for (Throwable failure : everyFailure()) {
      if (failure instanceof Error error) {
        return error;
      }
    }
    return null;
  }
}
