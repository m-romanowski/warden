package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;

record MacOsLaunchServices(
    SeatbeltProfileCheck profileCheck,
    DirectoryAcl directoryAcl,
    Supplier<MacOsProcessAccess> kernelFactory,
    Optional<Path> sessionRoot,
    UnaryOperator<String> profileTransform,
    Consumer<StartedSlot> afterTheFailedFill
) {

  MacOsLaunchServices(SeatbeltProfileCheck profileCheck, DirectoryAcl directoryAcl, Supplier<MacOsProcessAccess> kernelFactory,
      Optional<Path> sessionRoot, UnaryOperator<String> profileTransform) {
    this(profileCheck, directoryAcl, kernelFactory, sessionRoot, profileTransform, _ -> {});
  }

  MacOsLaunchServices {
    Preconditions.nonNull(profileCheck, "profileCheck");
    Preconditions.nonNull(directoryAcl, "directoryAcl");
    Preconditions.nonNull(kernelFactory, "kernelFactory");
    Preconditions.nonNull(sessionRoot, "sessionRoot");
    Preconditions.nonNull(profileTransform, "profileTransform");
    Preconditions.nonNull(afterTheFailedFill, "afterTheFailedFill");
  }

  static MacOsLaunchServices defaults() {
    return new MacOsLaunchServices(SeatbeltProfileValidator::verify, new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open,
        Optional.empty(), UnaryOperator.identity());
  }

  MacOsLaunchServices rootedAt(Path root) {
    return new MacOsLaunchServices(profileCheck, directoryAcl, kernelFactory, Optional.of(root), profileTransform, afterTheFailedFill);
  }

  MacOsLaunchServices transformingProfiles(UnaryOperator<String> transform) {
    return new MacOsLaunchServices(profileCheck, directoryAcl, kernelFactory, sessionRoot, transform, afterTheFailedFill);
  }

  MacOsLaunchServices afterTheFailedFill(Consumer<StartedSlot> seam) {
    return new MacOsLaunchServices(profileCheck, directoryAcl, kernelFactory, sessionRoot, profileTransform, seam);
  }
}
