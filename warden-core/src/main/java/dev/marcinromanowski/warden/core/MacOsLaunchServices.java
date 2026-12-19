package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.util.Optional;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.IntUnaryOperator;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;

record MacOsLaunchServices(
    SeatbeltProfileCheck profileCheck,
    DirectoryAcl directoryAcl,
    Supplier<MacOsProcessAccess> kernelFactory,
    Optional<Path> sessionRoot,
    UnaryOperator<String> profileTransform,
    Consumer<StartedSlot> afterTheFailedFill,
    UnaryOperator<MacOsPayloadEnd> payloadEnds,
    BiFunction<SandboxTimeouts, SessionOutbox, MacOsPortKeeper> portKeepers,
    Runnable afterPortKeeperSpawn,
    MacOsSessionRegistry registry,
    Consumer<MacOsSessionRootStep> rootSteps,
    IntUnaryOperator proxyPortForAttempt,
    LongSupplier reclaimClock,
    OutboxSeams outboxSeams
) {

  MacOsLaunchServices(SeatbeltProfileCheck profileCheck, DirectoryAcl directoryAcl, Supplier<MacOsProcessAccess> kernelFactory,
      Optional<Path> sessionRoot, UnaryOperator<String> profileTransform) {
    this(profileCheck, directoryAcl, kernelFactory, sessionRoot, profileTransform, _ -> {}, UnaryOperator.identity(),
        MacOsPortKeeper::onThisHost, () -> {}, MacOsSessionRegistry.ofThisLoader(), _ -> {}, _ -> 0,
        System::nanoTime, OutboxSeams.SYSTEM);
  }

  MacOsLaunchServices {
    Preconditions.nonNull(profileCheck, "profileCheck");
    Preconditions.nonNull(directoryAcl, "directoryAcl");
    Preconditions.nonNull(kernelFactory, "kernelFactory");
    Preconditions.nonNull(sessionRoot, "sessionRoot");
    Preconditions.nonNull(profileTransform, "profileTransform");
    Preconditions.nonNull(afterTheFailedFill, "afterTheFailedFill");
    Preconditions.nonNull(payloadEnds, "payloadEnds");
    Preconditions.nonNull(portKeepers, "portKeepers");
    Preconditions.nonNull(afterPortKeeperSpawn, "afterPortKeeperSpawn");
    Preconditions.nonNull(registry, "registry");
    Preconditions.nonNull(rootSteps, "rootSteps");
    Preconditions.nonNull(proxyPortForAttempt, "proxyPortForAttempt");
    Preconditions.nonNull(reclaimClock, "reclaimClock");
    Preconditions.nonNull(outboxSeams, "outboxSeams");
  }

  static MacOsLaunchServices defaults() {
    return new MacOsLaunchServices(SeatbeltProfileValidator::verify, new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open,
        Optional.empty(), UnaryOperator.identity());
  }

  MacOsLaunchServices rootedAt(Path root) {
    return new MacOsLaunchServices(profileCheck, directoryAcl, kernelFactory, Optional.of(root), profileTransform, afterTheFailedFill,
        payloadEnds, portKeepers, afterPortKeeperSpawn, registry, rootSteps, proxyPortForAttempt, reclaimClock, outboxSeams);
  }

  MacOsLaunchServices transformingProfiles(UnaryOperator<String> transform) {
    return new MacOsLaunchServices(profileCheck, directoryAcl, kernelFactory, sessionRoot, transform, afterTheFailedFill,
        payloadEnds, portKeepers, afterPortKeeperSpawn, registry, rootSteps, proxyPortForAttempt, reclaimClock, outboxSeams);
  }

  MacOsLaunchServices afterTheFailedFill(Consumer<StartedSlot> seam) {
    return new MacOsLaunchServices(profileCheck, directoryAcl, kernelFactory, sessionRoot, profileTransform, seam, payloadEnds,
        portKeepers, afterPortKeeperSpawn, registry, rootSteps, proxyPortForAttempt, reclaimClock, outboxSeams);
  }

  MacOsLaunchServices payloadEnds(UnaryOperator<MacOsPayloadEnd> seam) {
    return new MacOsLaunchServices(profileCheck, directoryAcl, kernelFactory, sessionRoot, profileTransform, afterTheFailedFill, seam,
        portKeepers, afterPortKeeperSpawn, registry, rootSteps, proxyPortForAttempt, reclaimClock, outboxSeams);
  }

  MacOsLaunchServices afterPortKeeperSpawn(Runnable seam) {
    return new MacOsLaunchServices(profileCheck, directoryAcl, kernelFactory, sessionRoot, profileTransform, afterTheFailedFill,
        payloadEnds, portKeepers, seam, registry, rootSteps, proxyPortForAttempt, reclaimClock, outboxSeams);
  }

  MacOsLaunchServices portKeepers(BiFunction<SandboxTimeouts, SessionOutbox, MacOsPortKeeper> factory) {
    return new MacOsLaunchServices(profileCheck, directoryAcl, kernelFactory, sessionRoot, profileTransform, afterTheFailedFill,
        payloadEnds, factory, afterPortKeeperSpawn, registry, rootSteps, proxyPortForAttempt, reclaimClock, outboxSeams);
  }

  MacOsLaunchServices registry(MacOsSessionRegistry shutdownRegistry) {
    return new MacOsLaunchServices(profileCheck, directoryAcl, kernelFactory, sessionRoot, profileTransform, afterTheFailedFill,
        payloadEnds, portKeepers, afterPortKeeperSpawn, shutdownRegistry, rootSteps, proxyPortForAttempt, reclaimClock, outboxSeams);
  }

  MacOsLaunchServices rootSteps(Consumer<MacOsSessionRootStep> seam) {
    return new MacOsLaunchServices(profileCheck, directoryAcl, kernelFactory, sessionRoot, profileTransform, afterTheFailedFill,
        payloadEnds, portKeepers, afterPortKeeperSpawn, registry, seam, proxyPortForAttempt, reclaimClock, outboxSeams);
  }

  MacOsLaunchServices proxyPortForAttempt(IntUnaryOperator seam) {
    return new MacOsLaunchServices(profileCheck, directoryAcl, kernelFactory, sessionRoot, profileTransform, afterTheFailedFill,
        payloadEnds, portKeepers, afterPortKeeperSpawn, registry, rootSteps, seam, reclaimClock, outboxSeams);
  }

  MacOsLaunchServices reclaimClock(LongSupplier seam) {
    return new MacOsLaunchServices(profileCheck, directoryAcl, kernelFactory, sessionRoot, profileTransform, afterTheFailedFill,
        payloadEnds, portKeepers, afterPortKeeperSpawn, registry, rootSteps, proxyPortForAttempt, seam, outboxSeams);
  }

  MacOsLaunchServices outboxSeams(OutboxSeams seams) {
    return new MacOsLaunchServices(profileCheck, directoryAcl, kernelFactory, sessionRoot, profileTransform, afterTheFailedFill,
        payloadEnds, portKeepers, afterPortKeeperSpawn, registry, rootSteps, proxyPortForAttempt, reclaimClock, seams);
  }
}
