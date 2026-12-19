package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.util.Optional;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;

final class MacOsLaunchers {

  private MacOsLaunchers() {
  }

  static OsSandboxedProcessLauncher of(Consumer<String> diagnostics, Path sessionRoot, UnaryOperator<String> profileTransform) {
    return of(diagnostics, sessionRoot, profileTransform, SeatbeltProfileValidator::verify, OsSandboxedProcessLauncher::startProcess,
        new MacOsDirectoryAcl());
  }

  static OsSandboxedProcessLauncher of(Consumer<String> diagnostics, Path sessionRoot, UnaryOperator<String> profileTransform,
      BiFunction<SandboxTimeouts, SessionOutbox, MacOsPortKeeper> portKeepers) {
    return throughServices(diagnostics, OsSandboxedProcessLauncher::startProcess, new MacOsLaunchServices(
        SeatbeltProfileValidator::verify, new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open, Optional.of(sessionRoot),
        profileTransform)
        .portKeepers(portKeepers));
  }

  static OsSandboxedProcessLauncher of(Consumer<String> diagnostics, Path sessionRoot, UnaryOperator<String> profileTransform,
      SeatbeltProfileCheck profileCheck, MacOsProcessStarter processStarter, DirectoryAcl directoryAcl) {
    return of(diagnostics, sessionRoot, profileTransform, profileCheck, processStarter, directoryAcl, MacOsNativeProcessAccess::open);
  }

  static OsSandboxedProcessLauncher of(Consumer<String> diagnostics, Path sessionRoot, UnaryOperator<String> profileTransform,
      SeatbeltProfileCheck profileCheck, MacOsProcessStarter processStarter, DirectoryAcl directoryAcl,
      Supplier<MacOsProcessAccess> kernelFactory) {
    return throughServices(diagnostics, processStarter, new MacOsLaunchServices(profileCheck, directoryAcl, kernelFactory,
        Optional.of(sessionRoot), profileTransform)
        .portKeepers(TestPortKeepers::scripted));
  }

  static OsSandboxedProcessLauncher withPayloadEnds(Consumer<String> diagnostics, Path sessionRoot,
      UnaryOperator<MacOsPayloadEnd> payloadEnds) {
    return withPayloadEnds(diagnostics, sessionRoot, payloadEnds, TestPortKeepers::scripted);
  }

  static OsSandboxedProcessLauncher withPayloadEnds(Consumer<String> diagnostics, Path sessionRoot,
      UnaryOperator<MacOsPayloadEnd> payloadEnds, BiFunction<SandboxTimeouts, SessionOutbox, MacOsPortKeeper> portKeepers) {
    return throughServices(diagnostics, OsSandboxedProcessLauncher::startProcess, new MacOsLaunchServices(SeatbeltProfileValidator::verify,
        new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open, Optional.of(sessionRoot), UnaryOperator.identity())
        .portKeepers(portKeepers)
        .payloadEnds(payloadEnds));
  }

  static OsSandboxedProcessLauncher throughServices(Consumer<String> diagnostics, MacOsProcessStarter processStarter,
      MacOsLaunchServices services) {
    return OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), diagnostics, SeatbeltServiceGrants.DECIDED,
        new UsersTemporaryDirectoryHost(new KernelSeatbeltLaunchHost(processStarter)), TestHostTools.TRUSTED_FACTS,
        ProxyLaunchSettings.ofThisMachine(), services);
  }
}
