package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.Optional;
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
      SeatbeltProfileCheck profileCheck, MacOsProcessStarter processStarter, DirectoryAcl directoryAcl) {
    return of(diagnostics, sessionRoot, profileTransform, profileCheck, processStarter, directoryAcl, MacOsNativeProcessAccess::open);
  }

  static OsSandboxedProcessLauncher of(Consumer<String> diagnostics, Path sessionRoot, UnaryOperator<String> profileTransform,
      SeatbeltProfileCheck profileCheck, MacOsProcessStarter processStarter, DirectoryAcl directoryAcl,
      Supplier<MacOsProcessAccess> kernelFactory) {
    return OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), diagnostics, SeatbeltServiceGrants.DECIDED,
        new UsersTemporaryDirectoryHost(new KernelSeatbeltLaunchHost(processStarter)), TestHostTools.TRUSTED_FACTS,
        ProxyLaunchSettings.ofThisMachine(), new MacOsLaunchServices(profileCheck, directoryAcl, kernelFactory, Optional.of(sessionRoot),
            profileTransform));
  }
}
