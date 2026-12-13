package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;

interface BwrapLaunchHost {

  void refuseWhereForbidden();

  void requireInstalled();

  BwrapSession open(String sessionId, Consumer<String> diagnostics, SandboxTimeouts timeouts, Path sudo);

  void loadPolicy(
      SandboxLaunchRequest request,
      AppArmorSessionProfileNames names,
      BwrapSessionPaths sessionPaths,
      Set<Path> namespaceMountPoints,
      Path sudo
  );

  Process start(SandboxLaunchRequest request, List<String> argv);

  SessionEnd captureInit(Process outer, AppArmorSessionProfileNames names, CloseDiagnostics diagnostics, SandboxTimeouts timeouts);

  ProcessView processView();

  default LaunchGate gate(Path toolsDirectory) {
    return FifoLaunchGate.createIn(toolsDirectory);
  }

  default PidfdBinding backendPidfds() {
    return FfmPidfdBinding.link();
  }

  default InitPidfds initPidfds() {
    return LinuxSessionEnds.onThisJvm();
  }

  default PayloadLoader payloadLoader(Path bwrapExecutable) {
    return PayloadLoader.forThisMachine()
        .requiredToMatch(bwrapExecutable);
  }
}
