package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;

final class KernelBwrapLaunchHost implements BwrapLaunchHost {

  @Override
  public void refuseWhereForbidden() {
    ProcessStartPolicy.refuseWhereForbidden(BwrapSandboxedProcessLauncher.class, BwrapSandboxedProcessLauncher.BWRAP_TOOL_NAME);
  }

  @Override
  public void requireInstalled() {
    AppArmorSessionPolicy.requireInstalled();
  }

  @Override
  public BwrapSession open(String sessionId, Consumer<String> diagnostics, SandboxTimeouts timeouts, Path sudo) {
    return BwrapSessionStore.open(sessionId, diagnostics, timeouts, sudo);
  }

  @Override
  public void loadPolicy(
      SandboxLaunchRequest request,
      AppArmorSessionProfileNames names,
      BwrapSessionPaths sessionPaths,
      Set<Path> namespaceMountPoints,
      Path sudo
  ) {
    AppArmorSessionPolicy.load(
        request.filesystemRules(),
        names,
        sessionPaths,
        request.timeouts(),
        namespaceMountPoints,
        sudo
    );
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> argv) {
    return SessionProcessStarter.shared()
        .start(() -> BwrapSandboxedProcessLauncher.startProcess(request, argv),
            outer -> BwrapSandboxedProcessLauncher.exitAfterTheStart(outer, this::backendPidfds));
  }

  @Override
  public SessionEnd captureInit(Process outer, AppArmorSessionProfileNames names, CloseDiagnostics diagnostics, SandboxTimeouts timeouts) {
    return NamespaceInitCapture.onThisHost(initPidfds(), timeouts)
        .capture(outer, names, diagnostics);
  }

  @Override
  public ProcessView processView() {
    return ProcFsView.onThisHost();
  }
}
