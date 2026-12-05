package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;

final class HeldAfterLoadHost implements BwrapLaunchHost {

  static final String LOADED = "loaded ";

  private static final Duration UNTIL_KILLED = Duration.ofSeconds(120);

  private final BwrapLaunchHost kernel = new KernelBwrapLaunchHost();
  private volatile String sessionId;

  @Override
  public void refuseWhereForbidden() {
    kernel.refuseWhereForbidden();
  }

  @Override
  public void requireInstalled() {
    kernel.requireInstalled();
  }

  @Override
  public BwrapSession open(String sessionId, Consumer<String> diagnostics, SandboxTimeouts timeouts, Path sudo) {
    this.sessionId = sessionId;
    return kernel.open(sessionId, diagnostics, timeouts, sudo);
  }

  @Override
  public void loadPolicy(SandboxLaunchRequest request, AppArmorSessionProfileNames names, BwrapSessionPaths sessionPaths,
      Set<Path> namespaceMountPoints, Path sudo) {
    kernel.loadPolicy(request, names, sessionPaths, namespaceMountPoints, sudo);
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> argv) {
    System.out.println(LOADED + sessionId);
    System.out.flush();
    SandboxedPayloadRows.pause(UNTIL_KILLED);
    throw new IllegalStateException("the held start was never killed");
  }

  @Override
  public SessionEnd captureInit(Process outer, AppArmorSessionProfileNames names, CloseDiagnostics diagnostics, SandboxTimeouts timeouts) {
    return kernel.captureInit(outer, names, diagnostics, timeouts);
  }

  @Override
  public ProcessView processView() {
    return kernel.processView();
  }
}
