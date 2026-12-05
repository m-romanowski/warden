package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

final class PolicyLoadTimingHost implements BwrapLaunchHost {

  private final BwrapLaunchHost kernel = new KernelBwrapLaunchHost();
  private final List<Duration> loads = new CopyOnWriteArrayList<>();

  List<Duration> loads() {
    return List.copyOf(loads);
  }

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
    return kernel.open(sessionId, diagnostics, timeouts, sudo);
  }

  @Override
  public void loadPolicy(
      SandboxLaunchRequest request,
      AppArmorSessionProfileNames names,
      BwrapSessionPaths sessionPaths,
      Set<Path> namespaceMountPoints,
      Path sudo
  ) {
    long start = System.nanoTime();
    try {
      kernel.loadPolicy(request, names, sessionPaths, namespaceMountPoints, sudo);
    } finally {
      loads.add(Duration.ofNanos(System.nanoTime() - start));
    }
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> argv) {
    return kernel.start(request, argv);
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
