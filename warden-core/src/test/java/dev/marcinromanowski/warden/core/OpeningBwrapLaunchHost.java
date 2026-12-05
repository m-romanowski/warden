package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Supplier;

final class OpeningBwrapLaunchHost implements BwrapLaunchHost {

  private final Supplier<BwrapSession> opening;

  OpeningBwrapLaunchHost(Supplier<BwrapSession> opening) {
    this.opening = opening;
  }

  @Override
  public void refuseWhereForbidden() {
  }

  @Override
  public void requireInstalled() {
  }

  @Override
  public PayloadLoader payloadLoader(Path bwrapExecutable) {
    return PayloadLoader.forArch("aarch64");
  }

  @Override
  public BwrapSession open(String sessionId, Consumer<String> diagnostics, SandboxTimeouts timeouts, Path sudo) {
    return opening.get();
  }

  @Override
  public void loadPolicy(SandboxLaunchRequest request, AppArmorSessionProfileNames names, BwrapSessionPaths sessionPaths,
      Set<Path> namespaceMountPoints, Path sudo) {
    throw new IllegalStateException("no policy is loaded here");
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> argv) {
    throw new IllegalStateException("nothing is started here");
  }

  @Override
  public SessionEnd captureInit(Process outer, AppArmorSessionProfileNames names, CloseDiagnostics diagnostics,
      SandboxTimeouts timeouts) {
    throw new IllegalStateException("nothing is captured here");
  }

  @Override
  public ProcessView processView() {
    throw new IllegalStateException("nothing is viewed here");
  }
}
