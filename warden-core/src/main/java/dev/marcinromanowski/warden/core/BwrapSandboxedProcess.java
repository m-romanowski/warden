package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

final class BwrapSandboxedProcess implements SandboxedProcess {

  private final Process process;
  private final SandboxProxyServer proxy;
  private final Optional<ControlPlaneRelay> controlPlaneRelay;
  private final BwrapSession session;
  private final Optional<URI> resolvedControlPlaneUri;

  BwrapSandboxedProcess(
      Process process,
      SandboxProxyServer proxy,
      Optional<ControlPlaneRelay> controlPlaneRelay,
      BwrapSession session,
      Optional<URI> resolvedControlPlaneUri
  ) {
    this.process = process;
    this.proxy = proxy;
    this.controlPlaneRelay = controlPlaneRelay;
    this.session = session;
    this.resolvedControlPlaneUri = resolvedControlPlaneUri;
  }

  @Override
  public boolean isAlive() {
    return process.isAlive();
  }

  @Override
  public long pid() {
    return process.pid();
  }

  @Override
  public Optional<Integer> exitCode() {
    if (process.isAlive()) {
      return Optional.empty();
    }
    try {
      return Optional.of(process.exitValue());
    } catch (IllegalThreadStateException _) {
      return Optional.empty();
    }
  }

  @Override
  public void destroy() {
    descendants()
        .forEach(ProcessHandle::destroy);
  }

  @Override
  public void destroyForcibly() {
    descendants()
        .forEach(ProcessHandle::destroyForcibly);
    process.destroyForcibly();
  }

  @Override
  public boolean waitFor(Duration timeout) {
    try {
      return process.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS);
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
      return false;
    }
  }

  @Override
  public Optional<URI> controlPlaneUri() {
    return resolvedControlPlaneUri;
  }

  @Override
  public void close() {
    stopProcessIfAlive();
    controlPlaneRelay.ifPresent(ControlPlaneRelay::close);
    proxy.close();
    session.close();
  }

  private void stopProcessIfAlive() {
    if (!process.isAlive()) {
      return;
    }
    destroy();
    if (waitFor(session.timeouts()
        .gracefulShutdown())) {
      return;
    }
    destroyForcibly();
  }

  private List<ProcessHandle> descendants() {
    return process.toHandle()
        .descendants()
        .toList();
  }
}
