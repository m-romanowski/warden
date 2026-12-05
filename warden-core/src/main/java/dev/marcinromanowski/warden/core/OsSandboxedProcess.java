package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Supplier;

final class OsSandboxedProcess implements SandboxedProcess {

  private static final Duration UNBOUNDED = UnboundedWait.FROM;

  private final Process process;
  private final SandboxProxyServer proxy;
  private final Path profilePath;
  private final Optional<URI> resolvedControlPlaneUri;
  private final Consumer<String> diagnostics;
  private final Supplier<PortListeners> portListeners;
  private final SandboxTimeouts timeouts;
  private final ProxyReservation reservation;
  private final ReleaseOnce release = new ReleaseOnce();
  private final SignalGate signals = new SignalGate();
  private volatile Optional<SandboxControlPlaneBindGuard> controlPlaneBindGuard;

  OsSandboxedProcess(
      Process process,
      ReservedProxy proxy,
      Path profilePath,
      Optional<URI> controlPlaneUri,
      Consumer<String> diagnostics,
      SandboxTimeouts timeouts,
      Supplier<PortListeners> portListeners
  ) {
    this.timeouts = timeouts;
    this.reservation = proxy.reservation();
    this.process = process;
    this.proxy = proxy.server();
    this.profilePath = profilePath;
    this.resolvedControlPlaneUri = controlPlaneUri;
    this.diagnostics = diagnostics;
    this.portListeners = portListeners;
    this.controlPlaneBindGuard = startTheBindGuard();
  }

  private Optional<SandboxControlPlaneBindGuard> startTheBindGuard() {
    return resolvedControlPlaneUri
        .map(URI::getPort)
        .filter(port -> port > 0)
        .map(port -> SandboxControlPlaneBindGuard.start(process, port, this::destroyForcibly, diagnostics, portListeners.get(),
            timeouts));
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
    ProcessTree.askToStop(process, signals);
  }

  @Override
  public void destroyForcibly() {
    signals.killing();
    ProcessTree.destroyTreeForcibly(process);
  }

  @Override
  public boolean waitFor(Duration timeout) {
    try {
      if (timeout.compareTo(UNBOUNDED) >= 0) {
        process.waitFor();
        return true;
      }
      return process.waitFor(timeout.toNanos(), TimeUnit.NANOSECONDS);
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
    release.run(this::release);
  }

  Optional<SandboxControlPlaneBindGuard> controlPlaneBindGuard() {
    return controlPlaneBindGuard;
  }

  private void release() {
    try {
      LaunchCleanup.runEach(
          () -> controlPlaneBindGuard.ifPresent(SandboxControlPlaneBindGuard::close),
          this::stopProcessIfAlive
      );
    } catch (RuntimeException | Error stopFailure) {
      LaunchCleanup.releaseOnto(stopFailure, () -> controlPlaneBindGuard = startTheBindGuard(), this::deleteProfile);
      throw stopFailure;
    }
    LaunchCleanup.runEach(
        () -> releaseHolds(proxy, reservation),
        this::deleteProfile
    );
  }

  static void releaseHolds(SandboxProxyServer proxy, ProxyReservation reservation) {
    proxy.close();
    reservation.close();
  }

  private void stopProcessIfAlive() {
    if (process.isAlive()) {
      ProcessTree.stop(process, timeouts.gracefulShutdown(), signals);
    }
  }

  private void deleteProfile() {
    if (profilePath == null) {
      return;
    }
    SeatbeltProfileFile.remove(profilePath);
  }
}
