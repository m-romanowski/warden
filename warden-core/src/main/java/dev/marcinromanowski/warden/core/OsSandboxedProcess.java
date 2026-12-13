package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.EmbeddedTerminalControl;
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
  private final Optional<ManagedEmbeddedTerminal> terminal;
  private final SandboxProxyServer proxy;
  private final Path profilePath;
  private final Optional<SessionSocketDirectory> socketDirectory;
  private final Optional<URI> resolvedControlPlaneUri;
  private final SessionOutbox outbox;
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
    this(process, proxy, new SeatbeltSessionFiles(profilePath, Optional.empty()), controlPlaneUri,
        SessionOutbox.handedOver(diagnostics, timeouts), timeouts, portListeners);
  }

  private OsSandboxedProcess(
      Process process,
      ReservedProxy proxy,
      SeatbeltSessionFiles files,
      Optional<URI> controlPlaneUri,
      SessionOutbox outbox,
      SandboxTimeouts timeouts,
      Supplier<PortListeners> portListeners
  ) {
    this.timeouts = timeouts;
    this.reservation = proxy.reservation();
    this.process = process;
    this.terminal = process instanceof MacOsSessionProcess session ? session.embeddedTerminalControl() : Optional.empty();
    this.proxy = proxy.server();
    this.profilePath = files.profile();
    this.socketDirectory = Preconditions.nonNull(files.socketDirectory(), "socketDirectory");
    this.resolvedControlPlaneUri = controlPlaneUri;
    this.outbox = outbox;
    this.portListeners = portListeners;
    this.controlPlaneBindGuard = startTheBindGuard();
  }

  static OsSandboxedProcess inSession(Process process, ReservedProxy proxy, SeatbeltSessionFiles files, Optional<URI> controlPlaneUri,
      SessionOutbox outbox, SandboxTimeouts timeouts, Supplier<PortListeners> portListeners) {
    return new OsSandboxedProcess(process, proxy, files, controlPlaneUri, outbox, timeouts, portListeners);
  }

  private Optional<SandboxControlPlaneBindGuard> startTheBindGuard() {
    return resolvedControlPlaneUri
        .map(URI::getPort)
        .filter(port -> port > 0)
        .map(port -> SandboxControlPlaneBindGuard.start(process, port, this::forceTheTree, outbox.guardSinks(),
            portListeners.get(), timeouts));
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
    outbox.signalCall(this::askTheTreeToStop);
  }

  private void askTheTreeToStop() {
    if (process instanceof MacOsSessionProcess session) {
      signals.term(() -> LaunchCleanup.runEach(
          () -> LaunchCleanup.runEach(session.payloadDescendants()
              .stream()
              .map(handle -> (Runnable) handle::destroy)
              .toArray(Runnable[]::new)),
          process::destroy));
      return;
    }
    ProcessTree.askToStop(process, signals);
  }

  @Override
  public void destroyForcibly() {
    outbox.signalCall(this::forceTheTree);
  }

  void forceTheTree() {
    signals.killing();
    if (process instanceof MacOsSessionProcess session) {
      LaunchCleanup.runEach(
          () -> session.signalGroup("-KILL"),
          () -> LaunchCleanup.runEach(session.payloadDescendants()
              .stream()
              .map(handle -> (Runnable) handle::destroyForcibly)
              .toArray(Runnable[]::new)),
          process::destroyForcibly,
          () -> socketDirectory.ifPresent(SessionSocketDirectory::forceOwnedProcesses));
      return;
    }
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
  public Optional<EmbeddedTerminalControl> embeddedTerminalControl() {
    return terminal.map(control -> control);
  }

  @Override
  public void close() {
    outbox.hostCall(this::releaseOnce);
  }

  void releaseOnce() {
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
      LaunchCleanup.releaseOnto(stopFailure, () -> controlPlaneBindGuard = startTheBindGuard(), this::deleteProfile,
          () -> socketDirectory.ifPresent(SessionSocketDirectory::close));
      throw stopFailure;
    }
    boolean[] proxyStopped = {false};
    LaunchCleanup.runEach(
        () -> {
          proxy.close();
          proxyStopped[0] = true;
        },
        this::deleteProfile,
        () -> socketDirectory.ifPresent(SessionSocketDirectory::close),
        () -> closeWhenStopped(proxyStopped[0]),
        outbox::torndown
    );
  }

  private void closeWhenStopped(boolean proxyStopped) {
    if (proxyStopped) {
      reservation.close();
    }
  }

  private void stopProcessIfAlive() {
    if (process instanceof MacOsSessionProcess) {
      LaunchCleanup.runEach(
          () -> terminal.ifPresent(ManagedEmbeddedTerminal::beforeClose),
          () -> {
            signals.killing();
            SessionProcessTermination.stop(process, timeouts.gracefulShutdown());
          });
      return;
    }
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
