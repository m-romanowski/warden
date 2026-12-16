package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.EmbeddedTerminalControl;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.net.URI;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

final class OsSandboxedProcess implements SandboxedProcess {

  private static final Duration UNBOUNDED = UnboundedWait.FROM;

  private final Process process;
  private final Optional<ManagedEmbeddedTerminal> terminal;
  private final MacOsSessionTeardown teardown;
  private final Optional<URI> resolvedControlPlaneUri;
  private final SessionOutbox outbox;
  private final Supplier<PortListeners> portListeners;
  private final SandboxTimeouts timeouts;

  private OsSandboxedProcess(
      Process process,
      MacOsSessionTeardown teardown,
      Optional<URI> controlPlaneUri,
      SessionOutbox outbox,
      SandboxTimeouts timeouts,
      Supplier<PortListeners> portListeners
  ) {
    this.timeouts = timeouts;
    this.process = process;
    this.terminal = process instanceof MacOsSessionProcess session ? session.embeddedTerminalControl() : Optional.empty();
    this.teardown = Preconditions.nonNull(teardown, "teardown");
    this.resolvedControlPlaneUri = controlPlaneUri;
    this.outbox = outbox;
    this.portListeners = portListeners;
    teardown.guardedBy(this::startTheBindGuard);
  }

  static OsSandboxedProcess inSession(Process process, MacOsSessionTeardown teardown, Optional<URI> controlPlaneUri,
      SessionOutbox outbox, SandboxTimeouts timeouts, Supplier<PortListeners> portListeners) {
    return new OsSandboxedProcess(process, teardown, controlPlaneUri, outbox, timeouts, portListeners);
  }

  private Optional<SandboxControlPlaneBindGuard> startTheBindGuard() {
    return resolvedControlPlaneUri
        .map(URI::getPort)
        .filter(port -> port > 0)
        .map(port -> SandboxControlPlaneBindGuard.start(process, port, teardown::destroyForcibly, outbox.guardSinks(),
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
    SignalGate signals = teardown.signals();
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
    outbox.signalCall(teardown::destroyForcibly);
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
    Thread closer = Thread.currentThread();
    Optional<Throwable> remembered = teardown.rememberedFor(closer);
    if (remembered != null) {
      remembered.ifPresent(LaunchCleanup::throwIfPresent);
      return;
    }
    try {
      outbox.hostCall(teardown::close);
    } finally {
      teardown.delivered(closer);
    }
  }

  void releaseOnce() {
    teardown.close();
  }

  Optional<SandboxControlPlaneBindGuard> controlPlaneBindGuard() {
    return teardown.guard();
  }
}
