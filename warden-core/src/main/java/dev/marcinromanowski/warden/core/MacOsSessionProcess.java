package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

final class MacOsSessionProcess extends Process {
  private final Process delegate;
  private final MacOsSessionControl control;
  private final ProcessHandle payload;
  private final MacOsPayloadDescendants observedDescendants;
  private final BackendExit backend;
  private final BackendExit session;
  private boolean groupEnded;
  private final Function<String, Boolean> groupSignal;

  MacOsSessionProcess(Process delegate, Function<String, Boolean> groupSignal) {
    this(delegate, groupSignal, BackendExit.of(delegate));
  }

  MacOsSessionProcess(Process delegate, Function<String, Boolean> groupSignal, BackendExit backend) {
    this.delegate = delegate;
    this.control = null;
    this.payload = delegate.toHandle();
    this.observedDescendants = null;
    this.groupSignal = groupSignal;
    this.backend = backend;
    this.session = new MacOsSessionExit(this, control, backend, payload);
  }

  MacOsSessionProcess(Process delegate, MacOsSessionControl control) {
    this(delegate, control, exitReadOf(delegate));
  }

  MacOsSessionProcess(Process delegate, MacOsSessionControl control, BackendExit backend) {
    this.delegate = delegate;
    this.control = control;
    this.backend = backend;
    ProcessHandle started = delegate.toHandle();
    this.payload = started.pid() == control.pid() ? started : PidResolution.handleOf(control.pid())
        .orElse(started);
    this.session = new MacOsSessionExit(this, control, backend, payload);
    this.groupSignal = control::signal;
    this.observedDescendants = new MacOsPayloadDescendants(payload, control::isHelper, this::backendRunning);
    observedDescendants.watch();
  }

  static BackendExit exitReadOf(Process started) {
    if (started instanceof TerminalBackendProcess) {
      return ProcInfoBackendExit.at(started.pid(), MacOsNativeProcessAccess.open());
    }
    return BackendExit.of(started);
  }

  BackendExit exitRead() {
    return session;
  }

  private boolean backendRunning() {
    return !session.ended();
  }

  java.util.List<ProcessHandle> payloadDescendants() {
    if (observedDescendants != null) {
      observedDescendants.refresh();
      return observedDescendants.snapshot();
    }
    return payload.descendants()
        .filter(handle -> control == null || !control.isHelper(handle))
        .toList();
  }

  java.util.List<ProcessHandle> payloadDescendantsForTermination(Duration maximumWait) {
    if (observedDescendants == null) {
      return payloadDescendants();
    }
    observedDescendants.refreshForTermination(maximumWait);
    return observedDescendants.snapshot();
  }

  @Override
  public java.util.stream.Stream<ProcessHandle> descendants() {
    return payloadDescendants()
        .stream();
  }

  @Override
  public java.util.stream.Stream<ProcessHandle> children() {
    return payload.children()
        .filter(handle -> control == null || !control.isHelper(handle));
  }

  java.util.Optional<ManagedEmbeddedTerminal> embeddedTerminalControl() {
    if (control == null || !control.embedded()) {
      return java.util.Optional.empty();
    }
    return java.util.Optional.of(new ManagedEmbeddedTerminal(control::terminalState, control::resumeTerminal, this::backendRunning));
  }

  void resumeEmbeddedBeforeTermination() {
    if (control != null && control.embedded()
        && control.terminalState() == dev.marcinromanowski.warden.api.EmbeddedTerminalState.STOPPED) {
      control.resumeTerminal();
    }
  }

  void finish() {
    if (control != null) {
      ResourceCleanup.runAll(control::finish, observedDescendants::close);
    }
  }

  synchronized boolean signalGroup(String signal) {
    if (groupEnded || (control == null && backend.ended())) {
      return false;
    }
    boolean exists = groupSignal.apply(signal);
    if (!exists && backend.ended()) {
      groupEnded = true;
    }
    return exists;
  }

  @Override
  public OutputStream getOutputStream() {
    return delegate.getOutputStream();
  }

  @Override
  public InputStream getInputStream() {
    return delegate.getInputStream();
  }

  @Override
  public InputStream getErrorStream() {
    return delegate.getErrorStream();
  }

  @Override
  public int waitFor() throws InterruptedException {
    if (control == null) {
      return delegate.waitFor();
    }
    if (control.embedded()) {
      int status = delegate.waitFor();
      control.awaitTerminalCleanup(10, TimeUnit.SECONDS);
      return status;
    }
    try {
      return control.exit()
          .get();
    } catch (java.util.concurrent.ExecutionException failure) {
      throw new IllegalStateException("macOS payload exit cannot be observed", failure.getCause());
    }
  }

  @Override
  public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
    if (control == null) {
      return delegate.waitFor(timeout, unit);
    }
    long started = System.nanoTime();
    long budget = unit.toNanos(timeout);
    if (control.embedded()) {
      return delegate.waitFor(timeout, unit) && control.awaitTerminalCleanup(
          Math.max(0, budget - (System.nanoTime() - started)), TimeUnit.NANOSECONDS);
    }
    try {
      control.exit()
          .get(timeout, unit);
      return true;
    } catch (java.util.concurrent.TimeoutException _) {
      return false;
    } catch (java.util.concurrent.ExecutionException failure) {
      try {
        payload.onExit()
            .get(Math.max(0, budget - (System.nanoTime() - started)), TimeUnit.NANOSECONDS);
        return true;
      } catch (java.util.concurrent.TimeoutException _) {
        return !payload.isAlive();
      } catch (java.util.concurrent.ExecutionException unavailable) {
        return !payload.isAlive();
      }
    }
  }

  @Override
  public int exitValue() {
    if (control == null || control.embedded()) {
      return delegate.exitValue();
    }
    Integer status;
    try {
      status = control.exit()
          .getNow(null);
    } catch (java.util.concurrent.CompletionException failure) {
      throw new IllegalThreadStateException("macOS payload exit status is unavailable after monitor failure");
    }
    if (status == null) {
      throw new IllegalThreadStateException("macOS payload has not exited");
    }
    return status;
  }

  @Override
  public boolean isAlive() {
    if (control == null || control.embedded()) {
      return delegate.isAlive();
    }
    return control.exit()
        .isCompletedExceptionally() ? payload.isAlive() : !control.exit()
        .isDone();
  }

  @Override
  public void destroy() {
    if (control == null) {
      delegate.destroy();
    } else {
      payload.destroy();
    }
  }

  @Override
  public Process destroyForcibly() {
    if (control == null) {
      delegate.destroyForcibly();
    } else {
      payload.destroyForcibly();
    }
    return this;
  }

  @Override
  public long pid() {
    return control == null ? delegate.pid() : control.pid();
  }

  @Override
  public ProcessHandle toHandle() {
    return payload;
  }
}
