package dev.marcinromanowski.warden.core;

import java.util.OptionalInt;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Stream;

final class MacOsSessionExit implements BackendExit {

  private final MacOsSessionProcess session;
  private final MacOsSessionControl control;
  private final BackendExit backend;
  private final ProcessHandle payload;

  MacOsSessionExit(MacOsSessionProcess session, MacOsSessionControl control, BackendExit backend, ProcessHandle payload) {
    this.session = session;
    this.control = control;
    this.backend = backend;
    this.payload = payload;
  }

  @Override
  public long pid() {
    return session.pid();
  }

  @Override
  public boolean ended() {
    if (control == null || control.embedded()) {
      return backend.ended();
    }
    CompletableFuture<Integer> exit = control.exit();
    return exit.isCompletedExceptionally() ? !payload.isAlive() : exit.isDone();
  }

  @Override
  public void signal(BackendSignal signal) {
    if (control == null) {
      backend.signal(signal);
    } else if (signal == BackendSignal.KILL) {
      payload.destroyForcibly();
    } else {
      payload.destroy();
    }
  }

  @Override
  public OptionalInt exitStatus() {
    if (control == null || control.embedded()) {
      return backend.exitStatus();
    }
    CompletableFuture<Integer> exit = control.exit();
    Integer status = exit.isCompletedExceptionally() ? null : exit.getNow(null);
    return status == null ? OptionalInt.empty() : OptionalInt.of(status);
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    return session.payloadDescendants()
        .stream();
  }
}
