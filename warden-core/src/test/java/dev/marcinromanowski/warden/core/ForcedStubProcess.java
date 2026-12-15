package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.Optional;
import java.util.stream.Stream;

final class ForcedStubProcess extends ProcessDouble {

  private final Optional<RuntimeException> destroyFailure;
  private final boolean aliveUntilKilled;
  private volatile boolean killed;

  ForcedStubProcess(Optional<RuntimeException> destroyFailure) {
    this(destroyFailure, false);
  }

  ForcedStubProcess(Optional<RuntimeException> destroyFailure, boolean aliveUntilKilled) {
    this.destroyFailure = destroyFailure;
    this.aliveUntilKilled = aliveUntilKilled;
  }

  @Override
  public boolean isAlive() {
    return aliveUntilKilled && !killed;
  }

  @Override
  public OutputStream getOutputStream() {
    return OutputStream.nullOutputStream();
  }

  @Override
  public InputStream getInputStream() {
    return InputStream.nullInputStream();
  }

  @Override
  public InputStream getErrorStream() {
    return InputStream.nullInputStream();
  }

  @Override
  public int waitFor() {
    return 0;
  }

  @Override
  public int exitValue() {
    if (isAlive()) {
      throw new IllegalThreadStateException();
    }
    return 0;
  }

  @Override
  public void destroy() {
    return;
  }

  @Override
  public Process destroyForcibly() {
    killed = true;
    destroyFailure.ifPresent(failure -> {
      throw failure;
    });
    return this;
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    return Stream.empty();
  }

  @Override
  public long pid() {
    return 0;
  }
}
