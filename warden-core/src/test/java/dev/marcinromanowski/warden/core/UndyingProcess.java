package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

final class UndyingProcess extends ProcessDouble {

  private final RuntimeException killFailure;

  UndyingProcess(RuntimeException killFailure) {
    this.killFailure = killFailure;
  }

  @Override
  public boolean isAlive() {
    return true;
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
    throw killFailure;
  }

  @Override
  public boolean waitFor(long timeout, TimeUnit unit) {
    return false;
  }

  @Override
  public int exitValue() {
    throw new IllegalThreadStateException();
  }

  @Override
  public void destroy() {
  }

  @Override
  public Process destroyForcibly() {
    throw killFailure;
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
