package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.List;
import java.util.stream.Stream;

final class EndsOnItsTermProcess extends ProcessDouble {

  private final List<ProcessHandle> descendants;
  private volatile boolean termed;

  EndsOnItsTermProcess(List<ProcessHandle> descendants) {
    this.descendants = List.copyOf(descendants);
  }

  @Override
  public boolean isAlive() {
    return !termed;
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
    if (!termed) {
      throw new IllegalThreadStateException();
    }
    return 0;
  }

  @Override
  public void destroy() {
    termed = true;
  }

  @Override
  public Process destroyForcibly() {
    termed = true;
    return this;
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    return descendants.stream();
  }

  @Override
  public long pid() {
    return 0;
  }
}
