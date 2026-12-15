package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.stream.Stream;

final class LingeringProcess extends ProcessDouble {

  private final long endsAt;

  private LingeringProcess(long endsAt) {
    this.endsAt = endsAt;
  }

  static LingeringProcess endingAt(long endsAt) {
    return new LingeringProcess(endsAt);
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
    return 0;
  }

  @Override
  public void destroy() {
  }

  @Override
  public boolean isAlive() {
    return endsAt == Long.MAX_VALUE || System.nanoTime() - endsAt < 0;
  }

  @Override
  public long pid() {
    return 4444;
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    return Stream.of();
  }
}
