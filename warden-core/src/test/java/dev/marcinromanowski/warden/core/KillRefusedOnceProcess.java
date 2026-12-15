package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

final class KillRefusedOnceProcess extends ProcessDouble {

  private final RuntimeException refusal;
  private final Runnable onTheRefusedKill;
  private final AtomicInteger kills = new AtomicInteger();

  KillRefusedOnceProcess(RuntimeException refusal, Runnable onTheRefusedKill) {
    this.refusal = refusal;
    this.onTheRefusedKill = onTheRefusedKill;
  }

  @Override
  public boolean isAlive() {
    return kills.get() < 2;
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
  }

  @Override
  public Process destroyForcibly() {
    if (kills.incrementAndGet() == 1) {
      onTheRefusedKill.run();
      throw refusal;
    }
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
