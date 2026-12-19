package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

final class ScriptedKillsProcess extends ProcessDouble {

  private final int killsToEnd;
  private final Runnable onTheTerm;
  private final Runnable onTheFirstKill;
  private final AtomicInteger kills = new AtomicInteger();
  private final AtomicBoolean ended = new AtomicBoolean();

  ScriptedKillsProcess(int killsToEnd, Runnable onTheTerm, Runnable onTheFirstKill) {
    this.killsToEnd = killsToEnd;
    this.onTheTerm = onTheTerm;
    this.onTheFirstKill = onTheFirstKill;
  }

  void end() {
    ended.set(true);
  }

  @Override
  public boolean isAlive() {
    return !ended.get() && kills.get() < killsToEnd;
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
    onTheTerm.run();
  }

  @Override
  public Process destroyForcibly() {
    if (kills.incrementAndGet() == 1) {
      onTheFirstKill.run();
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
