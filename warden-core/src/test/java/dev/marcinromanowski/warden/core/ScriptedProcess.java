package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;
import java.util.stream.Stream;

final class ScriptedProcess extends ProcessDouble {

  final AtomicInteger terminated = new AtomicInteger();
  final AtomicInteger killed = new AtomicInteger();
  final AtomicInteger walks = new AtomicInteger();
  private final Supplier<Stream<ProcessHandle>> descendants;
  private final BooleanSupplier aliveUntilKilled;
  private final Runnable onKill;
  private volatile BooleanSupplier handleReads = this::isAlive;

  ScriptedProcess(boolean aliveAtFirst, Supplier<Stream<ProcessHandle>> descendants) {
    this(() -> aliveAtFirst, descendants);
  }

  ScriptedProcess(BooleanSupplier aliveUntilKilled, Supplier<Stream<ProcessHandle>> descendants) {
    this(aliveUntilKilled, descendants, () -> {});
  }

  ScriptedProcess(BooleanSupplier aliveUntilKilled, Supplier<Stream<ProcessHandle>> descendants, Runnable onKill) {
    this.aliveUntilKilled = aliveUntilKilled;
    this.descendants = descendants;
    this.onKill = onKill;
  }

  ScriptedProcess handleReadsAlive(BooleanSupplier reads) {
    handleReads = reads;
    return this;
  }

  @Override
  protected boolean handleAlive() {
    return handleReads.getAsBoolean();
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
  public boolean waitFor(long timeout, TimeUnit unit) {
    return !isAlive();
  }

  @Override
  public int exitValue() {
    if (isAlive()) {
      throw new IllegalThreadStateException();
    }
    return 0;
  }

  @Override
  public boolean isAlive() {
    return aliveUntilKilled.getAsBoolean() && killed.get() == 0;
  }

  @Override
  public void destroy() {
    terminated.incrementAndGet();
  }

  @Override
  public Process destroyForcibly() {
    killed.incrementAndGet();
    onKill.run();
    return this;
  }

  @Override
  public long pid() {
    return 4242;
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    walks.incrementAndGet();
    return descendants.get();
  }
}
