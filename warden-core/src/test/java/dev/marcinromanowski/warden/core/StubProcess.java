package dev.marcinromanowski.warden.core;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.TimeUnit;

class StubProcess extends Process {

  final StubProcessHandle handle = new StubProcessHandle();
  final Deque<Boolean> waits = new ArrayDeque<>(List.of(true));
  final List<Long> waitedNanos = new ArrayList<>();
  int code;
  int forced;
  int graceful;
  boolean alive = true;
  boolean ignoresSigterm;
  Runnable onIsAlive = () -> {};
  Runnable onDestroy = () -> {};
  boolean interruptNext;

  StubProcess() {
    handle.aliveAs = () -> alive;
  }

  @Override
  public OutputStream getOutputStream() {
    return new ByteArrayOutputStream();
  }

  @Override
  public InputStream getInputStream() {
    return new ByteArrayInputStream(new byte[0]);
  }

  @Override
  public InputStream getErrorStream() {
    return new ByteArrayInputStream(new byte[0]);
  }

  @Override
  public int waitFor() {
    alive = false;
    return code;
  }

  @Override
  public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
    waitedNanos.add(unit.toNanos(timeout));
    if (interruptNext) {
      throw new InterruptedException("profile check interrupted");
    }
    boolean finished = waits.isEmpty() || waits.removeFirst();
    if (finished) {
      alive = false;
      handle.descendants.clear();
    }
    return finished;
  }

  @Override
  public int exitValue() {
    return code;
  }

  @Override
  public boolean isAlive() {
    onIsAlive.run();
    return alive;
  }

  @Override
  public void destroy() {
    graceful++;
    onDestroy.run();
    if (!ignoresSigterm) {
      alive = false;
      handle.descendants.clear();
    }
  }

  @Override
  public Process destroyForcibly() {
    forced++;
    alive = false;
    return this;
  }

  @Override
  public long pid() {
    return 42;
  }

  @Override
  public ProcessHandle toHandle() {
    return handle;
  }

}
