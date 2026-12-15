package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

final class EndingInTheTimedWaitProcess extends ProcessDouble {

  private final AtomicBoolean alive = new AtomicBoolean(true);
  private final long pid;

  EndingInTheTimedWaitProcess(long pid) {
    this.pid = pid;
  }

  @Override
  public long pid() {
    return pid;
  }

  @Override
  public boolean isAlive() {
    return alive.get();
  }

  @Override
  public boolean waitFor(long timeout, TimeUnit unit) {
    alive.set(false);
    return true;
  }

  @Override
  public int waitFor() {
    alive.set(false);
    return 0;
  }

  @Override
  public int exitValue() {
    if (alive.get()) {
      throw new IllegalThreadStateException();
    }
    return 0;
  }

  @Override
  public void destroy() {
    alive.set(false);
  }

  @Override
  public Process destroyForcibly() {
    alive.set(false);
    return this;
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
}
