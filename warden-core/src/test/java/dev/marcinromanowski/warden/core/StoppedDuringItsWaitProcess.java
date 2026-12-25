package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

final class StoppedDuringItsWaitProcess extends ProcessDouble {

  private final long[] now;
  private final long stopped;
  private final long runs;
  private long ran;
  private int waits;
  private boolean alive = true;

  StoppedDuringItsWaitProcess(long[] now, Duration stopped, Duration runs) {
    this.now = now;
    this.stopped = stopped.toNanos();
    this.runs = runs.toNanos();
  }

  @Override
  public boolean waitFor(long timeout, TimeUnit unit) {
    long asked = unit.toNanos(timeout);
    if (waits++ == 0) {
      now[0] += stopped;
      return false;
    }
    long waited = Math.min(asked, runs - ran);
    now[0] += waited;
    ran += waited;
    alive = ran < runs;
    return !alive;
  }

  @Override
  public int waitFor() {
    alive = false;
    return 0;
  }

  @Override
  public boolean isAlive() {
    return alive;
  }

  @Override
  public int exitValue() {
    if (alive) {
      throw new IllegalThreadStateException();
    }
    return 0;
  }

  @Override
  public void destroy() {
    alive = false;
  }

  @Override
  public Process destroyForcibly() {
    alive = false;
    return this;
  }

  @Override
  protected boolean handleKilled() {
    alive = false;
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
}
