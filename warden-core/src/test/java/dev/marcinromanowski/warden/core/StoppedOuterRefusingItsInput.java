package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

final class StoppedOuterRefusingItsInput extends Process {

  static final long PID = 990_002;
  static final int EXIT = 9;

  private final long[] now;
  private final long stopped;
  private final Duration stoppedForReal;
  private int waits;
  private boolean alive = true;

  StoppedOuterRefusingItsInput(long[] now, Duration stopped, Duration stoppedForReal) {
    this.now = now;
    this.stopped = stopped.toNanos();
    this.stoppedForReal = stoppedForReal;
  }

  @Override
  public long pid() {
    return PID;
  }

  @Override
  public boolean waitFor(long timeout, TimeUnit unit) {
    if (waits++ == 0) {
      now[0] += stopped;
      SandboxedPayloadRows.pause(stoppedForReal);
      return false;
    }
    now[0] += unit.toNanos(timeout);
    alive = false;
    return true;
  }

  @Override
  public int waitFor() {
    alive = false;
    return EXIT;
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
    return EXIT;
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
  public OutputStream getOutputStream() {
    return new OutputStream() {
      @Override
      public void write(int value) throws IOException {
        throw new IOException("Broken pipe");
      }
    };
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
