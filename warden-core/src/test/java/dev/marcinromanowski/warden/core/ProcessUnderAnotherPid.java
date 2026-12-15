package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;

final class ProcessUnderAnotherPid extends ProcessDouble {
  private final Process started;
  private final long pid;

  ProcessUnderAnotherPid(Process started, long pid) {
    this.started = started;
    this.pid = pid;
  }

  @Override
  public OutputStream getOutputStream() {
    return started.getOutputStream();
  }

  @Override
  public InputStream getInputStream() {
    return started.getInputStream();
  }

  @Override
  public InputStream getErrorStream() {
    return started.getErrorStream();
  }

  @Override
  public int waitFor() throws InterruptedException {
    return started.waitFor();
  }

  @Override
  public int exitValue() {
    return started.exitValue();
  }

  @Override
  public void destroy() {
    started.destroy();
  }

  @Override
  public long pid() {
    return pid;
  }
}
