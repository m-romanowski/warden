package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.TimeUnit;

final class EmbeddedTerminalProcess extends ProcessDouble {
  private final Process driver;
  private final ProcessHandle leader;

  EmbeddedTerminalProcess(Process driver, long pid) {
    this.driver = driver;
    leader = ProcessHandle.of(pid)
        .orElseThrow();
  }

  @Override
  public OutputStream getOutputStream() {
    return driver.getOutputStream();
  }

  @Override
  public InputStream getInputStream() {
    return driver.getInputStream();
  }

  @Override
  public InputStream getErrorStream() {
    return driver.getErrorStream();
  }

  @Override
  public int waitFor() throws InterruptedException {
    return driver.waitFor();
  }

  @Override
  public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
    return driver.waitFor(timeout, unit);
  }

  @Override
  public int exitValue() {
    return driver.exitValue();
  }

  @Override
  public boolean isAlive() {
    return driver.isAlive();
  }

  @Override
  public void destroy() {
    leader.destroy();
  }

  @Override
  public Process destroyForcibly() {
    leader.destroyForcibly();
    return this;
  }

  @Override
  public long pid() {
    return leader.pid();
  }

}
