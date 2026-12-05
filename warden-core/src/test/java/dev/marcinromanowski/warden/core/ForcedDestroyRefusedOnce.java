package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.atomic.AtomicBoolean;

final class ForcedDestroyRefusedOnce extends Process {

  private final Process process;
  private final RuntimeException refusal;
  private final AtomicBoolean refused = new AtomicBoolean();

  ForcedDestroyRefusedOnce(Process process, RuntimeException refusal) {
    this.process = process;
    this.refusal = refusal;
  }

  @Override
  public Process destroyForcibly() {
    process.destroyForcibly();
    if (refused.compareAndSet(false, true)) {
      throw refusal;
    }
    return this;
  }

  @Override
  public long pid() {
    return process.pid();
  }

  @Override
  public boolean isAlive() {
    return process.isAlive();
  }

  @Override
  public void destroy() {
    process.destroy();
  }

  @Override
  public OutputStream getOutputStream() {
    return process.getOutputStream();
  }

  @Override
  public InputStream getInputStream() {
    return process.getInputStream();
  }

  @Override
  public InputStream getErrorStream() {
    return process.getErrorStream();
  }

  @Override
  public int waitFor() throws InterruptedException {
    return process.waitFor();
  }

  @Override
  public int exitValue() {
    return process.exitValue();
  }
}
