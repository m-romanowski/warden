package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.atomic.AtomicBoolean;

final class ForcedDestroyRefusedOnce extends ProcessDouble {

  private final Process process;
  private final Runnable firstForcedDestroy;
  private final AtomicBoolean refused = new AtomicBoolean();

  ForcedDestroyRefusedOnce(Process process, RuntimeException refusal) {
    this(process, () -> {
      throw refusal;
    });
  }

  ForcedDestroyRefusedOnce(Process process, Runnable firstForcedDestroy) {
    this.process = process;
    this.firstForcedDestroy = firstForcedDestroy;
  }

  @Override
  public Process destroyForcibly() {
    process.destroyForcibly();
    if (refused.compareAndSet(false, true)) {
      firstForcedDestroy.run();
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
