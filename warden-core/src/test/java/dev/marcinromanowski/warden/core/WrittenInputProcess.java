package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

final class WrittenInputProcess extends Process {

  private final Process real;
  private final AtomicInteger written = new AtomicInteger();
  private final AtomicInteger pending = new AtomicInteger();
  private final OutputStream input;

  WrittenInputProcess(Process real) {
    this(real, () -> {});
  }

  WrittenInputProcess(Process real, Runnable afterTheByte) {
    this.real = real;
    OutputStream to = real.getOutputStream();
    this.input = new OutputStream() {
      @Override
      public void write(int value) throws IOException {
        to.write(value);
        pending.incrementAndGet();
      }

      @Override
      public void flush() throws IOException {
        to.flush();
        int flushed = pending.getAndSet(0);
        written.addAndGet(flushed);
        if (flushed > 0) {
          afterTheByte.run();
        }
      }

      @Override
      public void close() throws IOException {
        to.close();
      }
    };
  }

  int written() {
    return written.get();
  }

  @Override
  public OutputStream getOutputStream() {
    return input;
  }

  @Override
  public InputStream getInputStream() {
    return real.getInputStream();
  }

  @Override
  public InputStream getErrorStream() {
    return real.getErrorStream();
  }

  @Override
  public int waitFor() throws InterruptedException {
    return real.waitFor();
  }

  @Override
  public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
    return real.waitFor(timeout, unit);
  }

  @Override
  public int exitValue() {
    return real.exitValue();
  }

  @Override
  public void destroy() {
    real.destroy();
  }

  @Override
  public Process destroyForcibly() {
    real.destroyForcibly();
    return this;
  }

  @Override
  public boolean supportsNormalTermination() {
    return real.supportsNormalTermination();
  }

  @Override
  public boolean isAlive() {
    return real.isAlive();
  }

  @Override
  public long pid() {
    return real.pid();
  }

  @Override
  public CompletableFuture<Process> onExit() {
    return real.onExit()
        .thenApply(_ -> this);
  }

  @Override
  public ProcessHandle toHandle() {
    return real.toHandle();
  }

  @Override
  public ProcessHandle.Info info() {
    return real.info();
  }

  @Override
  public Stream<ProcessHandle> children() {
    return real.children();
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    return real.descendants();
  }
}
