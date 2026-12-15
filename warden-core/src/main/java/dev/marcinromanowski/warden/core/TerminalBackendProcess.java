package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

final class TerminalBackendProcess extends Process {
  private final Process delegate;
  private final long pid;
  private final Optional<ProcessHandle> handle;

  TerminalBackendProcess(Process delegate) {
    this.delegate = delegate;
    pid = delegate.pid();
    handle = PidResolution.handleOf(pid);
  }

  Optional<ProcessHandle> retainedHandle() {
    return handle;
  }

  @Override
  public OutputStream getOutputStream() {
    return delegate.getOutputStream();
  }

  @Override
  public InputStream getInputStream() {
    return delegate.getInputStream();
  }

  @Override
  public InputStream getErrorStream() {
    return delegate.getErrorStream();
  }

  @Override
  public int waitFor() throws InterruptedException {
    return delegate.waitFor();
  }

  @Override
  public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
    return delegate.waitFor(timeout, unit);
  }

  @Override
  public int exitValue() {
    return delegate.exitValue();
  }

  @Override
  public boolean isAlive() {
    return delegate.isAlive();
  }

  @Override
  public void destroy() {
    delegate.destroy();
  }

  @Override
  public Process destroyForcibly() {
    delegate.destroyForcibly();
    return this;
  }

  @Override
  public long pid() {
    return pid;
  }

  @Override
  public ProcessHandle toHandle() {
    return handle.orElseThrow(() -> new IllegalStateException("PTY process exited before its handle could be retained"));
  }

  @Override
  public Stream<ProcessHandle> children() {
    return handle.stream()
        .flatMap(ProcessHandle::children);
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    return handle.stream()
        .flatMap(ProcessHandle::descendants);
  }
}
