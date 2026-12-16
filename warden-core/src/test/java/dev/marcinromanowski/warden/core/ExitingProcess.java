package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

final class ExitingProcess extends ProcessDouble {

  private final Process delegate;
  private final Path called;

  ExitingProcess(Process delegate, Path called) {
    this.delegate = delegate;
    this.called = called;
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
    exitIfExiting("waitFor");
    return delegate.waitFor();
  }

  @Override
  public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
    exitIfExiting("waitFor");
    return delegate.waitFor(timeout, unit);
  }

  @Override
  public int exitValue() {
    return delegate.exitValue();
  }

  @Override
  public boolean isAlive() {
    exitIfExiting("isAlive");
    return delegate.isAlive();
  }

  @Override
  public void destroy() {
    exitIfExiting("destroy");
    delegate.destroy();
  }

  @Override
  public Process destroyForcibly() {
    exitIfExiting("destroyForcibly");
    delegate.destroyForcibly();
    return this;
  }

  @Override
  public long pid() {
    return delegate.pid();
  }

  private synchronized void exitIfExiting(String call) {
    if (!MacOsLaunchHolderMain.exiting() || Files.exists(called)) {
      return;
    }
    MacOsLaunchHolderMain.write(called, MacOsLaunchHolderMain.PROCESS_CALLED + " " + call + " on " + Thread.currentThread()
        .getName());
    System.exit(4);
  }
}
