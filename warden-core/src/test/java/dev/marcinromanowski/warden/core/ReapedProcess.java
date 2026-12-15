package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;

final class ReapedProcess extends Process {

  private final Process holder;

  ReapedProcess(Process holder) {
    this.holder = holder;
  }

  @Override
  public long pid() {
    return holder.pid();
  }

  @Override
  public boolean isAlive() {
    return false;
  }

  @Override
  public ProcessHandle toHandle() {
    return holder.toHandle();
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

  @Override
  public int waitFor() {
    return 0;
  }

  @Override
  public int exitValue() {
    return 0;
  }

  @Override
  public void destroy() {
  }

  @Override
  public Process destroyForcibly() {
    return this;
  }
}
