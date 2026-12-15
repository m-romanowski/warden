package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;

final class RecordingProcess extends ProcessDouble {

  private final List<String> events;
  private final AtomicBoolean killed = new AtomicBoolean();

  RecordingProcess(List<String> events) {
    this.events = events;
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
    if (killed.compareAndSet(false, true)) {
      events.add("killed");
    }
    return this;
  }

  @Override
  public boolean isAlive() {
    return !killed.get();
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    return Stream.empty();
  }

  @Override
  public long pid() {
    return 0;
  }
}
