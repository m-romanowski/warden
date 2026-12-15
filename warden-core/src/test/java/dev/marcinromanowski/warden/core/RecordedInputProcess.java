package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

final class RecordedInputProcess extends ProcessDouble {

  static final String WROTE = "wrote ";

  private final Process process;
  private final List<String> events;
  private final boolean killable;

  private RecordedInputProcess(Process process, List<String> events, boolean killable) {
    this.process = process;
    this.events = events;
    this.killable = killable;
  }

  static RecordedInputProcess ended(List<String> events) {
    return new RecordedInputProcess(new ForcedStubProcess(Optional.empty()), events, true);
  }

  static RecordedInputProcess running(List<String> events) {
    return new RecordedInputProcess(new ForcedStubProcess(Optional.empty(), true), events, true);
  }

  static RecordedInputProcess unkillable(List<String> events) {
    return new RecordedInputProcess(new ForcedStubProcess(Optional.empty(), true), events, false);
  }

  @Override
  public OutputStream getOutputStream() {
    return new OutputStream() {
      @Override
      public void write(int value) {
        events.add(WROTE + "1");
      }

      @Override
      public void write(byte[] bytes, int offset, int length) {
        events.add(WROTE + length);
      }
    };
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

  @Override
  public boolean isAlive() {
    return process.isAlive();
  }

  @Override
  public void destroy() {
    process.destroy();
  }

  @Override
  public Process destroyForcibly() {
    if (killable) {
      process.destroyForcibly();
    }
    return this;
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    return process.descendants();
  }

  @Override
  public long pid() {
    return process.pid();
  }
}
