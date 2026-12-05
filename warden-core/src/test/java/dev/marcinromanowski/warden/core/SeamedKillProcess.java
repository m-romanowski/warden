package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Stream;

final class SeamedKillProcess extends Process {

  private final Process process;
  private final Consumer<Runnable> killing;
  private final Function<Supplier<Stream<ProcessHandle>>, Stream<ProcessHandle>> listing;

  SeamedKillProcess(Process process, Consumer<Runnable> killing) {
    this(process, killing, Supplier::get);
  }

  SeamedKillProcess(Process process, Consumer<Runnable> killing,
      Function<Supplier<Stream<ProcessHandle>>, Stream<ProcessHandle>> listing) {
    this.process = process;
    this.killing = killing;
    this.listing = listing;
  }

  @Override
  public Process destroyForcibly() {
    killing.accept(process::destroyForcibly);
    return this;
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
  public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
    return process.waitFor(timeout, unit);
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
  public ProcessHandle toHandle() {
    return process.toHandle();
  }

  @Override
  public CompletableFuture<Process> onExit() {
    return process.onExit()
        .thenApply(_ -> this);
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    return listing.apply(process::descendants);
  }

  @Override
  public long pid() {
    return process.pid();
  }
}
