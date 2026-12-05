package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import java.util.function.IntFunction;
import java.util.stream.Stream;

final class OrderedProcess extends Process {

  final AtomicBoolean killed = new AtomicBoolean();
  private final List<String> events;
  private final BooleanSupplier alive;
  private final IntFunction<Stream<ProcessHandle>> walk;
  private final AtomicInteger listings = new AtomicInteger();

  OrderedProcess(List<String> events, BooleanSupplier alive, IntFunction<Stream<ProcessHandle>> walk) {
    this.events = events;
    this.alive = alive;
    this.walk = walk;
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
  public boolean waitFor(long timeout, TimeUnit unit) {
    return !isAlive();
  }

  @Override
  public int exitValue() {
    if (isAlive()) {
      throw new IllegalThreadStateException();
    }
    return 0;
  }

  @Override
  public boolean isAlive() {
    return alive.getAsBoolean() && !killed.get();
  }

  @Override
  public void destroy() {
    events.add("TERM direct");
  }

  @Override
  public Process destroyForcibly() {
    events.add("KILL direct");
    killed.set(true);
    return this;
  }

  @Override
  public long pid() {
    return 4343;
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    boolean kill = walkedForKill();
    events.add(kill ? "WALK kill" : "WALK list");
    Stream<ProcessHandle> walked = walk.apply(kill ? SignalOrder.KILL_WALK : listings.getAndIncrement());
    events.add(kill ? "WALKED kill" : "WALKED list");
    return walked;
  }

  @Override
  public ProcessHandle toHandle() {
    throw new UnsupportedOperationException("no handle of a scripted process");
  }

  private static boolean walkedForKill() {
    return StackWalker.getInstance()
        .walk(frames -> frames.anyMatch(frame -> frame.getClassName()
            .equals(ProcessTree.class.getName()) && frame.getMethodName()
            .equals("destroyTreeForcibly")));
  }
}
