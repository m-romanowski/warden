package dev.marcinromanowski.warden.core;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import java.util.stream.Stream;

final class ConsumersBackend extends Process {

  private final Process started;
  private final List<String> calls = new CopyOnWriteArrayList<>();
  private final CountDownLatch never = new CountDownLatch(1);
  private volatile boolean blocking;
  private volatile boolean recording;
  private volatile Runnable onIsAlive = () -> {};

  ConsumersBackend(Process started) {
    this.started = started;
  }

  List<String> calls() {
    return calls;
  }

  void blockFromNowOn() {
    recording = true;
    blocking = true;
  }

  void recordFromNowOn() {
    recording = true;
  }

  void onIsAlive(Runnable action) {
    onIsAlive = action;
  }

  void unblock() {
    never.countDown();
  }

  private <T> T called(String name, Supplier<T> answer) {
    if (recording) {
      calls.add(name);
    }
    if (blocking) {
      try {
        never.await();
      } catch (InterruptedException _) {
        Thread.currentThread()
            .interrupt();
      }
    }
    return answer.get();
  }

  @Override
  public OutputStream getOutputStream() {
    return called("getOutputStream", started::getOutputStream);
  }

  @Override
  public InputStream getInputStream() {
    return called("getInputStream", started::getInputStream);
  }

  @Override
  public InputStream getErrorStream() {
    return called("getErrorStream", started::getErrorStream);
  }

  @Override
  public int waitFor() throws InterruptedException {
    if (recording) {
      calls.add("waitFor");
    }
    return started.waitFor();
  }

  @Override
  public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
    return called("waitFor", () -> {
      try {
        return started.waitFor(timeout, unit);
      } catch (InterruptedException _) {
        Thread.currentThread()
            .interrupt();
        return false;
      }
    });
  }

  @Override
  public int exitValue() {
    return called("exitValue", started::exitValue);
  }

  @Override
  public boolean isAlive() {
    return called("isAlive", () -> {
      onIsAlive.run();
      return started.isAlive();
    });
  }

  @Override
  public void destroy() {
    called("destroy", () -> {
      started.destroy();
      return null;
    });
  }

  @Override
  public Process destroyForcibly() {
    return called("destroyForcibly", started::destroyForcibly);
  }

  @Override
  public long pid() {
    if (recording) {
      calls.add("pid");
    }
    return started.pid();
  }

  @Override
  public ProcessHandle toHandle() {
    if (recording) {
      calls.add("toHandle");
    }
    return started.toHandle();
  }

  @Override
  public CompletableFuture<Process> onExit() {
    return called("onExit", started::onExit);
  }

  @Override
  public boolean supportsNormalTermination() {
    return called("supportsNormalTermination", started::supportsNormalTermination);
  }

  @Override
  public ProcessHandle.Info info() {
    return called("info", started::info);
  }

  @Override
  public Stream<ProcessHandle> children() {
    return called("children", started::children);
  }

  @Override
  public Stream<ProcessHandle> descendants() {
    return called("descendants", started::descendants);
  }
}
