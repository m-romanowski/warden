package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;

final class ScriptedPortKeeperEvents implements PortKeeperEvents {

  final List<MacOsPortKeeperToken> added = new CopyOnWriteArrayList<>();
  final CountDownLatch closed = new CountDownLatch(1);
  volatile int addError;
  private final LinkedBlockingQueue<OptionalLong> queue = new LinkedBlockingQueue<>();

  @Override
  public int add(MacOsPortKeeperToken token) {
    added.add(token);
    return addError;
  }

  @Override
  public void wake() {
    queue.add(OptionalLong.empty());
  }

  void exit(MacOsPortKeeperToken token) {
    queue.add(OptionalLong.of(token.uniqueId()));
  }

  @Override
  public OptionalLong next() {
    try {
      return queue.take();
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      throw new IllegalStateException(interrupted);
    }
  }

  @Override
  public void close() {
    closed.countDown();
  }
}
