package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.time.Duration;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.Semaphore;

final class ControlPlanePairings implements Runnable {

  private final ServerSocketChannel listener;
  private final LinkedBlockingQueue<ControlPlanePairing> waiting = new LinkedBlockingQueue<>();
  private final Semaphore permits;
  private volatile boolean closing;
  private ControlPlaneSpare spare;

  ControlPlanePairings(ServerSocketChannel listener, int connections) {
    this.listener = listener;
    this.permits = new Semaphore(connections);
  }

  ControlPlanePairing enqueue(Duration wait) {
    ControlPlanePairing pairing = new ControlPlanePairing(wait);
    waiting.add(pairing);
    if (closing) {
      pairing.withdraw();
    }
    return pairing;
  }

  void leave(ControlPlanePairing pairing) {
    waiting.remove(pairing);
  }

  void withdrawAll() {
    closing = true;
    for (ControlPlanePairing pairing = waiting.poll(); pairing != null; pairing = waiting.poll()) {
      pairing.withdraw();
    }
  }

  @Override
  public void run() {
    while (!closing) {
      pairNext();
    }
    dropSpare();
  }

  private void pairNext() {
    ControlPlanePairing next;
    try {
      next = waiting.take();
    } catch (InterruptedException _) {
      return;
    }
    try {
      search(next);
    } catch (Throwable failure) {
      dropSpare();
      next.fail(failure);
    } finally {
      next.withdraw();
    }
  }

  private void search(ControlPlanePairing next) throws IOException {
    ControlPlanePermit permit = new ControlPlanePermit(permits);
    boolean paired = false;
    try {
      paired = permit.takenWithin(next.nanosLeft()) && foundConnection(next, permit);
    } catch (InterruptedException _) {
      return;
    } finally {
      if (!paired) {
        permit.giveBack();
      }
    }
  }

  private boolean foundConnection(ControlPlanePairing next, ControlPlanePermit permit) throws IOException {
    while (!closing && next.waits()) {
      if (spare == null) {
        spare = new ControlPlaneSpare(listener.accept(), ByteBuffer.allocate(1));
      }
      if (stillOpen(spare)) {
        return handedOver(next, permit);
      }
      dropSpare();
      next.discardedOne();
    }
    return false;
  }

  private boolean handedOver(ControlPlanePairing next, ControlPlanePermit permit) {
    boolean paired = next.pair(new ControlPlaneBridged(spare.channel(), spare.firstBytes(), permit));
    if (paired) {
      spare = null;
    }
    return paired;
  }

  private void dropSpare() {
    if (spare != null) {
      ControlPlaneExchange.closeQuietly(spare.channel());
      spare = null;
    }
  }

  private static boolean stillOpen(ControlPlaneSpare candidate) {
    if (candidate.firstBytes()
        .position() > 0) {
      return true;
    }
    SocketChannel channel = candidate.channel();
    try {
      channel.configureBlocking(false);
      int probed = channel.read(candidate.firstBytes());
      channel.configureBlocking(true);
      return probed >= 0;
    } catch (IOException _) {
      return false;
    }
  }
}
