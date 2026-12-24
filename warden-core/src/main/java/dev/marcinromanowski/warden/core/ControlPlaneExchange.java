package dev.marcinromanowski.warden.core;

import java.io.Closeable;
import java.io.IOException;
import java.net.Socket;
import java.nio.channels.SocketChannel;
import java.util.concurrent.atomic.AtomicReference;

final class ControlPlaneExchange {

  private final Socket caller;
  private final AtomicReference<ControlPlaneOutcome> outcome = new AtomicReference<>(ControlPlaneOutcome.RUNNING);
  private volatile SocketChannel bridged;
  private volatile Thread ending;

  ControlPlaneExchange(Socket caller) {
    this.caller = caller;
  }

  Socket caller() {
    return caller;
  }

  void bridgedThrough(SocketChannel connection) {
    bridged = connection;
    if (outcome.get() == ControlPlaneOutcome.CUT) {
      closeQuietly(connection);
    }
  }

  boolean answered() {
    if (!endsHere()) {
      return false;
    }
    endOfStreamTowardsTheCaller();
    return true;
  }

  void end() {
    if (endsHere()) {
      closeQuietly(caller);
    }
    closeBridged();
  }

  void cut() {
    if (!outcome.compareAndSet(ControlPlaneOutcome.RUNNING, ControlPlaneOutcome.CUT)) {
      ending.interrupt();
      return;
    }
    resetInsteadOfAnEndOfStream();
    closeQuietly(caller);
    closeBridged();
  }

  private boolean endsHere() {
    ending = Thread.currentThread();
    return outcome.compareAndSet(ControlPlaneOutcome.RUNNING, ControlPlaneOutcome.ENDED) || outcome.get() == ControlPlaneOutcome.ENDED;
  }

  private void endOfStreamTowardsTheCaller() {
    try {
      caller.shutdownOutput();
    } catch (IOException _) {
      return;
    }
  }

  private void resetInsteadOfAnEndOfStream() {
    try {
      caller.setSoLinger(true, 0);
    } catch (IOException _) {
      return;
    }
  }

  private void closeBridged() {
    SocketChannel connection = bridged;
    if (connection != null) {
      closeQuietly(connection);
    }
  }

  static void closeQuietly(Closeable closeable) {
    try {
      closeable.close();
    } catch (IOException _) {
      return;
    }
  }
}
