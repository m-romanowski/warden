package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.channels.SocketChannel;
import java.time.Duration;

final class ControlPlaneOutbound implements Runnable {

  private static final int BUFFER_BYTES = 8192;

  private final InputStream caller;
  private final SocketChannel bridged;
  private volatile long lastByteAt = System.nanoTime();

  ControlPlaneOutbound(InputStream caller, SocketChannel bridged) {
    this.caller = caller;
    this.bridged = bridged;
  }

  @Override
  public void run() {
    try {
      pump();
    } catch (IOException _) {
      return;
    } finally {
      endOfStreamTowardsThePayload();
    }
  }

  private void pump() throws IOException {
    OutputStream payload = Channels.newOutputStream(bridged);
    byte[] buffer = new byte[BUFFER_BYTES];
    for (int read = caller.read(buffer); read >= 0; read = caller.read(buffer)) {
      lastByteAt = System.nanoTime();
      payload.write(buffer, 0, read);
    }
  }

  void endOfStreamTowardsThePayload() {
    try {
      bridged.shutdownOutput();
    } catch (IOException _) {
      return;
    }
  }

  void joinUntilSilentFor(Duration silence, Thread running, long deadline) throws InterruptedException {
    long from = System.nanoTime();
    long left = Math.min(silence.toNanos(), deadline - from);
    while (left > 0 && !running.join(Duration.ofNanos(left))) {
      long now = System.nanoTime();
      long silentSince = Math.max(0, lastByteAt - from);
      left = Math.min(silentSince + silence.toNanos() - (now - from), deadline - now);
    }
  }
}
