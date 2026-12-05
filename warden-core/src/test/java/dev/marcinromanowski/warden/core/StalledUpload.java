package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.OutputStream;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

final class StalledUpload {

  private static final int CHUNK_BYTES = 64 * 1024;
  private static final long POLL_MILLIS = 20;
  private static final long END_MILLIS = 10_000;

  private final AtomicLong sent = new AtomicLong();
  private final long total;
  private final Thread sender;

  private StalledUpload(OutputStream output, long total) {
    this.total = total;
    this.sender = Thread.ofPlatform()
        .daemon()
        .unstarted(() -> send(output));
  }

  static StalledUpload start(OutputStream output, long total) {
    StalledUpload upload = new StalledUpload(output, total);
    upload.sender.start();
    return upload;
  }

  boolean stalled(long stillMillis, long deadlineMillis) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(deadlineMillis);
    long last = -1;
    long since = System.nanoTime();
    while (System.nanoTime() < deadline && sender.isAlive()) {
      long now = sent.get();
      if (now != last) {
        last = now;
        since = System.nanoTime();
      } else if (System.nanoTime() - since >= TimeUnit.MILLISECONDS.toNanos(stillMillis)) {
        return now < total;
      }
      Thread.sleep(POLL_MILLIS);
    }
    return false;
  }

  long sent() {
    return sent.get();
  }

  void end() throws InterruptedException {
    sender.join(END_MILLIS);
  }

  private void send(OutputStream output) {
    byte[] chunk = new byte[CHUNK_BYTES];
    try {
      while (sent.get() < total) {
        int length = (int) Math.min(chunk.length, total - sent.get());
        output.write(chunk, 0, length);
        sent.addAndGet(length);
      }
      output.flush();
    } catch (IOException ended) {
      Thread.onSpinWait();
    }
  }
}
