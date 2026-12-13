package dev.marcinromanowski.warden.core;

final class StartedSlot {

  private final SessionOutbox outbox;
  private final CallScope launch;
  private OutboxLine reserved;
  private long enrolled;
  private boolean filled;

  StartedSlot(SessionOutbox outbox, CallScope launch) {
    this.outbox = outbox;
    this.launch = launch;
  }

  synchronized void reserve(long pid) {
    if (reserved != null || filled) {
      return;
    }
    enrolled = pid;
    reserved = outbox.reserve(launch);
  }

  synchronized void fill(long started) {
    if (filled) {
      return;
    }
    filled = true;
    if (reserved == null) {
      return;
    }
    outbox.fill(reserved, "sandboxed process started pid=" + (started > 0 ? started : enrolled));
  }
}
