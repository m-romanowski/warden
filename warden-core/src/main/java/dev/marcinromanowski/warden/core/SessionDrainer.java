package dev.marcinromanowski.warden.core;

final class SessionDrainer implements Runnable {

  private final SessionOutbox outbox;

  SessionDrainer(SessionOutbox outbox) {
    this.outbox = outbox;
  }

  @Override
  public void run() {
    OutboxLine line;
    while ((line = outbox.nextForTheDrainer()) != null) {
      outbox.deliverFromTheDrainer(line);
    }
  }
}
