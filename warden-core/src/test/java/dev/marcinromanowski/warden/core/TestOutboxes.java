package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.util.function.Consumer;

final class TestOutboxes {

  private TestOutboxes() {
  }

  static SessionOutbox handedOver(Consumer<String> consumer, SandboxTimeouts timeouts) {
    SessionOutbox outbox = SessionOutbox.over(consumer, timeouts);
    outbox.handOver();
    return outbox;
  }
}
