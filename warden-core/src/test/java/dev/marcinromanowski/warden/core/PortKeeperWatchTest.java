package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

@EnabledOnOs(OS.MAC)
class PortKeeperWatchTest {

  private static final long WAIT_SECONDS = 10;

  private final ScriptedPortKeeperKernel kernel = new ScriptedPortKeeperKernel();
  private final PortKeeperWatch watch = new PortKeeperWatch(kernel);
  private final SessionOutbox outbox = SessionOutbox.handedOver(NoOp::ignore, SandboxTimeouts.defaults()
      .withGracefulShutdown(Duration.ofMillis(10)));

  @Test
  void errorInOneKeepersReactionEndsThatWatchSoTheNextArmedKeeperIsWatchedAgain() throws Exception {
    MacOsPortKeeperToken first = kernel.carrier(4500, "first")
        .token();
    MacOsPortKeeperToken second = kernel.carrier(4600, "second")
        .token();
    CountDownLatch reacted = new CountDownLatch(1);
    watch.arm(first, outbox, () -> {
      throw new InternalError("the reaction failed");
    });
    ScriptedPortKeeperEvents opened = kernel.opened.getFirst();

    opened.exit(first);
    boolean closed = opened.closed.await(WAIT_SECONDS, TimeUnit.SECONDS);
    watch.arm(second, outbox, reacted::countDown);
    kernel.opened.getLast()
        .exit(second);

    assertThat(closed)
        .isTrue();
    assertThat(reacted.await(WAIT_SECONDS, TimeUnit.SECONDS))
        .isTrue();
  }
}
