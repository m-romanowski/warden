package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

class EveryAddressAttemptsTest {

  private static final InetAddress LOOPBACK = InetAddress.ofLiteral("127.0.0.1");
  private static final int HELD_PORTS = 256;
  private static final Duration BOUND = Duration.ofSeconds(1);
  private static final String HELD_OUTCOME = CurrentPlatform.current()
      .startsWith("darwin") ? EveryAddressAttempts.TIMED_OUT : EveryAddressAttempts.REFUSED;

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void takesOneBoundForEveryHeldPortAndStillTellsaListenerThatNeverAcceptsFromaDrop() throws IOException {
    List<SocketChannel> held = new ArrayList<>();
    List<InetSocketAddress> targets = new ArrayList<>();
    try (ServerSocketChannel neverAccepts = ServerSocketChannel.open()) {
      neverAccepts.bind(new InetSocketAddress(LOOPBACK, 0), 1);
      targets.add((InetSocketAddress) neverAccepts.getLocalAddress());
      for (int each = 0; each < HELD_PORTS; each++) {
        SocketChannel hold = SocketChannel.open();
        held.add(hold);
        hold.bind(new InetSocketAddress(LOOPBACK, 0));
        targets.add((InetSocketAddress) hold.getLocalAddress());
      }
      long started = System.nanoTime();
      List<String> outcomes;
      try (HostAttempts attempts = EveryAddressAttempts.connectAll(targets, BOUND)) {
        outcomes = attempts.outcomes();
      }
      long elapsed = System.nanoTime() - started;

      assertThat(outcomes.getFirst())
          .startsWith(EveryAddressAttempts.CONNECTED + " ");
      assertThat(outcomes.subList(1, outcomes.size()))
          .hasSize(HELD_PORTS)
          .allMatch(outcome -> outcome.startsWith(HELD_OUTCOME + " "));
      assertThat(Duration.ofNanos(elapsed))
          .isLessThan(BOUND.multipliedBy(3));
    } finally {
      for (SocketChannel hold : held) {
        hold.close();
      }
    }
  }
}
