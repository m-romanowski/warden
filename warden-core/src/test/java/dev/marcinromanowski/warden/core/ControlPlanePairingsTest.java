package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@Timeout(30)
class ControlPlanePairingsTest {

  private static final Duration WAIT = Duration.ofSeconds(10);
  private static final Duration SHORT_WAIT = Duration.ofMillis(300);

  private Path directory;
  private UnixDomainSocketAddress address;
  private ServerSocketChannel listener;
  private ControlPlanePairings pairings;
  private Thread pairingThread;

  @BeforeEach
  void listen() throws IOException {
    directory = Files.createTempDirectory(Path.of("/tmp"), "warden-pairings-");
    address = UnixDomainSocketAddress.of(directory.resolve("control.sock"));
    listener = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
    listener.bind(address);
  }

  @AfterEach
  void stop() throws Exception {
    if (pairings != null) {
      pairings.withdrawAll();
      pairingThread.interrupt();
      pairingThread.join();
    }
    listener.close();
    Files.deleteIfExists(address.getPath());
    Files.delete(directory);
  }

  @Test
  void unexpectedFailureFailsOnlyTheCallerAtHandAndTheNextOneIsPaired() throws Exception {
    IllegalStateException unexpected = new IllegalStateException("not an input or output failure");
    startOn(StubBridgeListener.failingOnce(listener, unexpected));

    Throwable first = catchThrowable(pairings.enqueue(WAIT)::await);
    try (SocketChannel sandboxSide = SocketChannel.open(address);
        SocketChannel paired = pairings.enqueue(WAIT)
            .await()
            .channel()) {

      assertThat(first)
          .isInstanceOf(ExecutionException.class)
          .hasCause(unexpected);
      assertThat(sandboxSide.isConnected())
          .isTrue();
      assertThat(paired.isOpen())
          .isTrue();
    }
  }

  @Test
  void bridgedConnectionsEndedWithoutPauseHoldTheSearchNoLongerThanThePairingWait() throws Exception {
    startOn(StubBridgeListener.endedBeforeEveryAccept(listener, address));

    ControlPlanePairing pairing = pairings.enqueue(SHORT_WAIT);
    long begun = System.nanoTime();
    assertThat(catchThrowable(pairing::settled))
        .isInstanceOf(CancellationException.class);
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isLessThan(SHORT_WAIT.plusSeconds(5));
    awaitIdle();
    int discarded = pairing.discarded();
    Thread.sleep(SHORT_WAIT.toMillis());

    assertThat(discarded)
        .isPositive();
    assertThat(pairing.discarded())
        .isEqualTo(discarded);
    assertThat(pairingThread.getState())
        .isEqualTo(Thread.State.WAITING);
  }

  @Test
  void searchStopsOnceItsCallerIsWithdrawn() throws Exception {
    startOn(StubBridgeListener.endedBeforeEveryAccept(listener, address));

    ControlPlanePairing pairing = pairings.enqueue(WAIT);
    while (pairing.discarded() == 0) {
      Thread.sleep(1);
    }
    pairing.withdraw();
    awaitIdle();
    int discarded = pairing.discarded();
    Thread.sleep(SHORT_WAIT.toMillis());

    assertThat(pairing.discarded())
        .isEqualTo(discarded);
  }

  @Test
  void callerWhoseWaitEndsJustAfterItWasPairedKeepsThatConnectionAndTheNextOneWaitsForIt() throws Exception {
    startOn(listener);

    try (SocketChannel first = SocketChannel.open(address); SocketChannel second = SocketChannel.open(address)) {
      ControlPlanePairing pairing = pairings.enqueue(WAIT);
      ControlPlaneBridged bridged = pairing.settled();

      assertThat(pairing.withdraw())
          .isFalse();
      assertThat(pairing.settled())
          .isSameAs(bridged);
      assertThat(bridged.channel()
          .isOpen())
          .isTrue();
      ControlPlanePairing next = pairings.enqueue(WAIT);
      Thread.sleep(SHORT_WAIT.toMillis());
      assertThat(next.waits())
          .isTrue();

      bridged.release();
      next.settled()
          .release();
      assertThat(List.of(first, second))
          .allMatch(SocketChannel::isConnected);
    }
  }

  private void startOn(ServerSocketChannel bridge) {
    pairings = new ControlPlanePairings(bridge, 1);
    pairingThread = SandboxThreads.namedDaemonThread("pairings-under-test", pairings);
    pairingThread.start();
  }

  private void awaitIdle() throws InterruptedException {
    while (pairingThread.getState() != Thread.State.WAITING) {
      Thread.sleep(1);
    }
  }
}
