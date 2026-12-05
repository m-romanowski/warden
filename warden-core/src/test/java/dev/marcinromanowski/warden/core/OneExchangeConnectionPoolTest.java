package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import org.eclipse.jetty.client.ContentResponse;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.client.Request;
import org.eclipse.jetty.util.SocketAddressResolver;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

class OneExchangeConnectionPoolTest {

  private static final long WAIT_MILLIS = 10_000;
  private static final long POLL_MILLIS = 10;
  private static final long HELD_MILLIS = 2_000;
  private static final long TAKEN_ANSWER_MILLIS = 1_000;
  private static final long HOLD_MILLIS = 30_000;
  private static final long SWEEP_MILLIS = 3_000;

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void neverClosesaConnectionAnotherExchangeTook() throws Exception {
    CountDownLatch sweeping = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    CountDownLatch resolve = new CountDownLatch(1);
    AtomicBoolean firstSweep = new AtomicBoolean(true);
    Runnable held = () -> {
      if (firstSweep.compareAndSet(true, false)) {
        sweeping.countDown();
        awaitQuietly(release);
      }
    };
    try (CapOrigin origin = CapOrigin.answeringAfter(TAKEN_ANSWER_MILLIS)) {
      AtomicBoolean firstLookup = new AtomicBoolean(true);
      SocketAddressResolver delayedOnce = (host, port, context, promise) -> Thread.ofPlatform()
          .start(() -> {
            if (firstLookup.compareAndSet(true, false)) {
              awaitQuietly(resolve);
            }
            promise.succeeded(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), origin.port())));
          });
      HttpClient client = new HttpClient();
      client.setSocketAddressResolver(delayedOnce);
      client.getTransport()
          .setConnectionPoolFactory(destination -> new OneExchangeConnectionPool(destination, client.getMaxConnectionsPerDestination(),
              held));
      client.start();
      try {
        var leaving = client.newRequest("http://shared.example/");
        leaving.send(result -> Thread.onSpinWait());
        awaitThat(() -> !client.getDestinations()
            .isEmpty());
        leaving.abort(new IOException("the exchange left"));
        resolve.countDown();
        sweeping.await();
        Thread.ofPlatform()
            .start(() -> {
              sleepQuietly(HELD_MILLIS / 4);
              release.countDown();
            });
        ContentResponse taking = client.newRequest("http://shared.example/")
            .timeout(WAIT_MILLIS, TimeUnit.MILLISECONDS)
            .send();

        assertThat(taking.getStatus())
            .isEqualTo(200);
      } finally {
        client.stop();
      }
    }
  }

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void closesEveryConnectionLeftByExchangesThatLeftInOneSweep() throws Exception {
    CountDownLatch secondSweep = new CountDownLatch(1);
    CountDownLatch released = new CountDownLatch(1);
    AtomicInteger sweeps = new AtomicInteger();
    Runnable held = () -> {
      int sweep = sweeps.incrementAndGet();
      if (sweep == 1) {
        awaitQuietly(secondSweep);
      } else if (sweep == 2) {
        secondSweep.countDown();
        awaitQuietly(released, HOLD_MILLIS);
      }
    };
    try (CapOrigin origin = CapOrigin.silent()) {
      CountDownLatch resolve = new CountDownLatch(1);
      SocketAddressResolver delayed = (host, port, context, promise) -> Thread.ofPlatform()
          .start(() -> {
            awaitQuietly(resolve);
            promise.succeeded(List.of(new InetSocketAddress(InetAddress.getLoopbackAddress(), origin.port())));
          });
      HttpClient client = new HttpClient();
      client.setSocketAddressResolver(delayed);
      client.getTransport()
          .setConnectionPoolFactory(destination -> new OneExchangeConnectionPool(destination, client.getMaxConnectionsPerDestination(),
              held));
      client.start();
      try {
        List<Request> leaving = List.of(client.newRequest("http://shared.example/"),
            client.newRequest("http://shared.example/"));
        leaving.forEach(request -> request.send(result -> Thread.onSpinWait()));
        awaitThat(() -> !client.getDestinations()
            .isEmpty());
        leaving.forEach(request -> request.abort(new IOException("the exchange left")));
        resolve.countDown();
        awaitThat(() -> origin.accepted() == 2 && secondSweep.getCount() == 0);
        long swept = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(SWEEP_MILLIS);
        while (origin.open() > 0 && System.nanoTime() < swept) {
          Thread.sleep(POLL_MILLIS);
        }

        assertThat(origin.accepted())
            .isEqualTo(2);
        assertThat(origin.open())
            .isZero();
      } finally {
        released.countDown();
        client.stop();
      }
    }
  }

  private static void awaitQuietly(CountDownLatch latch) {
    awaitQuietly(latch, WAIT_MILLIS);
  }

  private static void awaitQuietly(CountDownLatch latch, long millis) {
    try {
      latch.await(millis, TimeUnit.MILLISECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static void sleepQuietly(long millis) {
    try {
      Thread.sleep(millis);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static void awaitThat(BooleanSupplier reached) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(WAIT_MILLIS);
    while (!reached.getAsBoolean() && System.nanoTime() < deadline) {
      Thread.sleep(POLL_MILLIS);
    }
  }
}
