package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class DiagnosticsThreadTest {

  private static final long WAIT_SECONDS = 10;
  private static final String DAEMON = "test-diagnostics";

  private final BlockingQueue<String> failedOn = new LinkedBlockingQueue<>();
  private final CountDownLatch released = new CountDownLatch(1);
  private volatile boolean holding;
  private final DiagnosticsThread daemon = new DiagnosticsThread(task -> {
    Thread thread = new Thread(() -> {
      if (holding) {
        OutboxRig.await(released);
      }
      task.run();
    }, DAEMON);
    thread.setDaemon(true);
    thread.setUncaughtExceptionHandler((on, failure) -> failedOn.add(on.getName() + " " + failure.getMessage()));
    return thread;
  });

  @Test
  void handsaThrowableOnaHelperThreadToTheDiagnosticsThread() throws InterruptedException {
    List<String> diedOn = new CopyOnWriteArrayList<>();
    Thread helper = new Thread(daemon.helper(() -> {
      throw new IllegalStateException("the helper failed");
    }), "drive-helper");
    helper.setUncaughtExceptionHandler((on, failure) -> diedOn.add(on.getName()));

    helper.start();
    helper.join();

    assertThat(failedOn.poll(WAIT_SECONDS, TimeUnit.SECONDS))
        .isEqualTo(DAEMON + " the helper failed");
    assertThat(diedOn)
        .isEmpty();
  }

  @Test
  void keepsAtMostItsBoundOfFailuresWhileItsThreadIsHeld() throws InterruptedException {
    holding = true;
    int offered = DiagnosticsThread.BOUND + 5;

    for (int failure = 0; failure < offered; failure++) {
      daemon.fail(new IllegalStateException("failure " + failure));
    }
    released.countDown();

    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS);
    while (failedOn.size() < DiagnosticsThread.BOUND && System.nanoTime() < deadline) {
      Thread.sleep(1);
    }
    assertThat(failedOn)
        .hasSize(DiagnosticsThread.BOUND)
        .doesNotContain(DAEMON + " failure " + DiagnosticsThread.BOUND);
  }
}
