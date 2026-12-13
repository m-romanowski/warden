package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.Decision;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;

final class BlockingCancel extends CompletableFuture<Decision> {

  private final List<Thread> cancelledOn;
  private final CountDownLatch cancelEntered;
  private final CountDownLatch releaseCancel;

  BlockingCancel(List<Thread> cancelledOn, CountDownLatch cancelEntered, CountDownLatch releaseCancel) {
    this.cancelledOn = cancelledOn;
    this.cancelEntered = cancelEntered;
    this.releaseCancel = releaseCancel;
  }

  @Override
  public boolean cancel(boolean mayInterruptIfRunning) {
    cancelledOn.add(Thread.currentThread());
    cancelEntered.countDown();
    OutboxRig.await(releaseCancel);
    return super.cancel(mayInterruptIfRunning);
  }
}
