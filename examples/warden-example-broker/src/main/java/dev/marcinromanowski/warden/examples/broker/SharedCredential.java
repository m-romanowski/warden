package dev.marcinromanowski.warden.examples.broker;

import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;

final class SharedCredential {

  private final Supplier<CompletableFuture<String>> renewal;
  private CompletableFuture<String> renewed;

  SharedCredential(Supplier<CompletableFuture<String>> renewal) {
    this.renewal = renewal;
  }

  synchronized CompletableFuture<String> current() {
    if (renewed == null || renewed.isCompletedExceptionally()) {
      renewed = renewal.get();
    }
    return renewed;
  }
}
