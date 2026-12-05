package dev.marcinromanowski.warden.core;

record Destroy(Throwable failure, boolean byThisThread) {

  Throwable failureOfThisThread() {
    return byThisThread ? failure : null;
  }
}
