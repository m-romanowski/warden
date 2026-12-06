package dev.marcinromanowski.warden.core;

final class LateForceProcess extends StubProcess {
  private long forcedDeadline = Long.MAX_VALUE;

  @Override
  public Process destroyForcibly() {
    if (forced++ == 0) {
      forcedDeadline = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(25);
    }
    return this;
  }

  @Override
  public boolean isAlive() {
    return alive && System.nanoTime() < forcedDeadline;
  }
}
