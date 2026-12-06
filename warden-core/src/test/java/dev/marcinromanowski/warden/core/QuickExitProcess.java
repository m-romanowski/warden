package dev.marcinromanowski.warden.core;

final class QuickExitProcess extends StubProcess {
  private long deadline = Long.MAX_VALUE;

  @Override
  public void destroy() {
    deadline = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(10);
  }

  @Override
  public boolean isAlive() {
    return System.nanoTime() < deadline;
  }
}
