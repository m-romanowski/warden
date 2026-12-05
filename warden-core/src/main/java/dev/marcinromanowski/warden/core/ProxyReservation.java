package dev.marcinromanowski.warden.core;

final class ProxyReservation implements AutoCloseable {

  private final ProxyBudgetLedger ledger;
  private final long threads;
  private final int counted;
  private long descriptors;
  private boolean released;

  ProxyReservation(ProxyBudgetLedger ledger, long descriptors, long threads, int counted) {
    this.ledger = Preconditions.nonNull(ledger, "ledger");
    this.descriptors = descriptors;
    this.threads = threads;
    this.counted = counted;
  }

  synchronized void trueUp(int held) {
    if (released) {
      return;
    }
    long more = (long) held - counted;
    ledger.trueUp(more, counted, held);
    descriptors += more;
  }

  @Override
  public synchronized void close() {
    if (released) {
      return;
    }
    released = true;
    ledger.release(descriptors, threads);
  }
}
