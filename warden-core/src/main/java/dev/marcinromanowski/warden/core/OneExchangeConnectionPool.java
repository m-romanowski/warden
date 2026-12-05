package dev.marcinromanowski.warden.core;

import org.eclipse.jetty.client.Connection;
import org.eclipse.jetty.client.Destination;
import org.eclipse.jetty.client.DuplexConnectionPool;
import org.eclipse.jetty.client.transport.HttpDestination;

final class OneExchangeConnectionPool extends DuplexConnectionPool {

  private final HttpDestination destination;
  private final Runnable beforeClaim;

  OneExchangeConnectionPool(Destination destination, int maxConnections) {
    this(destination, maxConnections, OneExchangeConnectionPool::unheld);
  }

  OneExchangeConnectionPool(Destination destination, int maxConnections, Runnable beforeClaim) {
    super(destination, maxConnections);
    this.destination = (HttpDestination) destination;
    this.beforeClaim = Preconditions.nonNull(beforeClaim, "beforeClaim");
    setMaxUsage(1);
  }

  @Override
  protected void proceed() {
    super.proceed();
    while (destination.getQueuedRequestCount() == 0) {
      beforeClaim.run();
      Connection unused = activate();
      if (unused == null) {
        return;
      }
      if (remove(unused)) {
        unused.close();
      }
    }
  }

  private static void unheld() {
    return;
  }
}
