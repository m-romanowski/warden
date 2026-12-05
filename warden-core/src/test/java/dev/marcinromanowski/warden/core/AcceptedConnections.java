package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.channels.SelectableChannel;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.eclipse.jetty.io.SelectorManager;
import org.eclipse.jetty.server.AbstractConnector;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.Server;

final class AcceptedConnections implements SelectorManager.AcceptListener {

  private static final long WAIT_MILLIS = 5_000;
  private static final long POLL_MILLIS = 1;

  private final AtomicInteger accepted = new AtomicInteger();
  private int opened;

  private AcceptedConnections() {
  }

  static AcceptedConnections countedOn(Server server) {
    AcceptedConnections counting = new AcceptedConnections();
    for (Connector each : server.getConnectors()) {
      AbstractConnector listening = (AbstractConnector) each;
      SelectorManager selectors = listening.getBean(SelectorManager.class);
      if (selectors != null) {
        selectors.addEventListener(counting);
      }
    }
    return counting;
  }

  @Override
  public void onAccepting(SelectableChannel channel) {
    accepted.incrementAndGet();
  }

  <T> T next(ConnectionOpening<T> opening) throws IOException, InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(WAIT_MILLIS);
    while (accepted.get() < opened) {
      if (System.nanoTime() > deadline) {
        throw new IllegalStateException("the proxy accepted " + accepted.get() + " of the " + opened + " connections opened");
      }
      Thread.sleep(POLL_MILLIS);
    }
    T connection = opening.open();
    opened++;
    return connection;
  }
}
