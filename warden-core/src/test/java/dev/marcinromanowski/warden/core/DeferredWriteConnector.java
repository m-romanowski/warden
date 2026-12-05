package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.SocketChannel;
import java.util.concurrent.TimeUnit;
import org.eclipse.jetty.io.ManagedSelector;
import org.eclipse.jetty.io.SocketChannelEndPoint;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.thread.Scheduler;

final class DeferredWriteConnector extends ServerConnector {

  private static final long DEFERRED_WRITE_MILLIS = 300;

  DeferredWriteConnector(Server server, SessionBudget budget) {
    super(server, new Utf8HostConnectionFactory(new HttpConfiguration(), budget));
  }

  @Override
  protected SocketChannelEndPoint newEndPoint(SocketChannel channel, ManagedSelector selector, SelectionKey key) {
    SocketChannelEndPoint endPoint = new SocketChannelEndPoint(channel, selector, key, getScheduler()) {
      @Override
      public void write(Callback callback, ByteBuffer... buffers) {
        Scheduler scheduler = getScheduler();
        scheduler.schedule(() -> writeNow(callback, buffers), DEFERRED_WRITE_MILLIS, TimeUnit.MILLISECONDS);
      }

      private void writeNow(Callback callback, ByteBuffer... buffers) {
        super.write(callback, buffers);
      }
    };
    endPoint.setIdleTimeout(getIdleTimeout());
    return endPoint;
  }
}
