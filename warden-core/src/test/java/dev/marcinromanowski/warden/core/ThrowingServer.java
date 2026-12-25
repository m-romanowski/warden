package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.thread.Scheduler;

final class ThrowingServer extends Server {

  private final OneThrow throwing;

  ThrowingServer(OneThrow throwing, Scheduler scheduler) {
    super(null, scheduler, null);
    this.throwing = throwing;
  }

  @Override
  public boolean handle(Request request, Response response, Callback callback) throws Exception {
    return super.handle(request, new Response.Wrapper(request, response) {
      @Override
      public void write(boolean last, ByteBuffer bytes, Callback written) {
        throwing.reached(last ? ThrowsAt.THE_LAST_WRITE : bytes.hasRemaining() ? ThrowsAt.THE_BATCHS_WRITE : ThrowsAt.THE_HEADS_WRITE);
        super.write(last, bytes, written);
      }
    }, callback);
  }
}
