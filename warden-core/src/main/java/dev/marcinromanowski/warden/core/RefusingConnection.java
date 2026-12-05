package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executor;
import org.eclipse.jetty.io.AbstractConnection;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.thread.Scheduler;

final class RefusingConnection extends AbstractConnection {

  private static final byte[] REFUSAL = "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
      .getBytes(StandardCharsets.US_ASCII);

  private final Scheduler scheduler;
  private final SessionBudget budget;
  private final String line;

  RefusingConnection(EndPoint endPoint, Executor executor, Scheduler scheduler, SessionBudget budget, String line) {
    super(endPoint, executor);
    this.scheduler = Preconditions.nonNull(scheduler, "scheduler");
    this.budget = Preconditions.nonNull(budget, "budget");
    this.line = Preconditions.nonNull(line, "line");
  }

  @Override
  public void onOpen() {
    super.onOpen();
    budget.write(line);
    EndPoint endPoint = getEndPoint();
    endPoint.write(Callback.from(this::drain, endPoint::close), ByteBuffer.wrap(REFUSAL));
  }

  @Override
  public void onFillable() {
    EndPoint endPoint = getEndPoint();
    endPoint.close();
  }

  private void drain() {
    InputDrain drain = new InputDrain(getEndPoint(), scheduler, null);
    drain.start();
  }
}
