package dev.marcinromanowski.warden.core;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.eclipse.jetty.client.Request;
import org.eclipse.jetty.io.Content;

class RecordingRequestBody implements Request.Content {

  final List<Throwable> failures = new ArrayList<>();
  final AtomicInteger reads = new AtomicInteger();
  final AtomicInteger demands = new AtomicInteger();

  @Override
  public Content.Chunk read() {
    reads.incrementAndGet();
    return failures.isEmpty() ? null : Content.Chunk.from(failures.getFirst(), true);
  }

  @Override
  public void demand(Runnable demandCallback) {
    demands.incrementAndGet();
  }

  @Override
  public void fail(Throwable failure) {
    fail(failure, true);
  }

  @Override
  public void fail(Throwable failure, boolean last) {
    failures.add(failure);
  }

  @Override
  public String getContentType() {
    return null;
  }

  @Override
  public long getLength() {
    return -1;
  }
}
