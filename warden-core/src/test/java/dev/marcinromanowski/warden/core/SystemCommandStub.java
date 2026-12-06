package dev.marcinromanowski.warden.core;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

final class SystemCommandStub extends StubProcess {
  byte[] output = new byte[0];
  final CountDownLatch read = new CountDownLatch(1);
  boolean backpressure;

  @Override
  public InputStream getInputStream() {
    read.countDown();
    return new ByteArrayInputStream(output);
  }

  @Override
  public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
    if (backpressure && !read.await(100, TimeUnit.MILLISECONDS)) {
      return false;
    }
    return super.waitFor(timeout, unit);
  }
}
