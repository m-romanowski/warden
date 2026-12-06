package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicInteger;

final class WrittenGate implements LaunchGate {

  private final LaunchGate real;
  private final Runnable beforeTheByte;
  private final Runnable afterTheByte;
  private final boolean withTheByte;
  private final AtomicInteger written = new AtomicInteger();

  private WrittenGate(LaunchGate real, Runnable beforeTheByte, Runnable afterTheByte, boolean withTheByte) {
    this.real = real;
    this.beforeTheByte = beforeTheByte;
    this.afterTheByte = afterTheByte;
    this.withTheByte = withTheByte;
  }

  WrittenGate(LaunchGate real) {
    this(real, () -> {}, () -> {}, true);
  }

  WrittenGate(LaunchGate real, Runnable afterTheByte) {
    this(real, () -> {}, afterTheByte, true);
  }

  static WrittenGate pausedBeforeTheByte(LaunchGate real, Runnable beforeTheByte) {
    return new WrittenGate(real, beforeTheByte, () -> {}, true);
  }

  static WrittenGate closedWithoutTheByte(LaunchGate real) {
    return new WrittenGate(real, () -> {}, () -> {}, false);
  }

  int written() {
    return written.get();
  }

  @Override
  public void dropTheLaunchersReader() {
    real.dropTheLaunchersReader();
  }

  @Override
  public void letGo() throws IOException {
    beforeTheByte.run();
    if (!withTheByte) {
      real.close();
      return;
    }
    real.letGo();
    written.incrementAndGet();
    afterTheByte.run();
  }

  @Override
  public void close() {
    real.close();
  }
}
