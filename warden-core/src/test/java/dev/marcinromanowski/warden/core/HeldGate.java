package dev.marcinromanowski.warden.core;

import java.io.IOException;

final class HeldGate implements LaunchGate {

  private final LaunchGate real;

  HeldGate(LaunchGate real) {
    this.real = real;
  }

  @Override
  public void dropTheLaunchersReader() {
    real.dropTheLaunchersReader();
  }

  @Override
  public void letGo() throws IOException {
    real.letGo();
  }

  @Override
  public void close() {
  }

  void closeTheGate() {
    real.close();
  }
}
