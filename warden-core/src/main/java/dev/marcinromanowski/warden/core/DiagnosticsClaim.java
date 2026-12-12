package dev.marcinromanowski.warden.core;

final class DiagnosticsClaim {

  private int held;

  void hold() {
    held++;
  }

  boolean releasedLast() {
    held--;
    return held == 0;
  }
}
