package dev.marcinromanowski.warden.core;

abstract class ProcessDouble extends Process {

  @Override
  public final ProcessHandle toHandle() {
    return new ProcessDoubleHandle(this::pid, this::handleAlive);
  }

  protected boolean handleAlive() {
    return isAlive();
  }
}
