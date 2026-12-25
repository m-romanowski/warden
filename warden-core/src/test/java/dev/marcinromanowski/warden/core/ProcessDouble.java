package dev.marcinromanowski.warden.core;

abstract class ProcessDouble extends Process {

  @Override
  public final ProcessHandle toHandle() {
    return new ProcessDoubleHandle(this::pid, this::handleAlive, this::handleKilled);
  }

  protected boolean handleAlive() {
    return isAlive();
  }

  protected boolean handleKilled() {
    throw ProcessDoubleHandle.unanswered();
  }
}
