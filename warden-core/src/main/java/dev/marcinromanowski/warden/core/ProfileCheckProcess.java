package dev.marcinromanowski.warden.core;

record ProfileCheckProcess(Process process) implements AutoCloseable {

  @Override
  public void close() {
    if (process.isAlive()) {
      process.destroyForcibly();
    }
  }

}
