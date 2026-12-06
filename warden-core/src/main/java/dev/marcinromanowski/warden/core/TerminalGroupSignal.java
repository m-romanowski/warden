package dev.marcinromanowski.warden.core;

interface TerminalGroupSignal extends AutoCloseable {
  void verify();

  void resume();

  @Override
  void close();
}
