package dev.marcinromanowski.warden.core;

@FunctionalInterface
interface GuardActs {

  GuardActs SYSTEM = SandboxThreads::namedDaemonThread;

  Thread thread(String name, Runnable body);

  default void acted() {
  }
}
