package dev.marcinromanowski.warden.core;

import java.time.Duration;

@FunctionalInterface
interface ScanPause {

  ScanPause SLEEPING = Thread::sleep;

  void pause(Duration pause) throws InterruptedException;
}
