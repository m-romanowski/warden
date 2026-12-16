package dev.marcinromanowski.warden.core;

import java.time.Duration;

interface MacOsShutdownEntry {

  void closeAtShutdown();

  Duration shutdownWait();
}
