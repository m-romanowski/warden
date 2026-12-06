package dev.marcinromanowski.warden.core;

import java.io.IOException;

@FunctionalInterface
interface MacOsMonitorStarter {
  Process start(ProcessBuilder builder) throws IOException;
}
