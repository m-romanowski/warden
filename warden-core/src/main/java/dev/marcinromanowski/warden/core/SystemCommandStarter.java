package dev.marcinromanowski.warden.core;

import java.io.IOException;

@FunctionalInterface
interface SystemCommandStarter {
  Process start(ProcessBuilder builder) throws IOException;
}
