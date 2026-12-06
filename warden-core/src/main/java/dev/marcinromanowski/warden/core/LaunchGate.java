package dev.marcinromanowski.warden.core;

import java.io.IOException;

interface LaunchGate extends AutoCloseable {

  void dropTheLaunchersReader();

  void letGo() throws IOException;

  @Override
  void close();
}
