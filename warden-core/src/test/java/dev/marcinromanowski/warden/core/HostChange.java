package dev.marcinromanowski.warden.core;

import java.io.IOException;

@FunctionalInterface
interface HostChange {

  void make() throws IOException;
}
