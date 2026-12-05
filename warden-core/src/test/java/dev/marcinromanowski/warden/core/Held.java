package dev.marcinromanowski.warden.core;

import java.io.Closeable;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

final class Held implements Closeable {

  private final List<Closeable> held = new ArrayList<>();

  <T extends Closeable> T add(T resource) {
    held.add(resource);
    return resource;
  }

  @Override
  public void close() throws IOException {
    IOException first = null;
    for (Closeable each : held.reversed()) {
      try {
        each.close();
      } catch (IOException failure) {
        if (first == null) {
          first = failure;
        }
      }
    }
    if (first != null) {
      throw first;
    }
  }
}
