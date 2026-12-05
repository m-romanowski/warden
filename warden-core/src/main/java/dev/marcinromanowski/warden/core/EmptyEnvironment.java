package dev.marcinromanowski.warden.core;

import java.util.List;

final class EmptyEnvironment {

  private EmptyEnvironment() {
  }

  static ProcessBuilder builderFor(List<String> command) {
    ProcessBuilder builder = new ProcessBuilder(command);
    builder.environment()
        .clear();
    return builder;
  }
}
