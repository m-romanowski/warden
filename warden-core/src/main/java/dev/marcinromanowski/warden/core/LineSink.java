package dev.marcinromanowski.warden.core;

import java.util.function.Consumer;

interface LineSink {

  void attended(String line);

  void unattended(String line);

  static LineSink over(Consumer<String> consumer) {
    return new LineSink() {
      @Override
      public void attended(String line) {
        consumer.accept(line);
      }

      @Override
      public void unattended(String line) {
        UnattendedDiagnostics.handToThread(() -> consumer.accept(line));
      }
    };
  }
}
