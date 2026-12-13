package dev.marcinromanowski.warden.core;

import java.util.function.Consumer;

record ProxySinks(Consumer<String> payload, Consumer<String> event) {

  ProxySinks {
    Preconditions.nonNull(payload, "payload");
    Preconditions.nonNull(event, "event");
  }

  static ProxySinks over(Consumer<String> diagnostics) {
    Preconditions.nonNull(diagnostics, "diagnostics");
    return new ProxySinks(new UnattendedDiagnostics(diagnostics), diagnostics);
  }
}
