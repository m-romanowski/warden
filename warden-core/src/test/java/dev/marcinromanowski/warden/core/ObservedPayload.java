package dev.marcinromanowski.warden.core;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Optional;

record ObservedPayload(Optional<Integer> exit, Map<String, byte[]> environment, Optional<String> directory) {

  String variable(String name) {
    return Optional.ofNullable(environment.get(name))
        .map(value -> new String(value, StandardCharsets.UTF_8))
        .orElse("absent");
  }
}
