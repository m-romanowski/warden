package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

final class ServicePayloadSource {

  private ServicePayloadSource() {}

  static String read(String name) {
    try (InputStream source = ServicePayloadSource.class.getResourceAsStream("/service-payloads/" + name)) {
      return new String(Objects.requireNonNull(source, name)
          .readAllBytes(), StandardCharsets.UTF_8);
    } catch (IOException failure) {
      throw new UncheckedIOException("could not read service payload " + name, failure);
    }
  }
}
