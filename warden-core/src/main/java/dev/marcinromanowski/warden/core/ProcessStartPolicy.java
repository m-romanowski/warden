package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.nio.file.Path;
import java.util.List;

final class ProcessStartPolicy {

  static final String PROPERTY = "warden.processStart";
  static final String REFUSE = "refuse";

  private ProcessStartPolicy() {
  }

  static void refuseWhereForbidden(Class<?> site, List<String> command) {
    if (REFUSE.equals(System.getProperty(PROPERTY))) {
      throw new SandboxEstablishmentException(
          PROPERTY + "=" + REFUSE + " forbids " + site.getSimpleName() + " starting " + Path.of(command.getFirst())
              .getFileName()
      );
    }
  }
}
