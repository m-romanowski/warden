package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Path;

final class UnresolvableTarget extends RuntimeException {

  private final transient Path component;

  UnresolvableTarget(Path component, IOException cause) {
    super(cause);
    this.component = component;
  }

  Path component() {
    return component;
  }
}
