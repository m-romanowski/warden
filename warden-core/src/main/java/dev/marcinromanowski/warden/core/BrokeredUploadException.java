package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.Serial;

final class BrokeredUploadException extends IOException {

  @Serial
  private static final long serialVersionUID = 1L;

  BrokeredUploadException() {
    super();
  }
}
