package dev.marcinromanowski.warden.core;

import java.io.Serial;

final class LineWrittenException extends IllegalStateException {

  @Serial
  private static final long serialVersionUID = 1L;

  LineWrittenException(Throwable cause) {
    super("the exchange's line is already written", cause);
  }
}
