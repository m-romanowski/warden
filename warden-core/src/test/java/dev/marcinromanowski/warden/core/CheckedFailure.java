package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.Serial;

final class CheckedFailure extends IOException {

  @Serial
  private static final long serialVersionUID = 1L;

  CheckedFailure(String message) {
    super(message);
  }

  void throwUndeclared() {
    CheckedFailure.<RuntimeException>undeclared(this);
  }

  @SuppressWarnings("unchecked")
  private static <E extends Throwable> void undeclared(Throwable failure) throws E {
    throw (E) failure;
  }
}
