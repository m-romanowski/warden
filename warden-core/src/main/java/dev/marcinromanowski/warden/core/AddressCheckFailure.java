package dev.marcinromanowski.warden.core;

import java.io.Serial;

final class AddressCheckFailure extends RuntimeException {

  @Serial
  private static final long serialVersionUID = 1L;

  private final String token;

  AddressCheckFailure(String token, String message) {
    super(message);
    this.token = token;
  }

  AddressCheckFailure(String token, String message, Throwable cause) {
    super(message, cause);
    this.token = token;
  }

  String token() {
    return token;
  }
}
