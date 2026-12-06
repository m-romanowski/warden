package dev.marcinromanowski.warden.core;

import java.util.List;

final class SeatbeltArgv {

  private static final String DEFINITION = "-D";

  private SeatbeltArgv() {
  }

  static String flag(List<String> wrapped) {
    return wrapped.get(flagAt(wrapped));
  }

  static String profile(List<String> wrapped) {
    return wrapped.get(flagAt(wrapped) + 1);
  }

  private static int flagAt(List<String> wrapped) {
    int at = 1;
    while (wrapped.get(at)
        .equals(DEFINITION)) {
      at += 2;
    }
    return at;
  }
}
