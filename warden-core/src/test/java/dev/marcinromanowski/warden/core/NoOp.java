package dev.marcinromanowski.warden.core;

final class NoOp {

  private NoOp() {
  }

  static <T> void ignore(T ignored) {
  }

  static <A, B> void ignore(A first, B second) {
  }
}
