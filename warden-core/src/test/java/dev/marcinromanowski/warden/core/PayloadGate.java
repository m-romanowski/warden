package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.OutputStream;

final class PayloadGate {

  private PayloadGate() {
  }

  static void open(Process outer) {
    try {
      OutputStream input = outer.getOutputStream();
      input.write(1);
      input.flush();
    } catch (IOException ended) {
      System.out.println("OBSERVED gate of an ended outer " + ended.getMessage());
    }
  }
}
