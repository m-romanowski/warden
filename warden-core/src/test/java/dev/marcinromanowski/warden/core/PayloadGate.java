package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;

final class PayloadGate {

  private PayloadGate() {
  }

  static void open(BwrapSession session) {
    try (OutputStream gate = Files.newOutputStream(session.toolsDirectory()
        .resolve(FifoLaunchGate.FILE_NAME), StandardOpenOption.WRITE)) {
      gate.write(1);
      gate.flush();
    } catch (IOException ended) {
      System.out.println("OBSERVED gate of an ended outer " + ended.getMessage());
    }
  }
}
