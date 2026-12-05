package dev.marcinromanowski.warden.core;

import java.util.ArrayList;
import java.util.List;

final class BufferedLines {

  private final List<DiagnosticLine> lines = new ArrayList<>();
  private final int cap;
  private int dropped;

  BufferedLines(int cap) {
    this.cap = cap;
  }

  void add(DiagnosticLine line) {
    if (lines.size() < cap) {
      lines.add(line);
    } else {
      dropped++;
    }
  }

  List<DiagnosticLine> lines() {
    return lines;
  }

  int dropped() {
    return dropped;
  }
}
