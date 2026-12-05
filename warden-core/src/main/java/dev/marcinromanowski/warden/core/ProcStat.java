package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

record ProcStat(char state, long startTicks) {

  private static final int START_AFTER_THE_STATE = 19;

  static Optional<ProcStat> read(Path proc, long pid) {
    try {
      return parse(Files.readString(proc.resolve(String.valueOf(pid))
          .resolve("stat"), StandardCharsets.ISO_8859_1));
    } catch (IOException | RuntimeException unreadable) {
      return Optional.empty();
    }
  }

  static Optional<ProcStat> parse(String stat) {
    try {
      String[] afterTheName = stat.substring(stat.lastIndexOf(')') + 2)
          .trim()
          .split("\\s+");
      return Optional.of(new ProcStat(afterTheName[0].charAt(0), Long.parseLong(afterTheName[START_AFTER_THE_STATE])));
    } catch (RuntimeException unparsable) {
      return Optional.empty();
    }
  }

  boolean ended() {
    return state == 'Z' || state == 'X';
  }
}
