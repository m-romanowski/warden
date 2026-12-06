package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.List;

record MacOsSessionSignature(List<Path> paths, List<Integer> answers) {
  static final int BITS = 64;

  MacOsSessionSignature {
    paths = List.copyOf(paths);
    answers = List.copyOf(answers);
    if (paths.size() != BITS || answers.size() != BITS || answers.stream()
        .anyMatch(bit -> bit != 0 && bit != 1)) {
      throw new IllegalArgumentException("A macOS session signature requires 64 binary read decisions");
    }
  }

  String clauses() {
    StringBuilder result = new StringBuilder();
    for (int index = 0; index < BITS; index++) {
      String literal = SbplString.literal(paths.get(index)
          .toString());
      result.append(answers.get(index) == 0 ? "(allow" : "(deny");
      result.append(" file-read-data (literal ")
          .append(literal)
          .append("))\n");
      result.append("(deny file-write* (literal ")
          .append(literal)
          .append("))\n");
    }
    return result.toString();
  }
}
