package dev.marcinromanowski.warden.core;

import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class WrittenLine {

  private static final Pattern STATUS = Pattern.compile(" (?:refused=|failed-after-head )(\\d{3}) ");

  private WrittenLine() {
  }

  static boolean terminal(String line) {
    return statusNamed(line)
        .isPresent() || line.contains(" failed-without-answer ");
  }

  static Optional<String> statusNamed(String line) {
    Matcher status = STATUS.matcher(line + " ");
    if (status.find()) {
      return Optional.of(status.group(1));
    }
    if (line.contains(" decision=DENY") || line.contains(" refused=address-rule ")) {
      return Optional.of("403");
    }
    if (line.contains(" refused=unforwardable")) {
      return Optional.of("400");
    }
    return line.contains(" refused=private-or-local-address ") ? Optional.of("502") : Optional.empty();
  }

  static boolean cut(String line) {
    return line.contains(" failed-after-head ");
  }
}
