package dev.marcinromanowski.warden.kernelguard;

import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

public final class KernelTools {

  public static final List<String> NAMES = List.of("sandbox-exec", "bwrap", "aa-exec", "sudo", "apparmor_parser");

  private static final Pattern NAMED_AS_A_WORD = Pattern.compile(
      "(?<![A-Za-z0-9_.-])(" + NAMES.stream()
          .map(Pattern::quote)
          .collect(Collectors.joining("|")) + ")(?![A-Za-z0-9_.-])",
      Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE
  );

  private KernelTools() {
  }

  public static Optional<String> namedIn(String text) {
    Matcher named = NAMED_AS_A_WORD.matcher(text);
    if (!named.find()) {
      return Optional.empty();
    }
    String spelling = named.group(1);
    return Optional.of(NAMES.stream()
        .filter(tool -> tool.equalsIgnoreCase(spelling))
        .findFirst()
        .orElse(spelling));
  }
}
