package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

final class MacOsProcessGroup {
  private static final String SHIM = loadShim();
  private static final List<String> STARTUP_VARIABLES = List.of(
      "PERL_UNICODE", "PERL_HASH_SEED", "PERL_PERTURB_KEYS", "PERL_BADLANG", "PERL_SIGNALS", "PERL_HASH_SEED_DEBUG");

  private MacOsProcessGroup() {}

  static List<String> wrap(List<String> command, Map<String, String> environment, String endpoint) {
    return wrap(command, environment, endpoint, TerminalMode.NONE);
  }

  static List<String> wrap(List<String> command, Map<String, String> environment, String endpoint, TerminalMode mode) {
    return wrap(command, environment, endpoint, mode, Duration.ofSeconds(10));
  }

  static List<String> wrap(List<String> command, Map<String, String> environment, String endpoint, TerminalMode mode,
      Duration timeout) {
    String seed = java.util.UUID.randomUUID()
        .toString()
        .replace("-", "");
    String assignments = "PERL_UNICODE=0 PERL_HASH_SEED=" + seed
        + " PERL_PERTURB_KEYS=0 PERL_BADLANG=0 PERL_SIGNALS=safe PERL_HASH_SEED_DEBUG=0 ";
    StringBuilder split = new StringBuilder(assignments);
    split.append("/usr/bin/perl -t -X -f -C0 -e ");
    split.append(quoteSplitArgument(SHIM));
    split.append(" -- ");
    split.append(STARTUP_VARIABLES.size());
    StringBuilder presence = new StringBuilder();
    for (String key : STARTUP_VARIABLES) {
      split.append(" x${");
      split.append(key);
      split.append('}');
      presence.append(environment.containsKey(key) ? '1' : '0');
    }
    String startupMillis = Long.toString(Math.max(1, timeout.toMillis()));
    List<String> grouped = new ArrayList<>(List.of("/usr/bin/env", "-S", split.toString(), endpoint, mode.name(), startupMillis,
        String.join(",", STARTUP_VARIABLES), presence.toString()));
    grouped.addAll(command);
    return grouped;
  }

  private static String quoteSplitArgument(String value) {
    return "\"" + value.replace("\\", "\\\\")
        .replace("\"", "\\\"")
        .replace("$", "\\$")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t") + "\"";
  }

  private static String loadShim() {
    try (var input = MacOsProcessGroup.class.getResourceAsStream("macos-session-monitor.pl")) {
      if (input == null) {
        throw new SandboxEstablishmentException("macOS process monitor resource is missing");
      }
      return new String(input.readAllBytes(), StandardCharsets.UTF_8);
    } catch (java.io.IOException failure) {
      throw new SandboxEstablishmentException("macOS process monitor resource cannot be read", failure);
    }
  }

}
