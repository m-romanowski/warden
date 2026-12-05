package dev.marcinromanowski.warden.api;

import java.util.Collections;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

final class InheritedEnvironment {

  static final Set<String> DEFAULT = Set.of(
      "PATH",
      "HOME",
      "USER",
      "LOGNAME",
      "TERM",
      "COLORTERM",
      "TZ",
      "LANG",
      "LANGUAGE",
      "LC_ALL",
      "LC_CTYPE",
      "LC_MESSAGES",
      "LC_COLLATE",
      "LC_NUMERIC",
      "LC_TIME",
      "LC_MONETARY"
  );

  private static final Pattern NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_]*");
  private static final String PROXY_SUFFIX = "_proxy";
  private static final String WORKING_DIRECTORY = "PWD";
  private static final String MACOS_LOADER_PREFIX = "DYLD_";
  private static final String MACOS_STACK_LOGGING_PREFIX = "MallocStackLogging";
  private static final String LOADER_REASON = "on macOS the program that applies the sandbox would load what it names before the"
      + " sandbox holds";
  private static final String STACK_LOGGING_REASON = "on macOS the program that applies the sandbox would write its allocation log"
      + " where it names before the sandbox holds";

  private InheritedEnvironment() {
  }

  static Set<String> defaultAnd(Set<String> named) {
    return defaultAnd(named, onMacOs());
  }

  static Set<String> defaultAnd(Set<String> named, boolean onMacOs) {
    Set<String> inherited = new TreeSet<>(DEFAULT);
    for (String name : Preconditions.nonNull(named, "inheritedEnvironmentVariables")) {
      inherited.add(inheritable(Preconditions.nonNull(name, "inherited environment variable name"), onMacOs));
    }
    return Collections.unmodifiableSet(inherited);
  }

  static boolean onMacOs() {
    return System.getProperty("os.name")
        .toLowerCase(Locale.ROOT)
        .startsWith("mac");
  }

  static Optional<String> refusalOnMacOs(String name) {
    if (name.startsWith(MACOS_LOADER_PREFIX)) {
      return Optional.of(LOADER_REASON);
    }
    if (name.startsWith(MACOS_STACK_LOGGING_PREFIX)) {
      return Optional.of(STACK_LOGGING_REASON);
    }
    return Optional.empty();
  }

  static boolean isExactName(String name) {
    return NAME.matcher(name)
        .matches();
  }

  private static String inheritable(String name, boolean onMacOs) {
    if (!isExactName(name)) {
      throw new IllegalArgumentException("cannot inherit one of the names given, which is not shown because it may be a value: names are"
          + " exact, letters, digits and underscores, not starting with a digit. Name each variable");
    }
    if (name.toLowerCase(Locale.ROOT)
        .endsWith(PROXY_SUFFIX)) {
      throw new IllegalArgumentException("cannot inherit " + name + ": the sandbox reaches the network through warden's own proxy only,"
          + " so no proxy variable of this JVM is passed on");
    }
    if (name.equals(WORKING_DIRECTORY)) {
      throw new IllegalArgumentException("cannot inherit " + name + ": it names this JVM's directory and not the sandboxed process's."
          + " Set workingDirectory");
    }
    Optional<String> refusal = onMacOs ? refusalOnMacOs(name) : Optional.empty();
    if (refusal.isPresent()) {
      throw new IllegalArgumentException("cannot inherit " + name + ": " + refusal.get());
    }
    return name;
  }
}
