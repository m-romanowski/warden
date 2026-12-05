package dev.marcinromanowski.warden.core;

import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

record AppArmorSessionProfileNames(
    String sessionId,
    String bwrapProfile,
    String unprivilegedProfile,
    String sessionProfile
) {

  private static final String STACK_SEPARATOR = "//&";
  private static final String SUBPROFILE_SEPARATOR = "//";
  private static final String LABEL_MODE_OPENING = " (";
  private static final Pattern SESSION_ID = Pattern.compile("[0-9a-f]{32}");

  AppArmorSessionProfileNames {
    if (!isSessionId(Preconditions.nonBlank(sessionId, "sessionId"))) {
      throw new IllegalArgumentException("Session id must be 32 lowercase hex characters: " + sessionId);
    }
    Preconditions.nonBlank(bwrapProfile, "bwrapProfile");
    Preconditions.nonBlank(unprivilegedProfile, "unprivilegedProfile");
    Preconditions.nonBlank(sessionProfile, "sessionProfile");
  }

  static AppArmorSessionProfileNames forNewSession() {
    return of(UUID.randomUUID()
        .toString()
        .replace("-", ""));
  }

  static AppArmorSessionProfileNames of(String sessionId) {
    return new AppArmorSessionProfileNames(
        sessionId,
        "warden-bwrap-" + sessionId,
        "warden-unpriv-" + sessionId,
        "warden-sandbox-" + sessionId
    );
  }

  static boolean isSessionId(String candidate) {
    return SESSION_ID.matcher(candidate)
        .matches();
  }

  boolean carriedBy(String label) {
    String stripped = label.strip();
    int mode = stripped.lastIndexOf(LABEL_MODE_OPENING);
    String stack = mode < 0 ? stripped : stripped.substring(0, mode);
    return Arrays.stream(stack.split(STACK_SEPARATOR))
        .map(component -> component.split(SUBPROFILE_SEPARATOR, 2)[0])
        .anyMatch(profile -> profile.equals(bwrapProfile) || profile.equals(unprivilegedProfile) || profile.equals(sessionProfile));
  }

  String stackedLabel() {
    return List.of(bwrapProfile, unprivilegedProfile, sessionProfile)
        .stream()
        .sorted()
        .collect(Collectors.joining(STACK_SEPARATOR));
  }
}
