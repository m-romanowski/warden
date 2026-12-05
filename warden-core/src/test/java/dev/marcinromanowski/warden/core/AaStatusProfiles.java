package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class AaStatusProfiles {

  private static final Pattern PROFILES_OBJECT = Pattern.compile("\"profiles\"\\s*:\\s*\\{(.*?)\\}", Pattern.DOTALL);
  private static final Pattern ENTRY = Pattern.compile("\"((?:[^\"\\\\]|\\\\.)*)\"\\s*:\\s*\"([^\"]*)\"");

  private AaStatusProfiles() {
  }

  static Map<String, String> parse(String json) {
    assertThat(json)
        .containsPattern(PROFILES_OBJECT);
    Matcher object = PROFILES_OBJECT.matcher(json);
    object.find();
    Map<String, String> profiles = new LinkedHashMap<>();
    Matcher entry = ENTRY.matcher(object.group(1));
    while (entry.find()) {
      profiles.put(entry.group(1)
          .replace("\\/", "/"), entry.group(2));
    }
    return Map.copyOf(profiles);
  }
}
