package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

final class InheritanceDecoys {

  static final String JVM_VALUE = "JVM-FAKE-DECOY-NOT-REAL-aaaa";
  static final String LISTED_VALUE = "LISTED-FAKE-DECOY-NOT-REAL-aaaa";
  static final String CALLER_VALUE = "CALLER-FAKE-DECOY-NOT-REAL-aaaa";
  static final String CALLER_MARKER = "CALLER_MARKER";
  static final List<String> PROXY_NAMES = List.of("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy");
  static final Set<String> LISTED = Set.of("PATH", "HOME", "USER", "LOGNAME", "TERM", "COLORTERM", "TZ", "LANG", "LANGUAGE", "LC_ALL",
      "LC_CTYPE", "LC_MESSAGES", "LC_COLLATE", "LC_NUMERIC", "LC_TIME", "LC_MONETARY");

  private static final Set<String> UNLISTED_NAMES = Set.of("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
      "KUBECONFIG", "KUBERNETES_SERVICE_HOST", "GITHUB_TOKEN", "GH_TOKEN", "HOMEBREW_GITHUB_API_TOKEN", "ANTHROPIC_API_KEY",
      "CLAUDE_CODE_OAUTH_TOKEN", "NPM_TOKEN", "DATABASE_URL", "SSH_AUTH_SOCK", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "DISPLAY",
      "NODE_OPTIONS", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy", "ALL_PROXY", "PATH_TOKEN", "USER_TOKEN", "LANGUAGES",
      "LC_PAPER", "LC_ALL_X", "TERMINFO", "path", "home", "user", "lang", "Path", "BASH_FUNC_x%%", "not-an.identifier");

  private InheritanceDecoys() {
  }

  static Map<String, String> listed(Path home) {
    Map<String, String> listed = new LinkedHashMap<>();
    LISTED.forEach(name -> listed.put(name, name.equals("LANG") || name.startsWith("LC_") ? "C.UTF-8" : LISTED_VALUE));
    listed.put("PATH", "/usr/bin:/bin");
    listed.put("HOME", home.toString());
    listed.put("TZ", "UTC");
    listed.put("LANGUAGE", "en");
    return listed;
  }

  static Map<String, String> unlisted() {
    Map<String, String> unlisted = new LinkedHashMap<>();
    UNLISTED_NAMES.forEach(name -> unlisted.put(name, JVM_VALUE));
    unlisted.put("JAVA_TOOL_OPTIONS", "-Dwarden.row=" + JVM_VALUE);
    unlisted.put("JDK_JAVA_OPTIONS", "-Dwarden.row.launcher=" + JVM_VALUE);
    unlisted.put("LD_LIBRARY_PATH", "/nonexistent-" + JVM_VALUE);
    unlisted.put("SHELL", "/nonexistent-" + JVM_VALUE);
    unlisted.put("TMPDIR", "/nonexistent-" + JVM_VALUE);
    unlisted.put("PWD", "/nonexistent-" + JVM_VALUE);
    unlisted.put("OLDPWD", "/nonexistent-" + JVM_VALUE);
    return unlisted;
  }

  static Map<String, String> callers() {
    return Map.of(CALLER_MARKER, CALLER_VALUE, "TERM", CALLER_VALUE);
  }

  static Map<String, String> macOsProxySet(String proxy) {
    Map<String, String> set = new LinkedHashMap<>();
    PROXY_NAMES.forEach(name -> set.put(name, proxy));
    set.put("NODE_USE_ENV_PROXY", "1");
    return set;
  }

  static Map<String, String> linuxProxySet(String proxy) {
    Map<String, String> set = macOsProxySet(proxy);
    set.put("NO_PROXY", "localhost,127.0.0.1,::1");
    set.put("no_proxy", "localhost,127.0.0.1,::1");
    return set;
  }

  static Set<String> unlistedMissingFrom(Set<String> held) {
    Set<String> missing = new TreeSet<>(unlisted()
        .keySet());
    missing.removeAll(held);
    return missing;
  }
}
