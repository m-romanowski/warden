package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

record GeneratedPolicyHelper(Path root, Path helper, Path policy, Path store, Path profiles) implements AutoCloseable {

  static final Path INSTALLED_PARSER = Path.of("/usr/sbin/apparmor_parser");
  static final Path INSTALLED_PROFILES = Path.of("/sys/kernel/security/apparmor/profiles");
  static final Path INSTALLED_SYSTEMD_RUN = Path.of("/usr/bin/systemd-run");
  static final List<String> FRESH_PID_NAMESPACE = List.of("/usr/bin/unshare", "--pid", "--fork", "--mount-proc", "--kill-child");

  static final String PROFILES_PLACEHOLDER = "@PROFILES@";

  private static final String STAGED = "cat > \"$STAGED_HELPER\" <<HELPER\n";
  private static final String APPENDED = "cat >> \"$STAGED_HELPER\" <<'HELPER'\n";
  private static final String END = "\nHELPER\n";
  private static final Duration RUN_LIMIT = Duration.ofSeconds(120);

  static GeneratedPolicyHelperBuilder in(Path scratch) {
    return new GeneratedPolicyHelperBuilder(scratch);
  }

  static String installScript() throws IOException {
    return Files.readString(Path.of(System.getProperty("user.dir"))
        .resolveSibling("scripts")
        .resolve("install-apparmor-policy.sh"));
  }

  static String rendered(String script, Map<String, String> baked, Map<String, String> seams) {
    int staged = script.indexOf(STAGED) + STAGED.length();
    String header = script.substring(staged, script.indexOf(END, staged));
    int appended = script.indexOf(APPENDED) + APPENDED.length();
    String body = script.substring(appended, script.indexOf(END, appended));
    for (Map.Entry<String, String> value : baked.entrySet()) {
      header = header.replace("$" + value.getKey(), value.getValue());
    }
    if (header.contains("$")) {
      throw new IllegalStateException("the helper header bakes a value this fixture does not name: " + header);
    }
    for (Map.Entry<String, String> seam : seams.entrySet()) {
      int found = body.indexOf(seam.getKey());
      if (found < 0 || body.indexOf(seam.getKey(), found + 1) >= 0) {
        throw new IllegalStateException("the seam target is not in the helper exactly once: " + seam.getKey());
      }
      body = body.replace(seam.getKey(), seam.getValue());
    }
    return header + "\n" + body + "\n";
  }

  static String fakeParserScript(Path list, Duration loadDelay) {
    return "#!/bin/sh\n"
        + "list='" + list + "'\n"
        + "names() { /usr/bin/sed -n 's/^profile \\([^ ]*\\) .*/\\1/p' \"$1\"; }\n"
        + "case \"$1\" in\n"
        + "  -N) names \"$2\" ;;\n"
        + "  -K)\n"
        + "    /bin/sleep " + seconds(loadDelay) + "\n"
        + "    for name in $(names \"$3\"); do /usr/bin/grep -q \"^$name \" \"$list\" && exit 239; done\n"
        + "    for name in $(names \"$3\"); do echo \"$name (enforce)\" >> \"$list\"; done ;;\n"
        + "  -R) for name in $(names \"$2\"); do /usr/bin/sed -i \"/^$name /d\" \"$list\"; done ;;\n"
        + "esac\n";
  }

  static String handingOffParserScript(Duration loadDelay) {
    return "#!/bin/sh\n"
        + "case \" $* \" in *\" -a \"*) /bin/sleep " + seconds(loadDelay) + " ;; esac\n"
        + "exec " + INSTALLED_PARSER + " \"$@\"\n";
  }

  private static String seconds(Duration delay) {
    return delay.toMillis() / 1000 + "." + String.format("%03d", delay.toMillis() % 1000);
  }

  void list(String sessionId) throws IOException {
    StringBuilder lines = new StringBuilder();
    for (String kind : List.of("bwrap", "unpriv", "denies", "sandbox")) {
      lines.append("warden-")
          .append(kind)
          .append('-')
          .append(sessionId)
          .append(" (enforce)\n");
    }
    Files.writeString(profiles, lines.toString());
  }

  boolean listed(String sessionId) throws IOException {
    return Files.readString(profiles)
        .contains("-" + sessionId + " ");
  }

  Path origin(String sessionId) {
    return policy.resolve(sessionId + ".origin");
  }

  Path lock(String sessionId) {
    return policy.resolve("locks")
        .resolve(sessionId);
  }

  List<Path> workDirectories() throws IOException {
    try (Stream<Path> entries = Files.list(policy)) {
      return entries.filter(entry -> entry.getFileName()
              .toString()
              .startsWith("session."))
          .toList();
    }
  }

  HelperRun run(List<String> wrapper, String body, String... arguments) throws IOException {
    return HelperRun.finished(start(wrapper, body, arguments), RUN_LIMIT);
  }

  StartedHelperRun start(List<String> wrapper, String body, String... arguments) throws IOException {
    List<String> command = new ArrayList<>(List.of("/usr/bin/sudo", "-n"));
    command.addAll(wrapper);
    command.add(helper.toString());
    command.addAll(List.of(arguments));
    return HelperRun.start(root, command, body);
  }

  static String newSessionId() {
    return UUID.randomUUID()
        .toString()
        .replace("-", "");
  }

  @Override
  public void close() throws IOException {
    DescriptorExhaustionProbe.requireZero(TestProcesses.run(List.of("/usr/bin/sudo", "-n", "/usr/bin/chown", "-R",
        id("-u") + ":" + id("-g"), root.toString())));
  }

  static String id(String flag) throws IOException {
    return TestProcesses.run(List.of("/usr/bin/id", flag))
        .output()
        .strip();
  }
}
