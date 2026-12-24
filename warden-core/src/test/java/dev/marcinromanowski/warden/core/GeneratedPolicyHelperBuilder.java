package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

final class GeneratedPolicyHelperBuilder {

  private static final String FAKE = "fake:";

  private final Path scratch;
  private String parser;
  private Optional<String> systemdRun = Optional.empty();
  private boolean installedSystemdRun;
  private boolean installedState;
  private final Map<String, String> seams = new LinkedHashMap<>();

  GeneratedPolicyHelperBuilder(Path scratch) {
    this.scratch = scratch;
  }

  GeneratedPolicyHelperBuilder fakeParser(Duration loadDelay) {
    parser = FAKE + loadDelay.toMillis();
    return this;
  }

  GeneratedPolicyHelperBuilder handingOffParser(Duration loadDelay) {
    parser = GeneratedPolicyHelper.handingOffParserScript(loadDelay);
    return this;
  }

  GeneratedPolicyHelperBuilder parserScript(String script) {
    parser = script;
    return this;
  }

  GeneratedPolicyHelperBuilder systemdRun(String script) {
    systemdRun = Optional.of(script);
    return this;
  }

  GeneratedPolicyHelperBuilder installedSystemdRun() {
    installedSystemdRun = true;
    return this;
  }

  GeneratedPolicyHelperBuilder installedStoreAndProfiles() {
    installedState = true;
    return this;
  }

  GeneratedPolicyHelperBuilder seam(String target, String replacement) {
    seams.put(target, replacement);
    return this;
  }

  GeneratedPolicyHelper build() throws IOException {
    Path root = Files.createDirectories(scratch.resolve("helper-" + GeneratedPolicyHelper.newSessionId()
        .substring(0, 8)));
    Path policy = Files.createDirectories(root.resolve("policy"));
    Files.createDirectories(policy.resolve("locks"));
    Path store = installedState ? BwrapSessionStore.SESSIONS_DIRECTORY : Files.createDirectories(root.resolve("store"));
    boolean realProfiles = installedState || parser != null && !parser.startsWith(FAKE);
    Path profiles = realProfiles ? GeneratedPolicyHelper.INSTALLED_PROFILES : Files.writeString(root.resolve("profiles"), "");
    Path parserPath = GeneratedPolicyHelper.INSTALLED_PARSER;
    if (parser != null) {
      String script = parser.startsWith(FAKE) ? GeneratedPolicyHelper.fakeParserScript(profiles,
          Duration.ofMillis(Long.parseLong(parser.substring(FAKE.length())))) : parser;
      parserPath = executable(root.resolve("parser"), script);
    }
    String systemd = installedSystemdRun ? GeneratedPolicyHelper.INSTALLED_SYSTEMD_RUN.toString() : "";
    if (systemdRun.isPresent()) {
      Path stub = executable(root.resolve("systemd-run"), systemdRun.get()
          .replace(GeneratedPolicyHelper.PROFILES_PLACEHOLDER, profiles.toString()));
      systemd = stub.toString();
    }
    Path helper = root.resolve("warden-apparmor-policy");
    Map<String, String> baked = new LinkedHashMap<>();
    baked.put("SESSIONS_DIRECTORY", store.toString());
    baked.put("POLICY_DIRECTORY", policy.toString());
    baked.put("HELPER_PATH", helper.toString());
    baked.put("PARSER", parserPath.toString());
    baked.put("LOADED_PROFILES", profiles.toString());
    baked.put("SYSTEMD_RUN", systemd);
    baked.put("DAEMON_UID", GeneratedPolicyHelper.id("-u"));
    baked.put("DAEMON_GID", GeneratedPolicyHelper.id("-g"));
    executable(helper, GeneratedPolicyHelper.rendered(GeneratedPolicyHelper.installScript(), baked, seams));
    return new GeneratedPolicyHelper(root, helper, policy, store, profiles);
  }

  private static Path executable(Path path, String content) throws IOException {
    Files.writeString(path, content, StandardCharsets.UTF_8);
    Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwxr-xr-x"));
    return path;
  }
}
