package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class AppArmorPolicyHelperBoundTest {

  private static final String VENDOR_PROFILE = "/usr/bin/man";
  private static final String WELL_FORMED_BODY = "  #include <abstractions/base>\n  /** r,\n";
  private static final String TRUST_STORE_BODY =
      "  #include <abstractions/base>\n  #include <abstractions/ssl_certs>\n  /** r,\n";

  @Test
  void installedHelperIsByteForByteTheOneThisTreesInstallStepWritesForThisUser() throws IOException {
    Map<String, String> baked = new LinkedHashMap<>();
    baked.put("SESSIONS_DIRECTORY", BwrapSessionStore.SESSIONS_DIRECTORY.toString());
    baked.put("POLICY_DIRECTORY", AppArmorSessionPolicy.POLICY_DIRECTORY.toString());
    baked.put("HELPER_PATH", AppArmorSessionPolicy.POLICY_HELPER.toString());
    baked.put("PARSER", GeneratedPolicyHelper.INSTALLED_PARSER.toString());
    baked.put("LOADED_PROFILES", GeneratedPolicyHelper.INSTALLED_PROFILES.toString());
    baked.put("SYSTEMD_RUN", Files.isExecutable(GeneratedPolicyHelper.INSTALLED_SYSTEMD_RUN)
        ? GeneratedPolicyHelper.INSTALLED_SYSTEMD_RUN.toString() : "");
    baked.put("DAEMON_UID", GeneratedPolicyHelper.id("-u"));
    baked.put("DAEMON_GID", GeneratedPolicyHelper.id("-g"));
    byte[] rendered = GeneratedPolicyHelper.rendered(GeneratedPolicyHelper.installScript(), baked, Map.of())
        .getBytes(StandardCharsets.UTF_8);

    byte[] installed = Files.readAllBytes(AppArmorSessionPolicy.POLICY_HELPER);

    assertThat(sha256(installed))
        .isEqualTo(sha256(rendered));
  }

  @Test
  void loadsAndRemovesExactlyTheThreeProfilesTheSessionIdNames() throws IOException {
    String sessionId = newSessionId();

    SandboxExecResult loaded = helper("load", sessionId, WELL_FORMED_BODY);
    Map<String, String> whileLoaded = loadedProfiles();
    SandboxExecResult unloaded = helper("unload", sessionId, "");

    assertThat(loaded)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(whileLoaded)
        .containsKeys(
            "warden-bwrap-" + sessionId, "warden-unpriv-" + sessionId, "warden-sandbox-" + sessionId
        );
    assertThat(unloaded)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(loadedProfiles())
        .doesNotContainKeys(
            "warden-bwrap-" + sessionId, "warden-unpriv-" + sessionId, "warden-sandbox-" + sessionId
        );
  }

  @Test
  void refusesTheBodyThatWouldDeclareItsOwnProfile() throws IOException {
    String sessionId = newSessionId();
    String escaping = "  /** r,\n}\nprofile " + VENDOR_PROFILE + " flags=(complain) {\n  /** rwmlkix,\n";

    SandboxExecResult refused = helper("load", sessionId, escaping);

    assertThat(refused)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(loadedProfiles())
        .containsEntry(VENDOR_PROFILE, "enforce");
  }

  @Test
  void refusesTheBodyThatWouldSpliceInItsOwnFile() throws IOException {
    String sessionId = newSessionId();

    SandboxExecResult angled = helper("load", sessionId, "  #include </etc/apparmor.d/usr.bin.man>\n  /** r,\n");
    SandboxExecResult trailing = helper("load", sessionId, "  /tmp/z r, #include </etc/apparmor.d/usr.bin.man>\n");

    assertThat(angled)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(trailing)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(loadedProfiles())
        .containsEntry(VENDOR_PROFILE, "enforce");
  }

  @Test
  void refusesAnAbstractionOtherThanTheOnesWardenEmits() throws IOException {
    String sessionId = newSessionId();

    String trustStoreSessionId = newSessionId();

    SandboxExecResult refused;
    SandboxExecResult permitted;
    SandboxExecResult trustStore;
    try {
      refused = helper("load", sessionId, "  include <abstractions/snap_browsers>\n  /** r,\n");
      permitted = helper("load", sessionId, WELL_FORMED_BODY);
      trustStore = helper("load", trustStoreSessionId, TRUST_STORE_BODY);
    } finally {
      helper("unload", sessionId, "");
      helper("unload", trustStoreSessionId, "");
    }

    assertThat(refused)
        .matches(outcome -> outcome.exitCode() != 0);
    assertThat(permitted)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(trustStore)
        .hasFieldOrPropertyWithValue("exitCode", 0);
  }

  @Test
  void loadsTheBodyWhoseRulePathsMerelyContainTheWordInclude() throws IOException {
    String sessionId = newSessionId();

    SandboxExecResult loaded = helper("load", sessionId, "  #include <abstractions/base>\n  /usr/include/** r,\n");

    assertThat(loaded)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    helper("unload", sessionId, "");
  }

  @Test
  void namesTheProfileAnIncludedFileDeclaresAndNotOnlyTheOneWrittenAroundIt(
      @TempDir Path tempDir
  ) throws IOException {
    Optional<Path> declaring = firstAbstractionThatDeclaresProfile();
    assumeTrue(declaring.isPresent(), "no file under /etc/apparmor.d/abstractions declares a profile");
    String wrapper = "warden-sandbox-" + newSessionId();
    Path policy = tempDir.resolve("policy");
    Files.writeString(
        policy,
        "#include <tunables/global>\nprofile " + wrapper + " {\n  include <abstractions/"
            + Path.of("/etc/apparmor.d/abstractions")
                .relativize(declaring.get())
            + ">\n}\n"
    );

    SandboxExecResult declared = TestProcesses.run(List.of("apparmor_parser", "-N", policy.toString()));

    assertThat(declared.output()
        .lines()
        .toList())
        .anyMatch(name -> !name.equals(wrapper));
  }

  @Test
  void refusesEveryArgumentThatIsNotShapedLikeItsOwnSessionId() throws IOException {
    List<String> rejected = List.of(
        "/var/lib/warden/apparmor/anything", "../../etc/apparmor.d/usr.bin.man", "", "0123456789ABCDEF0123456789abcdef",
        "0123456789abcdef0123456789abcde"
    );

    assertThat(rejected)
        .allSatisfy(candidate -> {
          assertThat(helper("load", candidate, WELL_FORMED_BODY))
              .matches(outcome -> outcome.exitCode() != 0);
          assertThat(helper("unload", candidate, ""))
              .matches(outcome -> outcome.exitCode() != 0);
        });
    assertThat(helper("reload", newSessionId(), WELL_FORMED_BODY).exitCode())
        .isNotZero();
  }

  private static String sha256(byte[] content) {
    try {
      return HexFormat.of()
          .formatHex(MessageDigest.getInstance("SHA-256")
              .digest(content));
    } catch (NoSuchAlgorithmException absent) {
      throw new IllegalStateException(absent);
    }
  }

  private static String newSessionId() {
    return UUID.randomUUID()
        .toString()
        .replace("-", "");
  }

  private static SandboxExecResult helper(String action, String sessionId, String body) throws IOException {
    return TestProcesses.run(
        List.of("sudo", AppArmorSessionPolicy.POLICY_HELPER.toString(), action, sessionId), body
    );
  }

  private static Map<String, String> loadedProfiles() throws IOException {
    SandboxExecResult status = TestProcesses.run(List.of("sudo", "aa-status", "--json"));
    assertThat(status)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    return AaStatusProfiles.parse(status.output());
  }

  private static Optional<Path> firstAbstractionThatDeclaresProfile() throws IOException {
    Path abstractions = Path.of("/etc/apparmor.d/abstractions");
    if (!Files.isDirectory(abstractions)) {
      return Optional.empty();
    }
    try (Stream<Path> entries = Files.walk(abstractions)) {
      return entries.filter(Files::isRegularFile)
          .filter(AppArmorPolicyHelperBoundTest::declaresProfile)
          .findFirst();
    }
  }

  private static boolean declaresProfile(Path abstraction) {
    try {
      return Files.readAllLines(abstraction)
          .stream()
          .map(String::strip)
          .anyMatch(line -> (line.startsWith("profile ") || line.startsWith("^")) && line.endsWith("{"));
    } catch (IOException _) {
      return false;
    }
  }
}
