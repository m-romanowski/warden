package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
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
import java.util.TreeMap;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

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
  void loadsAndRemovesExactlyTheFourProfilesTheSessionIdNames() throws IOException {
    String sessionId = newSessionId();
    List<String> names = AppArmorSessionProfileNames.of(sessionId)
        .all();

    SandboxExecResult loaded = helper("load", sessionId, WELL_FORMED_BODY);
    Map<String, String> whileLoaded = loadedProfiles();
    SandboxExecResult unloaded = helper("unload", sessionId, "");

    assertThat(loaded)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(whileLoaded)
        .containsKeys(names.toArray(String[]::new));
    assertThat(unloaded)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(loadedProfiles())
        .doesNotContainKeys(names.toArray(String[]::new));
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

  @ParameterizedTest
  @ValueSource(strings = {
      "  deny /etc/shadow r,\n  /** r,\n",
      "  deny /etc/shadow r,\n# warden-policy-grants\n  /** r,\n# warden-policy-grants\n  /** r,\n",
      "  deny /etc/shadow r,\n# warden-policy-grants\n",
      "  deny /etc/shadow r,\n",
      "# warden-policy-grants\n",
      "  deny /etc/shadow r,\n  allow /etc/gshadow r,\n# warden-policy-grants\n  /** r,\n",
      "  #include <abstractions/base>\n  deny /etc/shadow r,\n# warden-policy-grants\n  /** r,\n",
      "  priority=3 allow /etc/shadow r,\n# warden-policy-grants\n  /** r,\n",
      "  deny /etc/shadow r, allow /etc/gshadow r,\n# warden-policy-grants\n  /** r,\n",
      "  deny /etc/shadow r, priority=3 allow /etc/gshadow r,\n# warden-policy-grants\n  /** r,\n",
      "  priority=1 allow /etc/shadow r, deny /etc/gshadow r,\n# warden-policy-grants\n  /** r,\n",
      "  deny /etc/a b r,\n# warden-policy-grants\n  /** r,\n",
      "  deny /etc/shadow q,\n# warden-policy-grants\n  /** r,\n",
      "  priority=1 allow /etc/shadow px,\n# warden-policy-grants\n  /** r,\n",
      "  deny /etc/shadow r\n# warden-policy-grants\n  /** r,\n",
      "  deny /etc/shadow r, #include <abstractions/base>\n# warden-policy-grants\n  /** r,\n",
      "  deny /etc/shadow r,\n# warden-policy-grants\n  # nothing granted\n\n",
      "  deny /etc/shadow r,\n# warden-policy-grants\n  network,\n"
  })
  void refusesTheBodyWithoutExactlyOneHalfOfGrantsAndOneOfDenies(String body) throws IOException {
    String sessionId = newSessionId();
    String control = newSessionId();

    SandboxExecResult refused = helperReading("load", sessionId, body);
    SandboxExecResult accepted = helperReading("load", control,
        "  deny /**/a\\176b?/*.key rwlkmx, # a reason, with a comma\n  priority=1 allow /etc/a rwkix,\n  priority=2 deny /etc/ w,\n"
            + "# warden-policy-grants\n  /** r,\n");
    final Map<String, String> whileLoaded = loadedProfiles();
    helper("unload", control, "");

    assertThat(refused)
        .hasFieldOrPropertyWithValue("exitCode", 64);
    assertThat(accepted)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(whileLoaded)
        .containsKey("warden-denies-" + control)
        .doesNotContainKeys(AppArmorSessionProfileNames.of(sessionId)
            .all()
            .toArray(String[]::new));
  }

  @Test
  void bodyCutAtAnyLineBeforeItsFirstPathGrantIsRefused() throws IOException {
    String sessionId = newSessionId();
    List<String> body = bodyWithOneDeny(sessionId)
        .lines()
        .toList();
    int firstGrant = body.indexOf("  /bin/** rix,");
    Map<Integer, Integer> exits = new TreeMap<>();
    for (int kept = 0; kept <= firstGrant; kept++) {
      String cut = body.subList(0, kept)
          .stream()
          .map(line -> line + "\n")
          .collect(Collectors.joining());
      SandboxExecResult refused = helperReading("dump", sessionId, cut);
      exits.put(kept, refused.exitCode());
    }
    SandboxExecResult whole = helperReading("dump", sessionId, String.join("\n", body) + "\n");

    assertThat(body.subList(0, firstGrant))
        .contains("  deny /**/*.env r, # denied anywhere", "  deny /home/.ecryptfs/*/.Private/** rwlmx,");
    assertThat(exits)
        .hasSize(firstGrant + 1)
        .allSatisfy((_, exit) -> assertThat(exit)
            .isEqualTo(64));
    assertThat(whole)
        .hasFieldOrPropertyWithValue("exitCode", 0);
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "  deny /**/*.env r", "  deny /**/*.env r, # denied any", "# warden-policy-gr", "# warden-policy-grants",
      "  deny /root/.Private/** rwl", "  deny /home/.ecryptfs/*/.Private/** rwlmx,", "  /bin/** ri", "  /bin/** rix",
      "  allow /w/** r", "  allow /w/** r, # gran"
  })
  void bodyCutBeforeTheCommaOrInsideTheCommentOfLineIsRefused(String last) throws IOException {
    String sessionId = newSessionId();
    String body = bodyWithOneDeny(sessionId);
    int cut = body.indexOf(last) + last.length();

    SandboxExecResult refused = helperReading("dump", sessionId, body.substring(0, cut));
    SandboxExecResult whole = helperReading("dump", sessionId, body);

    assertThat(body)
        .containsOnlyOnce(last);
    assertThat(refused.exitCode())
        .isNotZero();
    assertThat(whole)
        .hasFieldOrPropertyWithValue("exitCode", 0);
  }

  @Test
  void bodyCutBehindItsFirstPathGrantKeepsEveryDeny() throws IOException {
    String sessionId = newSessionId();
    String body = bodyWithOneDeny(sessionId);
    String firstGrant = "  /bin/** rix,\n";

    SandboxExecResult cut = helperReading("dump", sessionId, body.substring(0, body.indexOf(firstGrant) + firstGrant.length()));

    assertThat(cut)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(cut.output())
        .contains("  deny /**/*.env r, # denied anywhere\n")
        .contains(AppArmorProfileGenerator.BOOTSTRAP_DENIES.stream()
            .map(path -> "  deny " + path + " rwlmx,\n")
            .toList())
        .contains(firstGrant)
        .doesNotContain("  allow /w/** r");
  }

  private static String bodyWithOneDeny(String sessionId) {
    List<FilesystemRule> rules = List.of(
        FilesystemRule.denyRead(RulePath.glob("**/*.env"), "denied anywhere"),
        FilesystemRule.allow(RulePath.tree("/w"), "granted", AccessKind.READ)
    );
    return AppArmorProfileGenerator.sessionProfileBody("warden-sandbox-" + sessionId, rules, Optional.empty(), Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver());
  }

  @Test
  void loadsTheBodyWhoseDeniesHalfIsEmpty() throws IOException {
    String sessionId = newSessionId();

    SandboxExecResult loaded = helperReading("load", sessionId, "# warden-policy-grants\n  /** r,\n");
    final Map<String, String> whileLoaded = loadedProfiles();
    final SandboxExecResult dumped = helperReading("dump", sessionId, "# warden-policy-grants\n  /** r,\n");
    helper("unload", sessionId, "");

    assertThat(loaded)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(whileLoaded)
        .containsKeys(AppArmorSessionProfileNames.of(sessionId)
            .all()
            .toArray(String[]::new));
    assertThat(dumped.output())
        .contains("  allow ix /**,\n}\n\nprofile warden-sandbox-" + sessionId + " flags=(attach_disconnected) {\n  /** r,\n}\n");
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

  private static SandboxExecResult helper(String action, String sessionId, String grants) throws IOException {
    return helperReading(action, sessionId, HelperBodies.of(grants));
  }

  private static SandboxExecResult helperReading(String action, String sessionId, String body) throws IOException {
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
