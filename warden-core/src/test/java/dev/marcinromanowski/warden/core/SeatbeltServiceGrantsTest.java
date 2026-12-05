package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class SeatbeltServiceGrantsTest {

  private static final int PROXY_PORT = 4242;
  private static final List<String> SERVICE_OPERATIONS = List.of("(allow signal", "mach-lookup", "iokit-open");

  @Test
  void decidedGrantsEmitTheDirectoryLookupAndTheSameSandboxSignalAndNothingElse() {
    String profile = profileUnder(SeatbeltServiceGrants.DECIDED);

    assertThat(serviceClausesOf(profile))
        .containsExactly(
            "(allow signal (target same-sandbox))",
            "(allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\"))"
        );
  }

  @ParameterizedTest
  @MethodSource("publicLaunchers")
  @EnabledOnOs(OS.MAC)
  void everyPublicLauncherWritesTheDecidedServiceClauses(OsSandboxedProcessLauncher launcher, @TempDir Path scratch)
      throws IOException {
    SandboxLaunchRequest request = request(scratch);

    String written = writtenProfile(launcher, request);

    assertThat(serviceClausesOf(written))
        .containsExactly(
            "(allow signal (target same-sandbox))",
            "(allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\"))"
        );
    assertThat(written)
        .isEqualTo(SeatbeltProfiles.generate(
            request.filesystemRules(),
            PROXY_PORT,
            Optional.empty(),
            SeatbeltServiceGrants.DECIDED
        ));
  }

  @ParameterizedTest
  @MethodSource("publicLaunchers")
  @EnabledOnOs(OS.MAC)
  void everyPublicLauncherWritesTheDecidedProfileWithTheControlPlanePort(
      OsSandboxedProcessLauncher launcher,
      @TempDir Path scratch
  ) throws IOException {
    SandboxLaunchRequest request = request(scratch, Optional.of(URI.create("http://127.0.0.1:4096/")));

    String written = writtenProfile(launcher, request);

    assertThat(written)
        .contains("(allow network-bind (local tcp \"localhost:4096\"))")
        .isEqualTo(SeatbeltProfiles.generate(
            request.filesystemRules(),
            PROXY_PORT,
            Optional.of(4096),
            SeatbeltServiceGrants.DECIDED
        ));
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void launcherBuiltWithOtherGrantsWritesThoseGrants(@TempDir Path scratch) throws IOException {
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), message -> {},
        ServiceGrants.BEFORE_THE_ALLOWLIST);

    String written = writtenProfile(launcher, request(scratch));

    assertThat(serviceClausesOf(written))
        .containsExactly("(allow signal (target self))", "(allow mach-lookup)", "(allow iokit-open)");
  }

  @Test
  void finalAllowlistContainsOnlyLibinfo() {
    String profile = profileUnder(SeatbeltServiceGrants.DECIDED);

    assertThat(profile)
        .contains("(global-name \"com.apple.system.opendirectoryd.libinfo\")")
        .doesNotContain(
            "com.apple.logd",
            "com.apple.system.notification_center",
            "com.apple.cfprefsd.daemon",
            "com.apple.cfprefsd.agent",
            "com.apple.SystemConfiguration.configd",
            "com.apple.system.opendirectoryd.membership",
            "com.apple.FSEvents",
            "com.apple.trustd.agent",
            "com.apple.SecurityServer"
        );
  }

  @Test
  void testValueEmitsItsOwnServicesInOrderAndItsOwnSignalTarget() {
    SeatbeltServiceGrants grants = new SeatbeltServiceGrants(
        SeatbeltServiceScope.NAMED_SERVICES,
        List.of("com.apple.FSEvents", "com.apple.trustd.agent"),
        SeatbeltSignalTarget.CHILDREN
    );

    assertThat(serviceClausesOf(profileUnder(grants)))
        .containsExactly(
            "(allow signal (target children))",
            "(allow mach-lookup (global-name \"com.apple.FSEvents\") (global-name \"com.apple.trustd.agent\"))"
        );
  }

  @Test
  void grantNamingNoServiceEmitsNoLookupClause() {
    SeatbeltServiceGrants grants =
        new SeatbeltServiceGrants(SeatbeltServiceScope.NAMED_SERVICES, List.of(), SeatbeltSignalTarget.SELF);

    assertThat(serviceClausesOf(profileUnder(grants)))
        .containsExactly("(allow signal (target self))");
  }

  @Test
  void everyServiceScopeEmitsTheUnrestrictedLookupAndUserClientClauses() {
    assertThat(serviceClausesOf(profileUnder(ServiceGrants.BEFORE_THE_ALLOWLIST)))
        .containsExactly("(allow signal (target self))", "(allow mach-lookup)", "(allow iokit-open)");
  }

  @ParameterizedTest
  @EnumSource(SeatbeltSignalTarget.class)
  void emitsEachSignalTargetUnderItsSbplName(SeatbeltSignalTarget target) {
    String profile = profileUnder(ServiceGrants.signalling(SeatbeltServiceGrants.DECIDED, target));

    assertThat(serviceClausesOf(profile))
        .startsWith("(allow signal (target " + target.sbplName() + "))");
  }

  @Test
  void dropsExactlyTheNamedServicesAndKeepsTheRest() {
    for (List<String> dropped : SeatbeltServicePayloadTlsTest.DROPPED) {
      String profile = profileUnder(ServiceGrants.without(ServiceGrants.PROTOTYPE, dropped));
      for (String service : ServiceGrants.PROTOTYPE_SERVICES) {
        if (dropped.contains(service)) {
          assertThat(profile)
              .doesNotContain("\"" + service + "\"");
        } else {
          assertThat(profile)
              .contains("(global-name \"" + service + "\")");
        }
      }
      assertThat(profile)
          .contains("(allow mach-lookup (global-name ");
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "com.apple.system.opendirectoryd.libinfo",
      "com.apple.system.notification_center",
      "com.apple.SystemConfiguration.configd",
      "com.apple.cfprefsd.agent",
      "dev.warden-probe.x1"
  })
  void acceptsReverseDnsServiceNames(String service) {
    SeatbeltServiceGrants grants =
        new SeatbeltServiceGrants(SeatbeltServiceScope.NAMED_SERVICES, List.of(service), SeatbeltSignalTarget.SELF);

    assertThat(profileUnder(grants))
        .contains("(global-name \"" + service + "\")");
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "",
      "libinfo",
      ".com.apple.logd",
      "com.apple.logd.",
      "com..apple.logd",
      "com.apple.logd\") (allow default",
      "com.apple.logd\")\n(allow file-read*",
      "com.apple.log d",
      "com.apple.logd\\",
      "com.apple.*",
      "com.apple.(logd)",
      "com.apple.logd;",
      "com.apple.logd\"",
      "\"",
      "com.apple.logd)",
      "com.apple.(logd",
      "com.apple.logd#",
      "com.apple.logd|other",
      "com.apple.logd'",
      "com.apple.logd\t",
      "com.apple.logd\r",
      "com.apple:logd",
      "com/apple.logd",
      "com.apple.logd\0"
  })
  void refusesServiceNameThatIsNotReverseDnsBeforeAnyProfileCarriesIt(String service) {
    List<String> services = List.of(service);

    assertThatThrownBy(() -> new SeatbeltServiceGrants(SeatbeltServiceScope.NAMED_SERVICES, services, SeatbeltSignalTarget.SELF))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("reverse-DNS");
  }

  @Test
  void refusesServiceNamedTwice() {
    List<String> services = List.of("com.apple.FSEvents", "com.apple.FSEvents");

    assertThatThrownBy(() -> new SeatbeltServiceGrants(SeatbeltServiceScope.NAMED_SERVICES, services, SeatbeltSignalTarget.SELF))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("named twice");
  }

  @Test
  void refusesServiceNamesUnderScopeThatAlreadyReachesEveryService() {
    List<String> services = List.of(SeatbeltServiceGrants.DIRECTORY_LOOKUP);

    assertThatThrownBy(() -> new SeatbeltServiceGrants(SeatbeltServiceScope.EVERY_SERVICE, services, SeatbeltSignalTarget.SELF))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("names none");
  }

  @Test
  void refusesMissingScopeOrSignalTargetOrServiceList() {
    List<String> services = List.of(SeatbeltServiceGrants.DIRECTORY_LOOKUP);

    assertThatThrownBy(() -> new SeatbeltServiceGrants(SeatbeltServiceScope.NAMED_SERVICES, null, SeatbeltSignalTarget.SELF))
        .isInstanceOf(NullPointerException.class)
        .hasMessageContaining("machServices");

    assertThatThrownBy(() -> new SeatbeltServiceGrants(null, services, SeatbeltSignalTarget.SELF))
        .isInstanceOf(NullPointerException.class)
        .hasMessageContaining("scope");
    assertThatThrownBy(() -> new SeatbeltServiceGrants(SeatbeltServiceScope.NAMED_SERVICES, services, null))
        .isInstanceOf(NullPointerException.class)
        .hasMessageContaining("signalTarget");
  }

  @Test
  void keepsItsOwnCopyOfTheServiceNames() {
    List<String> services = new ArrayList<>(List.of(SeatbeltServiceGrants.DIRECTORY_LOOKUP));
    SeatbeltServiceGrants grants =
        new SeatbeltServiceGrants(SeatbeltServiceScope.NAMED_SERVICES, services, SeatbeltSignalTarget.SELF);

    services.add("com.apple.SecurityServer");

    assertThat(grants.machServices())
        .containsExactly(SeatbeltServiceGrants.DIRECTORY_LOOKUP);
  }

  static Stream<SeatbeltServiceGrants> decidedAndEveryService() {
    return Stream.of(SeatbeltServiceGrants.DECIDED, ServiceGrants.BEFORE_THE_ALLOWLIST);
  }

  @ParameterizedTest
  @MethodSource("decidedAndEveryService")
  void profileUnderEitherGrantsHoldsNoExtensionFilterAndNoIssueGrant(SeatbeltServiceGrants grants, @TempDir Path scratch) {
    String profile = SeatbeltProfiles.generate(everyKindOfRule(scratch), PROXY_PORT, Optional.of(4343), grants);

    assertThat(profile)
        .doesNotContain("(extension", "issue-extension", "extension-class");
  }

  @ParameterizedTest
  @MethodSource("publicLaunchers")
  @EnabledOnOs(OS.MAC)
  void everyPublicLauncherWritesProfileWithNoExtensionFilterAndNoIssueGrant(OsSandboxedProcessLauncher launcher,
      @TempDir Path scratch) throws IOException {
    String written = writtenProfile(launcher, request(scratch));

    assertThat(written)
        .doesNotContain("(extension", "issue-extension", "extension-class");
  }

  private static List<FilesystemRule> everyKindOfRule(Path scratch) {
    return List.of(
        FilesystemRule.allow(RulePath.tree(scratch), "workspace", AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE),
        FilesystemRule.allow(RulePath.literal(scratch.resolve("one")), "one file", AccessKind.READ),
        FilesystemRule.deny(RulePath.literal(scratch.resolve("decoy")), "decoy", AccessKind.READ),
        FilesystemRule.deny(RulePath.tree(scratch.resolve("closed")), "closed tree", AccessKind.READ, AccessKind.WRITE)
    );
  }

  static Stream<OsSandboxedProcessLauncher> publicLaunchers() {
    return Stream.of(
        new OsSandboxedProcessLauncher(TestHostTools.forThisHost()),
        new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), message -> {}),
        new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), message -> {})
    );
  }

  private static SandboxLaunchRequest request(Path scratch) {
    return request(scratch, Optional.empty());
  }

  private static SandboxLaunchRequest request(Path scratch, Optional<URI> controlPlane) {
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command(List.of("/usr/bin/true"))
        .sandboxRoot(scratch)
        .workingDirectory(scratch.toFile())
        .logFile(scratch.resolve("payload.log")
            .toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(scratch), "workspace", AccessKind.READ, AccessKind.WRITE));
    controlPlane.ifPresent(builder::controlPlaneHint);
    return builder.build();
  }

  private static String writtenProfile(OsSandboxedProcessLauncher launcher, SandboxLaunchRequest request) throws IOException {
    Path profile = new SeatbeltProfileFile(UserTemporaryDirectories.ofThisUser(), UserTemporaryDirectories.filePlace())
        .write(launcher.profile(request, PROXY_PORT, UserTemporaryDirectories.filePlace()), new RecordingSeatbeltHost(_ -> {}));
    try {
      return Files.readString(profile);
    } finally {
      SeatbeltProfileFile.remove(profile);
    }
  }

  private static String profileUnder(SeatbeltServiceGrants grants) {
    return SeatbeltProfiles.generate(List.of(), PROXY_PORT, Optional.empty(), grants);
  }

  private static List<String> serviceClausesOf(String profile) {
    return profile.lines()
        .filter(line -> SERVICE_OPERATIONS.stream()
            .anyMatch(line::contains))
        .toList();
  }
}
