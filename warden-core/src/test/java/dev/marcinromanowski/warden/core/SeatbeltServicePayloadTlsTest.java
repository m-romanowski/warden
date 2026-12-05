package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.core.SeatbeltProfileGenerator.ServiceAccess;
import dev.marcinromanowski.warden.core.ServicePayloads.Payload;
import dev.marcinromanowski.warden.core.ServiceRoutes.Listener;
import dev.marcinromanowski.warden.core.ServiceRoutes.Outcome;
import dev.marcinromanowski.warden.core.ServiceRoutes.Report;
import dev.marcinromanowski.warden.core.TlsPayloads.TlsPayload;
import dev.marcinromanowski.warden.core.TlsProbeServer.Credentials;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltServicePayloadTlsTest {

  static final List<String> PROTOTYPE_SERVICES =
      List.of(
          "com.apple.logd",
          "com.apple.system.notification_center",
          "com.apple.system.opendirectoryd.libinfo",
          "com.apple.cfprefsd.daemon",
          "com.apple.cfprefsd.agent",
          "com.apple.SystemConfiguration.configd");

  static final List<String> DROPPED =
      java.util.stream.Stream.concat(
              PROTOTYPE_SERVICES.stream(),
              java.util.stream.Stream.of("com.apple.cfprefsd.daemon,com.apple.cfprefsd.agent"))
          .toList();

  static final String FINAL_DROPPED =
      String.join(
          ",",
          List.of(
              "com.apple.logd",
              "com.apple.system.notification_center",
              "com.apple.cfprefsd.daemon",
              "com.apple.cfprefsd.agent",
              "com.apple.SystemConfiguration.configd"));

  private ServiceAccess previousAccess;
  private String previousWithout;
  private String previousExtra;
  private final AtomicInteger runs = new AtomicInteger();

  @BeforeEach
  void remember() {
    previousAccess = SeatbeltProfileGenerator.serviceAccess;
    previousWithout = SeatbeltProfileGenerator.withoutService;
    previousExtra = SeatbeltProfileGenerator.withExtraServices;
  }

  @AfterEach
  void restore() {
    SeatbeltProfileGenerator.serviceAccess = previousAccess;
    SeatbeltProfileGenerator.withoutService = previousWithout;
    SeatbeltProfileGenerator.withExtraServices = previousExtra;
  }

  @Test
  void curl(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.curl(), scratch);
  }

  @Test
  void git(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.git(), scratch);
  }

  @Test
  void python(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.python(), scratch);
  }

  @Test
  void node(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.node(), scratch);
  }

  @Test
  void bun(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.bun(), scratch);
  }

  @Test
  void opencode(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.opencode(), scratch);
  }

  @Test
  void go(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.go(), scratch);
  }

  @Test
  void rust(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.rust(), scratch);
  }

  @Test
  void java(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.java(), scratch);
  }

  @Test
  void dropOneServiceMatrix(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Credentials credentials =
        TlsProbeServer.issue(Files.createDirectory(scratch.resolve("credentials")));
    List<String> changed = new ArrayList<>();
    try (Listener listener = Listener.open()) {
      Map<String, Run> payloads = new LinkedHashMap<>();
      for (Payload payload : ServicePayloads.all()) {
        payloads.put(payload.name(), workspace -> payload.runIn(workspace, listener));
      }
      for (TlsPayload payload : TlsPayloads.all()) {
        requireProvisioned(payload);
        payloads.put(payload.name(), workspace -> payload.runIn(workspace, credentials));
      }
      for (Map.Entry<String, Run> payload : payloads.entrySet()) {
        Outcome full = runWithout(null, payload.getValue(), scratch);
        System.out.println("[matrix " + payload.getKey() + "] full prototype=" + full);
        for (String service : DROPPED) {
          Outcome dropped = runWithout(service, payload.getValue(), scratch);
          boolean same =
              dropped.output().equals(full.output()) && dropped.exitCode().equals(full.exitCode());
          String verdict =
              "[matrix] drop="
                  + service
                  + " payload="
                  + payload.getKey()
                  + " "
                  + (same ? "same" : "changed");
          System.out.println(verdict);
          if (!same) {
            changed.add(verdict);
            System.out.println(
                "[matrix "
                    + payload.getKey()
                    + " without "
                    + service
                    + "] only full: "
                    + onlyIn(full.output(), dropped.output())
                    + " only dropped: "
                    + onlyIn(dropped.output(), full.output())
                    + " exit full="
                    + full.exitCode()
                    + " dropped="
                    + dropped.exitCode());
          }
        }
      }
    }
    System.out.println("[matrix] changed=" + changed);
    assertThat(runs.get())
        .isEqualTo(
            (ServicePayloads.all().size() + TlsPayloads.all().size()) * (DROPPED.size() + 1));
  }

  @Test
  void prototypePlusTheServicesEachPayloadWasDenied(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Credentials credentials =
        TlsProbeServer.issue(Files.createDirectory(scratch.resolve("credentials")));
    Map<TlsPayload, List<String>> additions = new LinkedHashMap<>();
    additions.put(
        TlsPayloads.curl(),
        List.of(
            "com.apple.SecurityServer",
            "com.apple.SecurityServer,com.apple.TrustEvaluationAgent",
            "com.apple.SecurityServer,com.apple.trustd.agent"));
    additions.put(
        TlsPayloads.git(),
        List.of(
            "com.apple.SecurityServer",
            "com.apple.SecurityServer,com.apple.TrustEvaluationAgent,com.apple.securityd.xpc",
            "com.apple.SecurityServer,com.apple.trustd.agent"));
    additions.put(TlsPayloads.python(), List.of("com.apple.trustd.agent"));
    additions.put(TlsPayloads.go(), List.of("com.apple.trustd.agent"));
    additions.put(
        TlsPayloads.rust(),
        List.of("com.apple.trustd.agent", "com.apple.trustd.agent,com.apple.SecurityServer"));
    additions.put(
        TlsPayloads.java(),
        List.of(
            "com.apple.SecurityServer",
            "com.apple.SecurityServer,com.apple.system.opendirectoryd.membership",
            "com.apple.SecurityServer,com.apple.system.opendirectoryd.membership,com.apple.bsd.dirhelper"));
    additions.put(TlsPayloads.node(), List.of("com.apple.FSEvents"));
    additions.put(TlsPayloads.bun(), List.of("com.apple.FSEvents"));
    additions.put(TlsPayloads.opencode(), List.of("com.apple.FSEvents"));
    for (Map.Entry<TlsPayload, List<String>> payload : additions.entrySet()) {
      SeatbeltProfileGenerator.withExtraServices = null;
      SeatbeltProfileGenerator.serviceAccess = ServiceAccess.UNRESTRICTED;
      runs.incrementAndGet();
      Outcome today =
          payload
              .getKey()
              .runIn(Files.createDirectory(scratch.resolve("run-" + runs.get())), credentials);
      for (String extra : payload.getValue()) {
        SeatbeltProfileGenerator.serviceAccess = ServiceAccess.PROTOTYPE;
        SeatbeltProfileGenerator.withExtraServices = extra;
        runs.incrementAndGet();
        Outcome added =
            payload
                .getKey()
                .runIn(Files.createDirectory(scratch.resolve("run-" + runs.get())), credentials);
        boolean same = added.output().equals(today.output());
        System.out.println(
            "[add] payload="
                + payload.getKey().name()
                + " plus="
                + extra
                + " "
                + (same ? "matches today" : "still differs")
                + (same
                    ? ""
                    : " only today: "
                        + onlyIn(today.output(), added.output())
                        + " only added: "
                        + onlyIn(added.output(), today.output())));
      }
    }
    assertThat(runs.get())
        .isEqualTo(additions.size() + additions.values().stream().mapToInt(List::size).sum());
  }

  private interface Run {

    Outcome in(Path workspace) throws IOException;
  }

  private Outcome runWithout(String service, Run run, Path scratch) throws IOException {
    SeatbeltProfileGenerator.serviceAccess = ServiceAccess.PROTOTYPE;
    SeatbeltProfileGenerator.withoutService = service;
    runs.incrementAndGet();
    return run.in(Files.createDirectory(scratch.resolve("run-" + runs.get())));
  }

  private static List<String> onlyIn(String one, String other) {
    Set<String> otherLines = Set.copyOf(other.lines().toList());
    return one.lines().filter(line -> !otherLines.contains(line)).toList();
  }

  private static void requireProvisioned(TlsPayload payload) {
    for (String executable : payload.executables()) {
      assertThat(Path.of(executable))
          .withFailMessage(
              "%s is not provisioned at %s, see the provisioning list", payload.name(), executable)
          .isExecutable();
    }
  }

  private void sameOutputUnderBothProfiles(TlsPayload payload, Path scratchParameter)
      throws IOException {
    requireProvisioned(payload);
    Path scratch = scratchParameter.toRealPath();
    Credentials credentials =
        TlsProbeServer.issue(Files.createDirectory(scratch.resolve("credentials")));
    SeatbeltProfileGenerator.withoutService = null;
    SeatbeltProfileGenerator.serviceAccess = ServiceAccess.UNRESTRICTED;
    Outcome today = payload.runIn(Files.createDirectory(scratch.resolve("today")), credentials);
    String start = ServiceRoutes.logStart();
    SeatbeltProfileGenerator.serviceAccess = ServiceAccess.PROTOTYPE;
    SeatbeltProfileGenerator.withoutService = FINAL_DROPPED;
    SeatbeltProfileGenerator.withExtraServices = null;
    Outcome finalProfile =
        payload.runIn(Files.createDirectory(scratch.resolve("final")), credentials);
    Set<String> deniedServices = new TreeSet<>();
    Set<String> otherDenials = new TreeSet<>();
    List<Report> denials =
        ServiceRoutes.sandboxReports(start).stream()
            .filter(finalProfile::ranIn)
            .filter(report -> !report.allowed())
            .toList();
    denials.stream()
        .filter(
            report ->
                !report.operation().equals("mach-lookup")
                    && !report.operation().equals("iokit-open"))
        .forEach(
            report ->
                otherDenials.add(
                    report.process() + " " + report.operation() + " " + report.target()));
    denials.stream()
        .filter(
            report ->
                report.operation().equals("mach-lookup") || report.operation().equals("iokit-open"))
        .map(Report::target)
        .forEach(deniedServices::add);
    String tag = "[tls " + payload.name() + "] ";
    System.out.println(tag + "today=" + today);
    System.out.println(tag + "final=" + finalProfile);
    System.out.println(tag + "denied services under the final allowlist=" + deniedServices);
    System.out.println(tag + "other denials under the final allowlist=" + otherDenials);

    assertThat(today.output()).contains(payload.expected());
    assertThat(finalProfile.exitCode()).isEqualTo(today.exitCode());
    assertDocumentedFinalOutput(payload.name(), finalProfile.output());
  }

  private static void assertDocumentedFinalOutput(String payload, String output) {
    switch (payload) {
      case "curl-tls" -> assertThat(output).contains("ok curl-pinned=0", "curl-st-pinned=60");
      case "git-tls" -> assertThat(output).contains("git-pinned=0", "osxkeychain-get=128");
      case "python-tls" ->
          assertThat(output)
              .contains("https-pinned=200 ok", "truststore-pinned=error", "OSStatus -26276");
      case "node-tls" -> assertThat(output).contains("https-pinned=200 ok", "watch=error EMFILE");
      case "bun" -> assertThat(output).contains("https-pinned=200 ok", "watch=silent");
      case "opencode" ->
          assertThat(output).contains("Error starting FSEvents stream", "watcher backend");
      case "go" ->
          assertThat(output)
              .contains("https-pinned=200 ok", "x509: OSStatus -26276", "https-system=200 ok");
      case "rust" ->
          assertThat(output)
              .contains(
                  "webpki-pinned=HTTP/1.1 200 OK ok",
                  "platform-pinned=error",
                  "native-certs=0 errors=2");
      case "java" ->
          assertThat(output)
              .contains("https-pinned=200 ok", "KeychainStore-ROOT=0", "tmpdir=/var/tmp/");
      default -> throw new AssertionError("no final allowlist contract for payload " + payload);
    }
  }
}
