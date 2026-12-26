package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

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
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltServicePayloadTlsTest {

  static final List<List<String>> DROPPED = Stream.concat(
          ServiceGrants.PROTOTYPE_SERVICES.stream()
              .map(List::of),
          Stream.of(List.of("com.apple.cfprefsd.daemon", "com.apple.cfprefsd.agent"))
      )
      .toList();

  private final AtomicInteger runs = new AtomicInteger();

  @Test
  void curlRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.curl(), scratch);
  }

  @Test
  void gitRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.git(), scratch);
  }

  @Test
  void pythonRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.python(), scratch);
  }

  @Test
  void nodeRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.node(), scratch);
  }

  @Test
  void bunRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.bun(), scratch);
  }

  @Test
  void opencodeRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.opencode(), scratch);
  }

  @Test
  void goRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.go(), scratch);
  }

  @Test
  void rustOverItsOwnTunnelRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.rust(), scratch);
  }

  @Test
  void javaOnTheIpv4StackRunsUnderTheDecidedGrantsWithOnlyTheDocumentedDifferences(@TempDir Path scratch) throws IOException {
    sameOutputUnderBothProfiles(TlsPayloads.java(), scratch);
  }

  @Test
  void libinfoIsTheOnlyPrototypeServiceWhoseRemovalChangesPayloadOutput(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    List<String> changed = new ArrayList<>();
    Map<String, List<String>> lostWithoutTheDirectoryLookup = new LinkedHashMap<>();
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Map<String, PayloadRun> payloads = new LinkedHashMap<>();
      for (ServicePayload payload : ServicePayloads.all()) {
        payloads.put(payload.name(), (workspace, grants) -> payload.runIn(workspace, listener, grants));
      }
      TlsCredentials credentials = TlsProbeServer.issue(Files.createDirectory(scratch.resolve("credentials")));
      for (TlsPayload payload : TlsPayloads.all()) {
        requireProvisioned(payload);
        payloads.put(payload.name(), (workspace, grants) -> payload.runIn(workspace, credentials, grants));
      }
      for (Map.Entry<String, PayloadRun> payload : payloads.entrySet()) {
        ServiceRouteOutcome full = runWithout(List.of(), payload.getValue(), scratch);
        System.out.println("[matrix " + payload.getKey() + "] full prototype=" + full);
        for (List<String> service : DROPPED) {
          ServiceRouteOutcome dropped = runWithout(service, payload.getValue(), scratch);
          boolean same = dropped.output()
              .equals(full.output())
              && dropped.exitCode()
                  .equals(full.exitCode());
          String verdict = "[matrix] drop=" + String.join(",", service) + " payload=" + payload.getKey() + " "
              + (same ? "same" : "changed");
          System.out.println(verdict);
          if (!same) {
            changed.add(verdict);
            if (service.equals(List.of(SeatbeltServiceGrants.DIRECTORY_LOOKUP))) {
              lostWithoutTheDirectoryLookup.put(payload.getKey(), onlyIn(full.output(), dropped.output()));
            }
            System.out.println("[matrix " + payload.getKey() + " without " + String.join(",", service) + "] only full: "
                + onlyIn(full.output(), dropped.output()) + " only dropped: " + onlyIn(dropped.output(), full.output())
                + " exit full=" + full.exitCode() + " dropped=" + dropped.exitCode());
          }
        }
      }
    }
    System.out.println("[matrix] changed=" + changed);
    int payloadCount = ServicePayloads.all()
        .size()
        + TlsPayloads.all()
            .size();

    assertThat(runs.get())
        .isEqualTo(payloadCount * (DROPPED.size() + 1));
    assertThat(lostWithoutTheDirectoryLookup)
        .containsOnlyKeys("python-tls", "node-tls", "go", "java")
        .allSatisfy((payload, lost) -> assertThat(lost)
            .anyMatch(line -> line.contains("user=")));
    assertThat(changed)
        .containsExactlyInAnyOrder(
            "[matrix] drop=" + SeatbeltServiceGrants.DIRECTORY_LOOKUP + " payload=python-tls changed",
            "[matrix] drop=" + SeatbeltServiceGrants.DIRECTORY_LOOKUP + " payload=node-tls changed",
            "[matrix] drop=" + SeatbeltServiceGrants.DIRECTORY_LOOKUP + " payload=go changed",
            "[matrix] drop=" + SeatbeltServiceGrants.DIRECTORY_LOOKUP + " payload=java changed"
        );
  }

  @Test
  void eachPayloadRegainsItsOutputBeforeTheAllowlistOnlyWithTheServicesMeasuredForIt(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Map<TlsPayload, List<List<String>>> additions = new LinkedHashMap<>();
    additions.put(
        TlsPayloads.curl(),
        List.of(
            List.of("com.apple.SecurityServer"),
            List.of("com.apple.SecurityServer", "com.apple.TrustEvaluationAgent"),
            List.of("com.apple.SecurityServer", "com.apple.trustd.agent")
        )
    );
    additions.put(
        TlsPayloads.git(),
        List.of(
            List.of("com.apple.SecurityServer"),
            List.of("com.apple.SecurityServer", "com.apple.TrustEvaluationAgent", "com.apple.securityd.xpc"),
            List.of("com.apple.SecurityServer", "com.apple.trustd.agent")
        )
    );
    additions.put(TlsPayloads.python(), List.of(List.of("com.apple.trustd.agent")));
    additions.put(TlsPayloads.go(), List.of(List.of("com.apple.trustd.agent")));
    additions.put(
        TlsPayloads.rust(),
        List.of(List.of("com.apple.trustd.agent"), List.of("com.apple.trustd.agent", "com.apple.SecurityServer"))
    );
    additions.put(
        TlsPayloads.java(),
        List.of(
            List.of("com.apple.SecurityServer"),
            List.of("com.apple.SecurityServer", "com.apple.system.opendirectoryd.membership"),
            List.of("com.apple.SecurityServer", "com.apple.system.opendirectoryd.membership", "com.apple.bsd.dirhelper")
        )
    );
    additions.put(TlsPayloads.node(), List.of(List.of("com.apple.FSEvents")));
    additions.put(TlsPayloads.bun(), List.of(List.of("com.apple.FSEvents")));
    additions.put(TlsPayloads.opencode(), List.of(List.of("com.apple.FSEvents")));
    TlsCredentials credentials = TlsProbeServer.issue(Files.createDirectory(scratch.resolve("credentials")));
    List<String> verdicts = new ArrayList<>();
    for (Map.Entry<TlsPayload, List<List<String>>> addition : additions.entrySet()) {
      TlsPayload payload = addition.getKey();
      runs.incrementAndGet();
      Path todayWorkspace = Files.createDirectory(scratch.resolve("run-" + runs.get()));
      ServiceRouteOutcome today = payload.runIn(todayWorkspace, credentials, ServiceGrants.BEFORE_THE_ALLOWLIST);
      for (List<String> extra : addition.getValue()) {
        runs.incrementAndGet();
        Path workspace = Files.createDirectory(scratch.resolve("run-" + runs.get()));
        ServiceRouteOutcome added = payload.runIn(workspace, credentials, ServiceGrants.plus(ServiceGrants.PROTOTYPE, extra));
        boolean same = added.output()
            .equals(today.output());
        String difference = same
            ? ""
            : " only today: " + onlyIn(today.output(), added.output()) + " only added: " + onlyIn(added.output(), today.output());
        String verdict = payload.name() + " plus=" + String.join(",", extra) + " " + (same ? "matches today" : "still differs");
        verdicts.add(verdict);
        System.out.println("[add] payload=" + verdict + difference);
      }
    }
    int additionCount = additions.values()
        .stream()
        .mapToInt(List::size)
        .sum();

    assertThat(runs.get())
        .isEqualTo(additions.size() + additionCount);
    assertThat(verdicts)
        .containsExactly(
            "curl-tls plus=com.apple.SecurityServer still differs",
            "curl-tls plus=com.apple.SecurityServer,com.apple.TrustEvaluationAgent still differs",
            "curl-tls plus=com.apple.SecurityServer,com.apple.trustd.agent matches today",
            "git-tls plus=com.apple.SecurityServer still differs",
            "git-tls plus=com.apple.SecurityServer,com.apple.TrustEvaluationAgent,com.apple.securityd.xpc still differs",
            "git-tls plus=com.apple.SecurityServer,com.apple.trustd.agent matches today",
            "python-tls plus=com.apple.trustd.agent matches today",
            "go plus=com.apple.trustd.agent matches today",
            "rust plus=com.apple.trustd.agent still differs",
            "rust plus=com.apple.trustd.agent,com.apple.SecurityServer matches today",
            "java plus=com.apple.SecurityServer still differs",
            "java plus=com.apple.SecurityServer,com.apple.system.opendirectoryd.membership matches today",
            "java plus=com.apple.SecurityServer,com.apple.system.opendirectoryd.membership,com.apple.bsd.dirhelper matches today",
            "node-tls plus=com.apple.FSEvents matches today",
            "bun plus=com.apple.FSEvents matches today",
            "opencode plus=com.apple.FSEvents matches today"
        );
  }

  private ServiceRouteOutcome runWithout(List<String> services, PayloadRun run, Path scratch) throws IOException {
    runs.incrementAndGet();
    return run.in(
        Files.createDirectory(scratch.resolve("run-" + runs.get())),
        ServiceGrants.without(ServiceGrants.PROTOTYPE, services)
    );
  }

  private static List<String> onlyIn(String one, String other) {
    Set<String> otherLines = Set.copyOf(other.lines()
        .toList());
    return one.lines()
        .filter(line -> !otherLines.contains(line))
        .toList();
  }

  private static void requireProvisioned(TlsPayload payload) {
    payload.executables()
        .forEach(TestPayloads::provisioned);
  }

  private void sameOutputUnderBothProfiles(TlsPayload payload, Path scratchParameter) throws IOException {
    requireProvisioned(payload);
    Path scratch = scratchParameter.toRealPath();
    TlsCredentials credentials = TlsProbeServer.issue(Files.createDirectory(scratch.resolve("credentials")));
    final ServiceRouteOutcome today =
        payload.runIn(Files.createDirectory(scratch.resolve("today")), credentials, ServiceGrants.BEFORE_THE_ALLOWLIST);
    String start = ServiceRoutes.logStart();
    ServiceRouteOutcome finalProfile =
        payload.runIn(Files.createDirectory(scratch.resolve("final")), credentials, SeatbeltServiceGrants.DECIDED);
    List<SandboxReport> denials = ServiceRoutes.sandboxReports(start)
        .stream()
        .filter(finalProfile::ranIn)
        .filter(report -> !report.allowed())
        .toList();
    Set<String> otherDenials = new TreeSet<>();
    denials.stream()
        .filter(report -> !report.isServiceUse())
        .forEach(report -> otherDenials.add(report.process() + " " + report.operation() + " " + report.target()));
    Set<String> deniedServices = new TreeSet<>();
    denials.stream()
        .filter(SandboxReport::isServiceUse)
        .map(SandboxReport::target)
        .forEach(deniedServices::add);
    String tag = "[tls " + payload.name() + "] ";
    System.out.println(tag + "today=" + today);
    System.out.println(tag + "final=" + finalProfile);
    System.out.println(tag + "denied services under the final allowlist=" + deniedServices);
    System.out.println(tag + "other denials under the final allowlist=" + otherDenials);

    assertThat(today.output())
        .contains(payload.expected());
    assertThat(finalProfile.exitCode())
        .isEqualTo(today.exitCode());
    List<String> todayLines = today.output()
        .lines()
        .toList();
    List<String> decidedLines = finalProfile.output()
        .lines()
        .toList();
    assertThat(linesNoPatternMatches(decidedLines, payload.linesOnlyUnderTheDecidedGrants()))
        .containsExactlyElementsOf(linesNoPatternMatches(todayLines, payload.linesOnlyBeforeTheAllowlist()));
    assertThat(patternsNoLineMatches(payload.linesOnlyBeforeTheAllowlist(), todayLines))
        .isEmpty();
    assertThat(patternsNoLineMatches(payload.linesOnlyUnderTheDecidedGrants(), decidedLines))
        .isEmpty();
    if (payload.name()
        .equals("git-tls")) {
      assertThat(finalProfile.output())
          .containsPattern("(?m)^(?:fatal: failed to get: -50\nosxkeychain-get=128|failed to get: -50\nosxkeychain-get=1)$");
    }
  }

  private static List<String> linesNoPatternMatches(List<String> lines, List<String> patterns) {
    return lines.stream()
        .filter(line -> patterns.stream()
            .noneMatch(pattern -> Pattern.compile(pattern)
                .matcher(line)
                .find()))
        .toList();
  }

  private static List<String> patternsNoLineMatches(List<String> patterns, List<String> lines) {
    return patterns.stream()
        .filter(pattern -> lines.stream()
            .noneMatch(line -> Pattern.compile(pattern)
                .matcher(line)
                .find()))
        .toList();
  }
}
