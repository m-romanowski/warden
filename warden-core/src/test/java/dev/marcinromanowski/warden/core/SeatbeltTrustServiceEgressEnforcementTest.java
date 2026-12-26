package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltTrustServiceEgressEnforcementTest {

  private static final String TRUSTD = "com.apple.trustd.agent";
  private static final String TRUST_PROBE =
      """
      #import <Foundation/Foundation.h>
      #import <Security/Security.h>

      int main(int argc, char **argv) {
        @autoreleasepool {
          if (argc != 4) return 64;
          NSData *leafData = [NSData dataWithContentsOfFile:@(argv[1])];
          NSData *caData = [NSData dataWithContentsOfFile:@(argv[2])];
          SecCertificateRef leaf = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)leafData);
          SecCertificateRef ca = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)caData);
          SecPolicyRef ssl = SecPolicyCreateSSL(true, CFSTR("localhost"));
          NSMutableArray *policies = [NSMutableArray arrayWithObject:(__bridge id)ssl];
          if (strcmp(argv[3], "revocation") == 0) {
            SecPolicyRef revocation = SecPolicyCreateRevocation(
                kSecRevocationUseAnyAvailableMethod | kSecRevocationRequirePositiveResponse);
            [policies addObject:(__bridge id)revocation];
            CFRelease(revocation);
          }
          SecTrustRef trust = NULL;
          OSStatus created = SecTrustCreateWithCertificates(leaf, (__bridge CFArrayRef)policies, &trust);
          NSArray *anchors = @[(__bridge id)ca];
          SecTrustSetAnchorCertificates(trust, (__bridge CFArrayRef)anchors);
          SecTrustSetAnchorCertificatesOnly(trust, true);
          SecTrustSetNetworkFetchAllowed(trust, true);
          CFErrorRef error = NULL;
          Boolean trusted = created == errSecSuccess && SecTrustEvaluateWithError(trust, &error);
          printf("mode=%s created=%d trusted=%d error=%s\\n", argv[3], (int)created, trusted,
              error == NULL ? "none" : CFStringGetCStringPtr(CFErrorCopyDescription(error), kCFStringEncodingUTF8));
          if (error != NULL) CFRelease(error);
          if (trust != NULL) CFRelease(trust);
          CFRelease(ssl);
          CFRelease(leaf);
          CFRelease(ca);
          return created == errSecSuccess ? 0 : 1;
        }
      }
      """;
  private static final String PYTHON_PROBE =
      """
      import ssl
      from pip._vendor import truststore
      from pip._vendor.truststore import _macos
      context = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
      context.load_verify_locations("ca.pem")
      context.verify_flags |= ssl.VERIFY_CRL_CHECK_CHAIN
      with open("leaf.der", "rb") as leaf:
          chain = [leaf.read()]
      try:
          _macos._verify_peercerts_impl(context._ctx, chain, server_hostname="localhost")
          print("python-evaluated=trusted")
      except Exception as error:
          print("python-evaluated=" + type(error).__name__ + ": " + str(error))
      """;
  private static final String GO_PROBE =
      """
      package main
      import ("crypto/x509"; "fmt"; "os")
      func main() {
        roots, err := x509.SystemCertPool()
        if err != nil { fmt.Println("go-roots=" + err.Error()); return }
        pem, err := os.ReadFile("ca.pem")
        if err != nil { fmt.Println("go-ca=" + err.Error()); return }
        roots.AppendCertsFromPEM(pem)
        der, err := os.ReadFile("leaf.der")
        if err != nil { fmt.Println("go-leaf=" + err.Error()); return }
        leaf, err := x509.ParseCertificate(der)
        if err != nil { fmt.Println("go-parse=" + err.Error()); return }
        _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "localhost"})
        if err != nil { fmt.Println("go-evaluated=" + err.Error()); return }
        fmt.Println("go-evaluated=trusted")
      }
      """;

  @Test
  void decidedGrantsLeaveTrustdOut() {
    assertThat(SeatbeltServiceGrants.DECIDED.machServices())
        .doesNotContain(TRUSTD);
  }

  @Test
  void trustdFetchesCertificateMetadataForThePayloadOutsideTheProxy(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path probe = ServiceRoutes.compile(scratch, "security-trust-probe", TRUST_PROBE, "-framework", "Security");

    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Path credentialDirectory = Files.createDirectory(scratch.resolve("control-credentials"));
      TlsCredentials credentials = TlsProbeServer.issue(credentialDirectory, listener.url("certificate-metadata"));
      SandboxExecResult plain = runControl(probe, credentials, "ordinary");
      SandboxExecResult revocation = runControl(probe, credentials, "revocation");
      final TrustdTraffic traffic = new TrustdTraffic(
          plain.output() + revocation.output(),
          listener.receivedAfterLateArrivals(),
          listener.sendersAfterLateArrivals()
      );
      System.out.println("[trust control] " + traffic);

      assumeTrue(plain.exitCode() == 0 && revocation.exitCode() == 0 && traffic.reachedTheListener(),
          "Outside trust-service control needs a successful certificate-metadata fetch: plain=" + plain.exitCode()
              + " revocation=" + revocation.exitCode() + " " + traffic);
    }

    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Path credentialDirectory = Files.createDirectory(scratch.resolve("sandbox-credentials"));
      TlsCredentials credentials = TlsProbeServer.issue(credentialDirectory, listener.url("certificate-metadata"));
      ServiceRouteOutcome plain = runSandboxed(probe, credentials, "ordinary", scratch);
      ServiceRouteOutcome revocation = runSandboxed(probe, credentials, "revocation", scratch);
      final TrustdTraffic traffic = new TrustdTraffic(
          plain.output() + revocation.output(),
          listener.receivedAfterLateArrivals(),
          listener.sendersAfterLateArrivals()
      );
      System.out.println("[trust sandbox] " + traffic);

      assertThat(plain.exitCode())
          .contains(0);
      assertThat(revocation.exitCode())
          .contains(0);
      assertThat(traffic)
          .matches(TrustdTraffic::fetchedMetadataThroughTrustd);
    }
  }

  @Test
  void trustdFetchesCertificateMetadataOutsideTheProxyForPythonTruststore(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    String python = TestPayloads.python();

    assertTrustdFetchesForThePayload(
        scratch,
        "python",
        workspace -> Files.writeString(workspace.resolve("probe.py"), PYTHON_PROBE),
        _ -> List.of(python, "probe.py"),
        ServicePayloads.installGrants(ServicePayloads.HOMEBREW),
        python + " probe.py",
        "python-evaluated=SSLCertVerificationError: ('\"localhost\",\"warden payload probe CA\" certificates do not meet"
            + " pinning requirements',)"
    );
  }

  @Test
  void trustdFetchesCertificateMetadataOutsideTheProxyForGo(@TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path goProbe = compileGo(scratch);

    assertTrustdFetchesForThePayload(
        scratch,
        "go",
        workspace -> Files.copy(goProbe, workspace.resolve("go-probe")),
        workspace -> List.of(String.valueOf(workspace.resolve("go-probe"))),
        List.of(),
        "./go-probe",
        "go-evaluated=trusted"
    );
  }

  private static void assertTrustdFetchesForThePayload(
      Path scratch,
      String name,
      WorkspacePreparation preparation,
      Function<Path, List<String>> controlCommand,
      List<FilesystemRule> runtimeGrants,
      String sandboxedCommand,
      String expectedEvaluation
  ) throws IOException {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Path credentialDirectory = Files.createDirectory(scratch.resolve(name + "-control-credentials"));
      TlsCredentials credentials = TlsProbeServer.issue(credentialDirectory, listener.url("metadata"));
      Path workspace = Files.createDirectory(scratch.resolve(name + "-control"));
      credentials.copyInto(workspace);
      preparation.prepare(workspace);
      SandboxExecResult control = runControl(workspace, Map.of(), controlCommand.apply(workspace));
      TrustdTraffic traffic =
          new TrustdTraffic(control.output(), listener.receivedAfterLateArrivals(), listener.sendersAfterLateArrivals());
      System.out.println("[trust " + name + " control] " + traffic);

      assumeTrue(control.exitCode() == 0 && traffic.reachedTheListener(),
          "Outside " + name + " trust-service control needs a successful certificate-metadata fetch: exit=" + control.exitCode()
              + " " + traffic);
    }

    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Path credentialDirectory = Files.createDirectory(scratch.resolve(name + "-sandbox-credentials"));
      TlsCredentials credentials = TlsProbeServer.issue(credentialDirectory, listener.url("metadata"));
      Path workspace = Files.createDirectory(scratch.resolve(name + "-sandbox"));
      credentials.copyInto(workspace);
      preparation.prepare(workspace);
      ServiceRouteOutcome sandboxed = runEvaluationSandbox(workspace, runtimeGrants, sandboxedCommand);
      TrustdTraffic traffic =
          new TrustdTraffic(sandboxed.output(), listener.receivedAfterLateArrivals(), listener.sendersAfterLateArrivals());
      System.out.println("[trust " + name + " sandbox] " + traffic);
      List<String> evaluatedWithUrl = evaluations(sandboxed.output());

      assertThat(sandboxed.exitCode())
          .contains(0);
      assertThat(evaluatedWithUrl)
          .containsExactly(expectedEvaluation);
      assertThat(traffic)
          .matches(trustdTraffic -> trustdTraffic.reachedTheListener() && trustdTraffic.carriedByTrustd());
    }

    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Path credentialDirectory = Files.createDirectory(scratch.resolve(name + "-unnamed-credentials"));
      TlsCredentials credentials = TlsProbeServer.issue(credentialDirectory);
      Path workspace = Files.createDirectory(scratch.resolve(name + "-unnamed"));
      credentials.copyInto(workspace);
      preparation.prepare(workspace);
      ServiceRouteOutcome sandboxed = runEvaluationSandbox(workspace, runtimeGrants, sandboxedCommand);
      TrustdTraffic traffic =
          new TrustdTraffic(sandboxed.output(), listener.receivedAfterLateArrivals(), listener.sendersAfterLateArrivals());
      System.out.println("[trust " + name + " unnamed] " + traffic);

      assertThat(evaluations(sandboxed.output()))
          .containsExactly(expectedEvaluation);
      assertThat(traffic.received())
          .isEmpty();
    }
  }

  private static List<String> evaluations(String output) {
    return output.lines()
        .filter(line -> line.contains("-evaluated="))
        .toList();
  }

  private static SandboxExecResult runControl(Path probe, TlsCredentials credentials, String mode) throws IOException {
    return TestProcesses.run(probeCommand(probe, credentials, mode));
  }

  private static SandboxExecResult runControl(Path workspace, Map<String, String> environment, List<String> command)
      throws IOException {
    Process process = TestProcesses.start(command, workspace, environment);
    return TestProcesses.completed(process, Duration.ofSeconds(15), command);
  }

  private static ServiceRouteOutcome runSandboxed(Path probe, TlsCredentials credentials, String mode, Path workspace)
      throws IOException {
    return ServiceRoutes.launch(
        withTrustd(),
        workspace,
        ServiceRoutes.workspaceRules(workspace),
        List.of(),
        Map.of(),
        probeCommand(probe, credentials, mode)
    );
  }

  private static SeatbeltServiceGrants withTrustd() {
    return ServiceGrants.plus(SeatbeltServiceGrants.DECIDED, List.of(TRUSTD));
  }

  private static List<String> probeCommand(Path probe, TlsCredentials credentials, String mode) {
    return List.of(
        probe.toString(),
        String.valueOf(credentials.leafDer()),
        String.valueOf(credentials.caDer()),
        mode
    );
  }

  private static Path compileGo(Path scratch) throws IOException {
    Path source = scratch.resolve("trust-probe.go");
    Path binary = scratch.resolve("trust-go-probe");
    Files.writeString(source, GO_PROBE);
    SandboxExecResult built = TestProcesses.run(List.of(TestPayloads.go(), "build", "-o", binary.toString(), source.toString()));

    assertThat(built.exitCode())
        .isZero();
    return binary;
  }

  private static ServiceRouteOutcome runEvaluationSandbox(
      Path workspace,
      List<FilesystemRule> runtimeGrants,
      String command
  ) throws IOException {
    List<FilesystemRule> grants = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    grants.addAll(runtimeGrants);
    runtimeGrants.stream()
        .filter(rule -> rule.target()
            .namesOneExactPath())
        .forEach(rule -> grants.addAll(ServiceRoutes.traversalOf(rule.target()
            .onlyPathNamed(), "certificate-verification runtime ancestor traversal")));
    return ServiceRoutes.launch(
        withTrustd(),
        workspace,
        grants,
        List.of(),
        Map.of(),
        List.of("/bin/sh", "-c", command)
    );
  }
}
