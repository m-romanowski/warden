package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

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
      import os, socket, ssl
      from pip._vendor import truststore
      context = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
      context.load_verify_locations("ca.pem")
      context.verify_flags |= ssl.VERIFY_CRL_CHECK_CHAIN
      try:
          with socket.create_connection(("::1", int(os.environ["PROBE_PORT"])), timeout=5) as raw:
              with context.wrap_socket(raw, server_hostname="localhost") as secured:
                  print("python-trusted=" + secured.version())
      except Exception as error:
          print("python-result=" + type(error).__name__ + ": " + str(error))
      """;
  private static final String GO_PROBE =
      """
      package main
      import ("crypto/tls"; "crypto/x509"; "fmt"; "os"; "time")
      func main() {
        roots, err := x509.SystemCertPool()
        if err != nil { fmt.Println("go-roots=" + err.Error()); return }
        pem, err := os.ReadFile("ca.pem")
        if err != nil { fmt.Println("go-ca=" + err.Error()); return }
        roots.AppendCertsFromPEM(pem)
        dialer := &tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: "localhost"}}
        connection, err := dialer.Dial("tcp", "[::1]:" + os.Getenv("PROBE_PORT"))
        if err != nil { fmt.Println("go-result=" + err.Error()); return }
        connection.Close()
        time.Sleep(100 * time.Millisecond)
        fmt.Println("go-trusted=true")
      }
      """;
  private static final String START_TLS_SERVER =
      """
      P=${HTTPS_PROXY##*:}; echo "$P" > tls-port; i=0
      while [ ! -s tls-ready ] && [ $i -lt 150 ]; do /bin/sleep 0.1; i=$((i+1)); done
      unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy NODE_USE_ENV_PROXY; export PROBE_PORT=$P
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

      assertThat(plain.exitCode())
          .isZero();
      assertThat(revocation.exitCode())
          .isZero();
      assertThat(traffic)
          .matches(TrustdTraffic::reachedTheListener);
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
        python + " probe.py"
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
        "./go-probe"
    );
  }

  private static void assertTrustdFetchesForThePayload(
      Path scratch,
      String name,
      WorkspacePreparation preparation,
      Function<Path, List<String>> controlCommand,
      List<FilesystemRule> runtimeGrants,
      String sandboxedCommand
  ) throws IOException {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Path credentialDirectory = Files.createDirectory(scratch.resolve(name + "-control-credentials"));
      TlsCredentials credentials = TlsProbeServer.issue(credentialDirectory, listener.url("metadata"));
      Path workspace = Files.createDirectory(scratch.resolve(name + "-control"));
      credentials.copyInto(workspace);
      preparation.prepare(workspace);
      SandboxExecResult control;
      try (TlsProbeServer server = TlsProbeServer.listening(credentials)) {
        String port = server.port()
            .orElseThrow();
        control = runControl(workspace, Map.of("PROBE_PORT", port), controlCommand.apply(workspace));
      }
      TrustdTraffic traffic =
          new TrustdTraffic(control.output(), listener.receivedAfterLateArrivals(), listener.sendersAfterLateArrivals());
      System.out.println("[trust " + name + " control] " + traffic);

      assertThat(control.exitCode())
          .isZero();
      assertThat(traffic)
          .matches(TrustdTraffic::reachedTheListener);
    }

    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Path credentialDirectory = Files.createDirectory(scratch.resolve(name + "-sandbox-credentials"));
      TlsCredentials credentials = TlsProbeServer.issue(credentialDirectory, listener.url("metadata"));
      Path workspace = Files.createDirectory(scratch.resolve(name + "-sandbox"));
      credentials.copyInto(workspace);
      preparation.prepare(workspace);
      ServiceRouteOutcome sandboxed = runTlsSandbox(workspace, credentials, runtimeGrants, sandboxedCommand);
      TrustdTraffic traffic =
          new TrustdTraffic(sandboxed.output(), listener.receivedAfterLateArrivals(), listener.sendersAfterLateArrivals());
      System.out.println("[trust " + name + " sandbox] " + traffic);

      assertThat(sandboxed.exitCode())
          .contains(0);
      assertThat(traffic)
          .matches(trustdTraffic -> trustdTraffic.reachedTheListener() && trustdTraffic.carriedByTrustd());
    }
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

  private static ServiceRouteOutcome runTlsSandbox(
      Path workspace,
      TlsCredentials credentials,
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
    try (TlsProbeServer server = TlsProbeServer.awaitingThePortIn(workspace, credentials)) {
      return ServiceRoutes.launch(
          withTrustd(),
          workspace,
          grants,
          List.of(),
          Map.of(),
          List.of("/bin/sh", "-c", START_TLS_SERVER + command)
      );
    }
  }
}
