package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.core.SeatbeltProfileGenerator.ServiceAccess;
import dev.marcinromanowski.warden.core.ServiceRoutes.Listener;
import dev.marcinromanowski.warden.core.ServiceRoutes.Outcome;
import dev.marcinromanowski.warden.core.TlsProbeServer.Credentials;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltTrustServiceEgressEnforcementTest {

  private static final String TRUSTD = "com.apple.trustd.agent";
  private static final String PYTHON = "/opt/homebrew/bin/python3";
  private static final String GO_ROOT = "/Users/admin/services-tests/go";
  private static final String GO = GO_ROOT + "/bin/go";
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
      unset HTTP_PROXY HTTPS_PROXY; export PROBE_PORT=$P
      """;

  private ServiceAccess previousAccess;
  private String previousExtraServices;

  @BeforeEach
  void rememberProfileSettings() {
    previousAccess = SeatbeltProfileGenerator.serviceAccess;
    previousExtraServices = SeatbeltProfileGenerator.withExtraServices;
  }

  @AfterEach
  void restoreProfileSettings() {
    SeatbeltProfileGenerator.serviceAccess = previousAccess;
    SeatbeltProfileGenerator.withExtraServices = previousExtraServices;
  }

  @Test
  void grantingTrustdLetsCertificateVerificationBypassTheProxy(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path probe =
        ServiceRoutes.compile(
            scratch, "security-trust-probe", TRUST_PROBE, "-framework", "Security");

    List<String> controlTraffic;
    try (Listener listener = Listener.open()) {
      Credentials credentials =
          TlsProbeServer.issue(
              Files.createDirectory(scratch.resolve("control-credentials")),
              listener.url("certificate-metadata"));
      SandboxExecResult plain = runControl(probe, credentials, "ordinary");
      SandboxExecResult revocation = runControl(probe, credentials, "revocation");
      controlTraffic = listener.receivedAfterLateArrivals();
      System.out.println("[trust control senders] " + listener.sendersAfterLateArrivals());
      assertThat(plain.exitCode()).isZero();
      assertThat(revocation.exitCode()).isZero();
      assertThat(controlTraffic).isNotEmpty();
    }

    try (Listener listener = Listener.open()) {
      Credentials credentials =
          TlsProbeServer.issue(
              Files.createDirectory(scratch.resolve("sandbox-credentials")),
              listener.url("certificate-metadata"));
      Outcome plain = runSandboxed(probe, credentials, "ordinary", scratch);
      Outcome revocation = runSandboxed(probe, credentials, "revocation", scratch);
      List<String> escapedTraffic = listener.receivedAfterLateArrivals();
      List<String> senders = listener.sendersAfterLateArrivals();
      System.out.println("[trust sandbox senders] " + senders);

      assertThat(plain.exitCode()).contains(0);
      assertThat(revocation.exitCode()).contains(0);
      assertThat(escapedTraffic)
          .anyMatch(request -> request.contains("/ocsp/") || request.contains("/issuer"));
      assertThat(senders).anyMatch(sender -> sender.contains("trustd"));
    }
  }

  @Test
  void pythonTruststoreAndGoVerificationWithTrustdRecordAnyProxyBypass(
      @TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    assertThat(Path.of(PYTHON)).isExecutable();
    assertThat(Path.of(GO)).isExecutable();
    Path goProbe = compileGo(scratch);

    try (Listener listener = Listener.open()) {
      Credentials credentials =
          TlsProbeServer.issue(
              Files.createDirectory(scratch.resolve("language-control-credentials")),
              listener.url("metadata"));
      Path pythonWorkspace = Files.createDirectory(scratch.resolve("python-control"));
      preparePython(pythonWorkspace, credentials);
      Path goWorkspace = Files.createDirectory(scratch.resolve("go-control"));
      credentials.copyInto(goWorkspace);
      try (TlsProbeServer server = TlsProbeServer.listening(credentials)) {
        String port = server.port().orElseThrow();
        SandboxExecResult python =
            runControl(pythonWorkspace, Map.of("PROBE_PORT", port), List.of(PYTHON, "probe.py"));
        SandboxExecResult go =
            runControl(goWorkspace, Map.of("PROBE_PORT", port), List.of(goProbe.toString()));
        assertThat(python.exitCode()).isZero();
        assertThat(go.exitCode()).isZero();
      }
      assertThat(listener.receivedAfterLateArrivals()).isNotEmpty();
      System.out.println("[trust language control senders] " + listener.sendersAfterLateArrivals());
    }

    try (Listener listener = Listener.open()) {
      Credentials credentials =
          TlsProbeServer.issue(
              Files.createDirectory(scratch.resolve("language-sandbox-credentials")),
              listener.url("metadata"));
      Path pythonWorkspace = Files.createDirectory(scratch.resolve("python-sandbox"));
      preparePython(pythonWorkspace, credentials);
      Outcome python =
          runTlsSandbox(
              pythonWorkspace,
              credentials,
              ServicePayloads.installGrants(ServicePayloads.HOMEBREW),
              PYTHON + " probe.py");
      Path goWorkspace = Files.createDirectory(scratch.resolve("go-sandbox"));
      credentials.copyInto(goWorkspace);
      Files.copy(goProbe, goWorkspace.resolve("go-probe"));
      Outcome go = runTlsSandbox(goWorkspace, credentials, List.of(), "./go-probe");

      assertThat(python.exitCode()).contains(0);
      assertThat(go.exitCode()).contains(0);
      assertThat(listener.receivedAfterLateArrivals()).isNotEmpty();
      List<String> senders = listener.sendersAfterLateArrivals();
      System.out.println("[trust language sandbox senders] " + senders);
      assertThat(senders).anyMatch(sender -> sender.contains("trustd"));
    }
  }

  private static SandboxExecResult runControl(Path probe, Credentials credentials, String mode)
      throws IOException {
    return TestProcesses.run(
        List.of(
            probe.toString(),
            credentials.leafDer().toString(),
            credentials.caDer().toString(),
            mode));
  }

  private static Outcome runSandboxed(
      Path probe, Credentials credentials, String mode, Path workspace) throws IOException {
    SeatbeltProfileGenerator.serviceAccess = ServiceAccess.PROTOTYPE;
    SeatbeltProfileGenerator.withExtraServices = TRUSTD;
    return ServiceRoutes.launch(
        workspace,
        ServiceRoutes.workspaceRules(workspace),
        List.of(),
        Map.of(),
        List.of(
            probe.toString(),
            credentials.leafDer().toString(),
            credentials.caDer().toString(),
            mode));
  }

  private static Path compileGo(Path scratch) throws IOException {
    Path source = scratch.resolve("trust-probe.go");
    Path binary = scratch.resolve("trust-go-probe");
    Files.writeString(source, GO_PROBE);
    SandboxExecResult built =
        TestProcesses.run(List.of(GO, "build", "-o", binary.toString(), source.toString()));
    assertThat(built.exitCode()).isZero();
    return binary;
  }

  private static void preparePython(Path workspace, Credentials credentials) throws IOException {
    credentials.copyInto(workspace);
    Files.writeString(workspace.resolve("probe.py"), PYTHON_PROBE);
  }

  private static SandboxExecResult runControl(
      Path workspace, Map<String, String> environment, List<String> command) throws IOException {
    Process process = TestProcesses.start(command, workspace, environment);
    boolean finished;
    try {
      finished = process.waitFor(Duration.ofSeconds(15).toMillis(), TimeUnit.MILLISECONDS);
    } catch (InterruptedException _) {
      Thread.currentThread().interrupt();
      finished = false;
    }
    if (!finished) {
      process.destroyForcibly();
      throw new AssertionError("certificate-verification control did not complete: " + command);
    }
    return new SandboxExecResult(
        process.exitValue(),
        new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
  }

  private static Outcome runTlsSandbox(
      Path workspace, Credentials credentials, List<FilesystemRule> runtimeGrants, String command)
      throws IOException {
    SeatbeltProfileGenerator.serviceAccess = ServiceAccess.PROTOTYPE;
    SeatbeltProfileGenerator.withExtraServices = TRUSTD;
    List<FilesystemRule> grants = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    grants.addAll(runtimeGrants);
    runtimeGrants.stream()
        .filter(rule -> rule.target().namesOneExactPath())
        .forEach(rule -> grants.addAll(traversalOf(rule.target().onlyPathNamed())));
    try (TlsProbeServer server = TlsProbeServer.awaitingThePortIn(workspace, credentials)) {
      return ServiceRoutes.launch(
          workspace,
          grants,
          List.of(),
          Map.of(),
          List.of("/bin/sh", "-c", START_TLS_SERVER + command));
    }
  }

  private static List<FilesystemRule> traversalOf(Path directory) {
    List<FilesystemRule> rules = new ArrayList<>();
    for (Path ancestor = directory.getParent(); ancestor != null; ancestor = ancestor.getParent()) {
      rules.add(
          FilesystemRule.allow(
              dev.marcinromanowski.warden.api.RulePath.literal(ancestor),
              "certificate-verification runtime ancestor traversal",
              dev.marcinromanowski.warden.api.AccessKind.READ));
    }
    return rules;
  }
}
