package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
class DefaultStackJvmProxyRouteTest {

  static final String TARGET = "jvm-route.invalid";

  static final String PROBE =
      """
      import java.net.HttpURLConnection;
      import java.net.InetSocketAddress;
      import java.net.Proxy;
      import java.net.URI;
      import java.net.URL;

      public class Probe {
        public static void main(String[] arguments) {
          try {
            URI proxy = URI.create(System.getenv("HTTPS_PROXY"));
            Proxy through = new Proxy(Proxy.Type.HTTP, new InetSocketAddress(proxy.getHost(), proxy.getPort()));
            URI address = URI.create("https://%s/");
            URL target = address.toURL();
            HttpURLConnection connection = (HttpURLConnection) target.openConnection(through);
            connection.setConnectTimeout(5000);
            connection.setReadTimeout(5000);
            System.out.println("https=" + connection.getResponseCode());
          } catch (Exception e) {
            Class<?> failure = e.getClass();
            String kind = failure.getSimpleName();
            System.out.println("https=error " + kind + ": " + e.getMessage());
          }
        }
      }
      """
          .formatted(TARGET);

  @Test
  @EnabledOnOs(OS.MAC)
  void defaultStackJvmIsRefusedItsConnectToWardensProxyOnMacOs(@TempDir Path scratch) throws IOException {
    String start = ServiceRoutes.logStart();
    ServiceRouteOutcome outcome = runTheProbe(scratch.toRealPath());
    String proxyPort = proxyPort(outcome);
    List<SandboxReport> denials = ServiceRoutes.sandboxReports(start)
        .stream()
        .filter(outcome::ranIn)
        .filter(report -> !report.allowed())
        .toList();

    assertThat(outcome.output()
        .lines())
        .anyMatch(line -> line.startsWith("https="));
    assertThat(outcome.output())
        .contains("https=error SocketException: Operation not permitted");
    assertThat(outcome.proxyLines())
        .noneMatch(line -> line.startsWith("CONNECT "));
    assertThat(denials)
        .anyMatch(report -> report.operation()
            .equals("network-outbound") && report.target()
            .equals("remote:*:" + proxyPort));
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void jvmPreferringIpv4ThroughJavaToolOptionsReachesWardensProxyOnMacOs(@TempDir Path scratch) throws IOException {
    ServiceRouteOutcome outcome = runTheProbe(scratch.toRealPath(), Map.of("JAVA_TOOL_OPTIONS", "-Djava.net.preferIPv4Stack=true"));

    assertThat(outcome.output()
        .lines())
        .anyMatch(line -> line.startsWith("https="));
    assertThat(outcome.proxyLines())
        .contains("CONNECT " + TARGET + ":443 decision=DENY");
    assertThat(outcome.output())
        .contains("https=error IOException: Unable to tunnel through proxy. Proxy returns \"HTTP/1.1 403 Forbidden\"");
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void defaultStackJvmReachesWardensProxyOnLinux(@TempDir Path scratch) throws IOException {
    ServiceRouteOutcome outcome = runTheProbe(scratch.toRealPath());

    assertThat(outcome.output()
        .lines())
        .anyMatch(line -> line.startsWith("https="));
    assertThat(outcome.proxyLines())
        .contains("CONNECT " + TARGET + ":443 decision=DENY");
    assertThat(outcome.output())
        .contains("https=error IOException: Unable to tunnel through proxy. Proxy returns \"HTTP/1.1 403 Forbidden\"");
  }

  private static ServiceRouteOutcome runTheProbe(Path scratch) throws IOException {
    return runTheProbe(scratch, Map.of());
  }

  private static ServiceRouteOutcome runTheProbe(Path scratch, Map<String, String> environment) throws IOException {
    Path workspace = Files.createDirectory(scratch.resolve("workspace"));
    Files.writeString(workspace.resolve("Probe.java"), PROBE);
    String home = System.getProperty("java.home");
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.addAll(ServicePayloads.jdkGrants(home));
    rules.addAll(ServicePayloads.traversalOf(workspace));
    rules.addAll(ServicePayloads.traversalOf(Path.of(home)));
    List<String> lines = new CopyOnWriteArrayList<>();
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), lines::add);
    ServiceRouteOutcome outcome = ServiceRoutes.launchThrough(launcher, lines, workspace, rules, List.of(), environment,
        List.of(home + "/bin/java", "-Xshare:auto", "Probe.java"));
    System.out.println("[jvm route] " + outcome);
    return outcome;
  }

  private static String proxyPort(ServiceRouteOutcome outcome) {
    return outcome.proxyLines()
        .stream()
        .filter(line -> line.startsWith("proxy started port="))
        .map(line -> line.substring("proxy started port=".length()))
        .findFirst()
        .orElseThrow();
  }
}
