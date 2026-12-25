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
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
class DefaultStackJvmProxyRouteTest {

  static final String TARGET = "jvm-route.example";
  static final String RESERVED_TARGET = "jvm-route.invalid";
  static final String RESERVED_LINE = "CONNECT " + RESERVED_TARGET + ":443 refused=403 a reserved name is brokered over plain http only";
  static final String REFUSED_TUNNEL = "https=error IOException: Unable to tunnel through proxy. Proxy returns \"HTTP/1.1 403 Forbidden\"";
  static final int REPORT_READS = 10;

  static final String PROBE_TEMPLATE =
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
      """;

  @Test
  @EnabledOnOs(OS.MAC)
  void defaultStackJvmIsRefusedItsConnectToWardensProxyOnMacOs(@TempDir Path scratch) throws IOException {
    String start = ServiceRoutes.logStart();
    ServiceRouteOutcome outcome = runTheProbe(scratch.toRealPath());
    String refusal = "network-outbound remote:*:" + proxyPort(outcome);

    assertThat(outcome.output()
        .lines())
        .anyMatch(line -> line.startsWith("https="));
    assertThat(outcome.output())
        .contains("https=error SocketException: Operation not permitted");
    assertThat(outcome.proxyLines())
        .noneMatch(line -> line.startsWith("CONNECT "));
    assertThat(deniedUntilReported(start, outcome, refusal))
        .contains(refusal);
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
        .contains(REFUSED_TUNNEL);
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
        .contains(REFUSED_TUNNEL);
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void defaultStackJvmGetsTheReservedRefusalForaNameUnderInvalidOnLinux(@TempDir Path scratch) throws IOException {
    ServiceRouteOutcome outcome = runTheProbe(scratch.toRealPath(), Map.of(), RESERVED_TARGET);

    assertThat(outcome.proxyLines())
        .contains(RESERVED_LINE)
        .noneMatch(line -> line.startsWith("CONNECT " + RESERVED_TARGET + ":443 decision="));
    assertThat(outcome.output())
        .contains(REFUSED_TUNNEL);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void jvmPreferringIpv4GetsTheReservedRefusalForaNameUnderInvalidOnMacOs(@TempDir Path scratch) throws IOException {
    ServiceRouteOutcome outcome = runTheProbe(scratch.toRealPath(), Map.of("JAVA_TOOL_OPTIONS", "-Djava.net.preferIPv4Stack=true"),
        RESERVED_TARGET);

    assertThat(outcome.proxyLines())
        .contains(RESERVED_LINE)
        .noneMatch(line -> line.startsWith("CONNECT " + RESERVED_TARGET + ":443 decision="));
    assertThat(outcome.output())
        .contains(REFUSED_TUNNEL);
  }

  private static ServiceRouteOutcome runTheProbe(Path scratch) throws IOException {
    return runTheProbe(scratch, Map.of(), TARGET);
  }

  private static ServiceRouteOutcome runTheProbe(Path scratch, Map<String, String> environment) throws IOException {
    return runTheProbe(scratch, environment, TARGET);
  }

  private static ServiceRouteOutcome runTheProbe(Path scratch, Map<String, String> environment, String target) throws IOException {
    Path workspace = Files.createDirectory(scratch.resolve("workspace"));
    Files.writeString(workspace.resolve("Probe.java"), PROBE_TEMPLATE.formatted(target));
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

  private static List<String> deniedUntilReported(String start, ServiceRouteOutcome outcome, String wanted) throws IOException {
    long started = System.nanoTime();
    List<String> denied = List.of();
    int read = 0;
    while (read < REPORT_READS && !denied.contains(wanted)) {
      read++;
      denied = ServiceRoutes.sandboxReports(start)
          .stream()
          .filter(outcome::ranIn)
          .filter(report -> !report.allowed())
          .map(report -> report.operation() + " " + report.target())
          .distinct()
          .toList();
    }
    System.out.println("[jvm route] " + (denied.contains(wanted) ? "reported" : "not reported") + " after " + read + " reads in "
        + TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) + " ms, denied " + denied);
    return denied;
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
