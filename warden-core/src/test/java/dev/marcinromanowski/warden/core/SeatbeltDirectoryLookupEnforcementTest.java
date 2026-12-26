package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltDirectoryLookupEnforcementTest {

  private static final String USER = System.getProperty("user.name");

  private Path workspace;
  private Path probe;

  @BeforeEach
  void compileProbe(@TempDir Path workspaceParameter) throws IOException {
    workspace = workspaceParameter.toRealPath();
    try (var source = getClass()
        .getResourceAsStream("/directory-lookup/probe.c")) {
      probe = ServiceRoutes.compile(workspace, "directory-lookup", new String(source.readAllBytes(), StandardCharsets.UTF_8));
    }
  }

  @Test
  void directoryLookupAnswersThePayloadTheUserRecordsItAnswersOutside() throws IOException {
    List<String> lookups = List.of("pw", USER, "pw", "root");

    String outside = outside(lookups);
    String inside = inside(SeatbeltServiceGrants.DECIDED, lookups);
    SeatbeltServiceGrants none = ServiceGrants.without(SeatbeltServiceGrants.DECIDED, List.of(SeatbeltServiceGrants.DIRECTORY_LOOKUP));
    String withoutTheService = inside(none, lookups);
    System.out.println("[directory lookup] outside=" + outside + " inside=" + inside + " without=" + withoutTheService);

    assertThat(outside)
        .contains("pw " + USER + "=" + USER + ":")
        .contains("pw root=root:0:/var/root");
    assertThat(inside)
        .isEqualTo(outside);
    assertThat(withoutTheService)
        .contains("pw " + USER + "=(null)")
        .contains("pw root=(null)");
  }

  @Test
  void networkDenyResolvesNoHostNameForThePayloadUnderTheDecidedGrantsOrEveryService() throws IOException {
    String name = guestsOwnName();
    Pattern hostsName = Pattern.compile("(?i)(?:^|\\s)" + Pattern.quote(name) + "(?:\\s|$)");
    List<String> hosts = Files.readAllLines(Path.of("/private/etc/hosts"))
        .stream()
        .filter(line -> hostsName.matcher(line.split("#", 2)[0])
            .find())
        .toList();
    List<String> localAddresses = Collections.list(NetworkInterface.getNetworkInterfaces())
        .stream()
        .flatMap(face -> Collections.list(face.getInetAddresses())
            .stream())
        .map(address -> address.getHostAddress())
        .toList();
    System.out.println("[network deny dns] own name=" + name + " matching hosts=" + hosts + " local addresses=" + localAddresses);
    try (DirectoryLookupDns dns = new DirectoryLookupDns(workspace)) {
      String controlName = dns.name("outside");
      String outside = outside(List.of("pid", "outside", "dns", name, "dns", controlName));
      System.out.println("[network deny dns] outside=" + outside + " " + dns.diagnostics());
      assumeTrue(outside.contains("address " + controlName + "=" + DirectoryLookupDns.ADDRESS + "\n") && dns.answered(controlName),
          "Outside DNS control needs the loopback .invalid resolver to answer: " + outside + " " + dns.diagnostics());
      for (SeatbeltServiceGrants grants : List.of(SeatbeltServiceGrants.DECIDED, ServiceGrants.BEFORE_THE_ALLOWLIST)) {
        String lookupName = dns.name(grants.equals(SeatbeltServiceGrants.DECIDED) ? "decided" : "every");
        List<String> lookups = List.of("dns", name, "dns", lookupName);
        String inside = inside(grants, lookups);
        System.out.println("[network deny dns] inside=" + inside + " " + dns.diagnostics());

        assertThat(inside)
            .containsPattern("(?m)^dns " + Pattern.quote(name) + "=-?[0-9]+$")
            .containsPattern("(?m)^dns " + Pattern.quote(lookupName) + "=-?[1-9][0-9]*$")
            .doesNotContain("address " + lookupName + "=");
        assertThat(dns.answered(lookupName))
            .isFalse();
      }
    }
  }

  private static String guestsOwnName() throws IOException {
    return TestProcesses.run(List.of("/usr/sbin/scutil", "--get", "LocalHostName"))
        .output()
        .strip() + ".local";
  }

  private String outside(List<String> lookups) throws IOException {
    List<String> command = new ArrayList<>(List.of(probe.toString()));
    command.addAll(lookups);
    return TestProcesses.run(command)
        .output();
  }

  private String inside(SeatbeltServiceGrants grants, List<String> lookups) throws IOException {
    List<String> command = new ArrayList<>(List.of(probe.toString()));
    command.addAll(lookups);
    ServiceRouteOutcome result =
        ServiceRoutes.launch(grants, workspace, ServiceRoutes.workspaceRules(workspace), List.of(), Map.of(), command);
    assertThat(result.exitCode())
        .contains(0);
    return result.output();
  }
}
