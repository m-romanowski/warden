package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
class OsSandboxedProcessLauncherProxyRouteTest {

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(30);
  private static final Path HOMEBREW = Path.of("/opt/homebrew");
  private static final Map<String, String> CLIENTS = OS.MAC.isCurrentOs()
      ? Map.of(
          "curl", "/usr/bin/curl", "wget", "/opt/homebrew/bin/wget", "node", "/opt/homebrew/bin/node", "python", "/opt/homebrew/bin/python3"
      )
      : Map.of("curl", "/usr/bin/curl", "wget", "/usr/bin/wget", "node", "/usr/bin/node", "python", "/usr/bin/python3");
  private static final Map<String, String> REQUESTS = Map.of(
      "curl", "CLIENT -s -o /dev/null -m 5 URL",
      "wget", "CLIENT -q -O /dev/null -T 5 -t 1 URL",
      "node", "CLIENT -e 'const asked = fetch(process.argv[1]); asked.then(() => process.exit(0), () => process.exit(7))' URL"
  );

  @Test
  @EnabledOnOs(OS.LINUX)
  void refusesTheCallersNoProxyAndGivesTheChildExactlyTheLoopbackNamesOnLinux(@TempDir Path tempDirParameter)
      throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    for (String name : List.of("NO_PROXY", "no_proxy")) {
      SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
          .sandboxRoot(tempDirParameter.toRealPath())
          .logFile(tempDirParameter.resolve("refused.log")
              .toFile())
          .environment(name, "k-own.example");
      assertThatThrownBy(builder::build)
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessageContaining(name);
    }

    String output = launch(
        tempDirParameter,
        "env | grep -i '^no_proxy='; echo ALL_PROXY=$ALL_PROXY;"
            + " echo NODE_USE_ENV_PROXY=$NODE_USE_ENV_PROXY;"
            + " python3 -I -c 'import urllib.request as u; print(\"PY_BYPASS:\" + \",\".join(str(u.proxy_bypass(h))"
            + " for h in (\"localhost\", \"127.0.0.1\", \"k-py.example\")))';"
            + " curl -s -o /dev/null -m 5 -w 'PROXIED:%{http_code}\\n' http://k-proxied.example/",
        Map.of(),
        diagnostics
    );

    assertThat(output.lines()
        .filter(line -> line.toLowerCase(Locale.ROOT)
            .startsWith("no_proxy=")))
        .containsExactlyInAnyOrder("NO_PROXY=localhost,127.0.0.1,::1", "no_proxy=localhost,127.0.0.1,::1");
    assertThat(output.lines())
        .contains(
            "ALL_PROXY=http://127.0.0.1:" + BwrapNetworkBridgeScript.EGRESS_BRIDGE_PORT,
            "NODE_USE_ENV_PROXY=1",
            "PY_BYPASS:True,True,False",
            "PROXIED:403"
        );
    assertThat(diagnostics)
        .contains("HTTP GET http://k-proxied.example/ decision=DENY");
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void refusesTheCallersNoProxyAndGivesTheChildNoneOnMacOs(@TempDir Path tempDirParameter) throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    for (String name : List.of("NO_PROXY", "no_proxy")) {
      SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
          .sandboxRoot(tempDirParameter.toRealPath())
          .logFile(tempDirParameter.resolve("refused.log")
              .toFile())
          .environment(name, "k-own.example");
      assertThatThrownBy(builder::build)
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessageContaining(name);
    }

    String output = launch(tempDirParameter, "env | grep -ic '^no_proxy='; echo DONE", Map.of(), diagnostics);

    assertThat(output.lines())
        .containsSubsequence("0", "DONE");
    assertThat(diagnostics)
        .noneMatch(line -> line.contains("decision="));
  }

  @Test
  void refusesHostSpelledWithEmptyLabelBeforeAnyDecisionThroughRealLaunch(@TempDir Path tempDirParameter)
      throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    String output = launch(
        tempDirParameter,
        "curl -s -o /dev/null -m 10 -w 'ONE_DOT_FORWARD:%{http_code}\\n' http://k-dots.example./;"
            + " curl -s -o /dev/null -m 10 -w 'TWO_DOTS_FORWARD:%{http_code}\\n' http://k-dots.example../;"
            + " curl -s -o /dev/null -m 10 -w 'TWO_DOTS_TUNNEL:%{http_connect}\\n' https://k-dots.example../;"
            + " curl -s -o /dev/null -m 10 -w 'OTHER_FORWARD:%{http_code}\\n' http://k-other.example/",
        Map.of(),
        List.of(
            new NetworkRule("k-dots.example", Optional.empty(), Decision.DENY, "the one denied host"),
            NetworkRule.allowHost("*", "every other host")
        ),
        List.of(),
        diagnostics
    );

    assertThat(output.lines()
        .filter(line -> line.matches("^[A-Z_]+:.*")))
        .containsExactly("ONE_DOT_FORWARD:403", "TWO_DOTS_FORWARD:400", "TWO_DOTS_TUNNEL:400", "OTHER_FORWARD:502");
    assertThat(diagnostics)
        .contains("HTTP GET http://k-dots.example./ decision=DENY", "HTTP GET http://k-other.example/ decision=ALLOW")
        .noneMatch(line -> line.contains("k-dots.example..") && line.contains("decision="));
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void leavesCurlAndWgetSteeredByTheirOwnConfigurationOnlyTheRouteTheKernelRefuses(@TempDir Path tempDirParameter)
      throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    String output = launch(
        tempDirParameter,
        "mkdir -p \"$PWD/curl-home\" && printf 'proxy = \"http://10.9.9.9:3128\"\\n' > \"$PWD/curl-home/.curlrc\";"
            + " printf 'http_proxy = http://10.9.9.9:3128\\nuse_proxy = on\\n' > \"$PWD/wgetrc\";"
            + " CURL_HOME=\"$PWD/curl-home\" curl -s -o /dev/null -m 10 http://k-curlrc.example/; echo CURL_HOME_EXIT:$?;"
            + " WGETRC=\"$PWD/wgetrc\" wget -q -O /dev/null -T 10 -t 1 http://k-wgetrc.example/; echo WGETRC_EXIT:$?;"
            + " curl -s -o /dev/null -m 10 -w 'CONTROL:%{http_code}\\n' http://k-control.example/",
        Map.of(),
        List.of(),
        List.of(FilesystemRule.allow(
            RulePath.tree(tempDirParameter.toRealPath()
                .resolve("workspace")), "the configuration the test writes", AccessKind.READ, AccessKind.WRITE
        )),
        diagnostics
    );

    assertThat(output.lines()
        .filter(line -> line.matches("^[A-Z_]+:.*")))
        .containsExactly("CURL_HOME_EXIT:7", "WGETRC_EXIT:4", "CONTROL:403");
    assertThat(diagnostics)
        .contains("HTTP GET http://k-control.example/ decision=DENY")
        .noneMatch(line -> line.contains("k-curlrc.example") || line.contains("k-wgetrc.example"));
  }

  @Test
  void leavesCurlSteeredByCurlHomeOnlyTheRouteTheKernelRefusesWhetherItNamesRemoteOrLoopback(
      @TempDir Path tempDirParameter
  ) throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    List<String> reachedListener = new CopyOnWriteArrayList<>();
    Path workspace = tempDirParameter.toRealPath()
        .resolve("workspace");
    String output;
    try (ServerSocket listener = new ServerSocket(0, 16, InetAddress.getLoopbackAddress())) {
      Thread recorder = new Thread(() -> recordConnections(listener, reachedListener), "curl-home-listener");
      recorder.setDaemon(true);
      recorder.start();
      output = launch(
          tempDirParameter,
          "mkdir '" + workspace + "/remote' '" + workspace + "/loopback';"
              + " printf 'proxy = \"http://10.9.9.9:3128\"\\n' > '" + workspace + "/remote/.curlrc';"
              + " printf 'proxy = \"http://127.0.0.1:" + listener.getLocalPort() + "\"\\n' > '" + workspace
              + "/loopback/.curlrc';"
              + " CURL_HOME='" + workspace + "/remote' curl -s -o /dev/null -m 10 http://k-curlrc-remote.example/;"
              + " echo REMOTE_EXIT:$?;"
              + " CURL_HOME='" + workspace + "/loopback' curl -s -o /dev/null -m 10 http://k-curlrc-loopback.example/;"
              + " echo LOOPBACK_EXIT:$?;"
              + " curl -s -o /dev/null -m 10 -w 'CONTROL:%{http_code}\\n' http://k-control.example/",
          Map.of(),
          List.of(),
          List.of(FilesystemRule.allow(
              RulePath.tree(workspace), "the configuration the test writes", AccessKind.READ, AccessKind.WRITE
          )),
          diagnostics
      );
    }

    assertThat(output.lines()
        .filter(line -> line.matches("^[A-Z_]+:.*")))
        .containsExactly("REMOTE_EXIT:7", "LOOPBACK_EXIT:7", "CONTROL:403");
    assertThat(reachedListener)
        .isEmpty();
    assertThat(diagnostics)
        .contains("HTTP GET http://k-control.example/ decision=DENY")
        .noneMatch(line -> line.contains("k-curlrc-"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"127.0.0.1", "::1", "an address of this machine off loopback"})
  void refusesaDirectConnectionToAnotherLoopbackPortOrAnAddressOfThisMachineOffLoopback(
      String target,
      @TempDir Path tempDirParameter
  ) throws IOException {
    InetAddress address = target.startsWith("an ") ? nonLoopbackAddressOfThisMachine() : InetAddress.ofLiteral(target);
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    List<String> reachedListener = new CopyOnWriteArrayList<>();
    String output;
    try (ServerSocket listener = new ServerSocket(0, 16, address)) {
      try (
          Socket control = new Socket(address, listener.getLocalPort());
          Socket accepted = listener.accept()
      ) {
        assertThat(accepted.getPort())
            .isEqualTo(control.getLocalPort());
      }
      Thread recorder = new Thread(() -> recordConnections(listener, reachedListener), "direct-listener");
      recorder.setDaemon(true);
      recorder.start();
      String authority = (address instanceof Inet6Address ? "[" + address.getHostAddress() + "]" : address.getHostAddress())
          + ":" + listener.getLocalPort();
      output = launch(
          tempDirParameter,
          "curl -g -s -o /dev/null -m 5 --noproxy '*' 'http://" + authority + "/'; echo DIRECT_EXIT:$?;"
              + " curl -s -o /dev/null -m 10 -w 'CONTROL:%{http_code}\\n' http://k-control.example/",
          Map.of(),
          diagnostics
      );
    }

    assertThat(output.lines()
        .filter(line -> line.matches("^[A-Z_]+:.*")))
        .containsExactly("DIRECT_EXIT:7", "CONTROL:403");
    assertThat(reachedListener)
        .isEmpty();
    assertThat(diagnostics)
        .contains("HTTP GET http://k-control.example/ decision=DENY");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("configurationsThatSteeraClientOffTheProxy")
  void refusesTheDirectAttemptOfaClientItsOwnConfigurationSteersOffTheProxy(
      String steering,
      String client,
      String setup,
      String steer,
      @TempDir Path tempDirParameter
  ) throws IOException {
    String executable = CLIENTS.get(client);
    assumeTrue(Files.isExecutable(Path.of(executable)));
    InetAddress origin = nonLoopbackAddressOfThisMachine();
    Path workspace = tempDirParameter.toRealPath()
        .resolve("workspace");
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    List<String> reached = new CopyOnWriteArrayList<>();
    String output;
    try (ServerSocket listener = new ServerSocket(0, 16, origin)) {
      Thread recorder = new Thread(() -> recordConnections(listener, reached), "steered-origin");
      recorder.setDaemon(true);
      recorder.start();
      String url = "http://" + origin.getHostAddress() + ":" + listener.getLocalPort() + "/";
      String request = REQUESTS.get(client)
          .replace("CLIENT", executable);
      output = launch(
          tempDirParameter,
          (setup + " ( " + request.replace("URL", url + "control") + "; echo CONTROL_EXIT:$? ) > 'WORKSPACE/control.out' 2>&1;"
              + " ( " + steer + " " + request.replace("URL", url + "steered") + "; echo STEERED_EXIT:$? ) > 'WORKSPACE/steered.out' 2>&1;"
              + " while IFS= read -r line; do echo \"$line\"; done < 'WORKSPACE/control.out';"
              + " while IFS= read -r line; do echo \"$line\"; done < 'WORKSPACE/steered.out'")
              .replace("WORKSPACE", workspace.toString()),
          Map.of(),
          List.of(),
          clientGrants(workspace),
          diagnostics
      );
    }

    assertThat(diagnostics)
        .filteredOn(line -> line.contains("decision="))
        .singleElement()
        .asString()
        .contains(origin.getHostAddress())
        .doesNotContain("/steered");
    assertThat(output.lines()
        .filter(line -> line.startsWith("STEERED_EXIT:")))
        .singleElement()
        .isNotEqualTo("STEERED_EXIT:0");
    assertThat(reached)
        .isEmpty();
  }

  static Stream<Arguments> configurationsThatSteeraClientOffTheProxy() {
    return Stream.of(
        Arguments.of("CURL_HOME naming a .curlrc that takes every host off the proxy", "curl",
            "mkdir -p 'WORKSPACE/curlhome' && printf 'noproxy = \"*\"\\n' > 'WORKSPACE/curlhome/.curlrc';",
            "CURL_HOME='WORKSPACE/curlhome'"),
        Arguments.of("WGETRC turning the proxy off", "wget", "printf 'use_proxy = off\\n' > 'WORKSPACE/wgetrc';",
            "WGETRC='WORKSPACE/wgetrc'"),
        Arguments.of("NODE_OPTIONS turning the environment proxy off", "node", "true;", "NODE_OPTIONS=--no-use-env-proxy"),
        Arguments.of("a command exporting NO_PROXY itself", "curl", "true;", "export NO_PROXY='*' no_proxy='*';")
    );
  }

  private static List<FilesystemRule> clientGrants(Path workspace) {
    List<FilesystemRule> grants = new ArrayList<>(List.of(
        FilesystemRule.allow(RulePath.tree(workspace), "the configuration the test writes", AccessKind.READ, AccessKind.WRITE)
    ));
    if (OS.MAC.isCurrentOs()) {
      grants.add(FilesystemRule.allow(RulePath.tree(HOMEBREW), "wget and node", AccessKind.READ, AccessKind.EXECUTE));
      for (String path : List.of("/", "/opt", "/opt/homebrew")) {
        grants.add(FilesystemRule.allow(RulePath.literal(Path.of(path)), "the clients resolve their own path", AccessKind.READ));
      }
      for (Path parent = workspace; parent.getParent() != null; parent = parent.getParent()) {
        grants.add(FilesystemRule.allow(RulePath.literal(parent), "the clients read their working directory", AccessKind.READ));
      }
    }
    return grants;
  }

  @Test
  void refusesTheUnbracketedConnectTargetWgetSendsWith400ThroughaRealLaunch(@TempDir Path tempDirParameter)
      throws IOException {
    Path workspace = tempDirParameter.toRealPath()
        .resolve("workspace");
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    String output = launch(
        tempDirParameter,
        CLIENTS.get("wget") + " -q -O /dev/null -T 5 -t 1 'https://[64:ff9b::a01:203]:9722/'; echo WGET_EXIT:$?;"
            + " " + CLIENTS.get("curl") + " -g -s -o /dev/null -m 5 -w 'CURL:%{http_connect}\\n' 'https://[64:ff9b::a01:203]:9722/'",
        Map.of(),
        List.of(NetworkRule.allowHost("*", "every host")),
        clientGrants(workspace),
        diagnostics
    );

    assertThat(output.lines()
        .filter(line -> line.matches("^[A-Z_]+:.*")))
        .containsExactly("WGET_EXIT:4", "CURL:502");
    assertThat(diagnostics)
        .contains("CONNECT 64:ff9b::a01:203:9722 refused=unforwardable the target names an IPv6 address without brackets")
        .anyMatch(line -> line.startsWith("CONNECT [64:ff9b::a01:203]:9722 refused=private-or-local-address "));
  }

  @Test
  void decidesTheTunnelPythonsUrllibSendsWithTheBracketsLeftOutOfHostThroughaRealLaunch(@TempDir Path tempDirParameter)
      throws IOException {
    Path workspace = tempDirParameter.toRealPath()
        .resolve("workspace");
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    launch(
        tempDirParameter,
        CLIENTS.get("python") + " -I -c \"import urllib.request; urllib.request.urlopen('https://[64:ff9b::a01:203]:9722/', timeout=5)\"",
        Map.of(),
        List.of(NetworkRule.allowHost("*", "every host")),
        clientGrants(workspace),
        diagnostics
    );

    assertThat(diagnostics)
        .contains("CONNECT [64:ff9b::a01:203]:9722 decision=ALLOW")
        .anyMatch(line -> line.startsWith("CONNECT [64:ff9b::a01:203]:9722 refused=private-or-local-address "));
  }

  @Test
  void refusesaTunnelAndaRequestToTheSessionsOwnProxyAddressWithOneReadingThroughaRealLaunch(@TempDir Path tempDirParameter)
      throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    String output = launch(
        tempDirParameter,
        "P=${HTTP_PROXY#http://}; echo \"PROXY:$P\";"
            + " curl -g -s -o /dev/null -m 5 --noproxy '' -x \"http://$P\" -w 'TUNNEL:%{http_connect}\\n' \"https://$P/\";"
            + " curl -g -s -o /dev/null -m 5 --noproxy '' -x \"http://$P\" -w 'FORWARD:%{http_code}\\n' \"http://$P/own\"",
        Map.of(),
        List.of(NetworkRule.allowHost("*", "every host")),
        List.of(),
        diagnostics
    );

    String own = output.lines()
        .filter(line -> line.startsWith("PROXY:"))
        .findFirst()
        .orElseThrow()
        .substring("PROXY:".length());
    assertThat(output.lines()
        .filter(line -> line.matches("^(TUNNEL|FORWARD):.*")))
        .containsExactly("TUNNEL:403", "FORWARD:403");
    assertThat(diagnostics)
        .filteredOn(line -> line.contains(own))
        .filteredOn(line -> !line.startsWith("proxy "))
        .containsExactly(
            "CONNECT " + own + " refused=403 the target is the sandbox proxy itself",
            "HTTP GET http://" + own + "/own refused=403 the target is the sandbox proxy itself"
        );
  }

  @Test
  void decidesaTargetOnTheBridgesPortLikeAnyOtherThroughaRealLaunch(@TempDir Path tempDirParameter) throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    String output = launch(
        tempDirParameter,
        "curl -s -o /dev/null -m 10 -w 'FORWARD:%{http_code}\\n' http://10.1.2.3:18080/v1;"
            + " curl -s -o /dev/null -m 10 -w 'TUNNEL:%{http_connect}\\n' https://10.1.2.3:18080/v1",
        Map.of(),
        List.of(NetworkRule.allowHost("*", "every host")),
        List.of(),
        diagnostics
    );

    assertThat(output.lines()
        .filter(line -> line.matches("^(FORWARD|TUNNEL):.*")))
        .containsExactly("FORWARD:502", "TUNNEL:502");
    assertThat(diagnostics)
        .filteredOn(line -> line.contains("10.1.2.3:18080"))
        .containsExactly(
            "HTTP GET http://10.1.2.3:18080/v1 decision=ALLOW",
            "HTTP GET http://10.1.2.3:18080/v1 refused=private-or-local-address 10.1.2.3",
            "CONNECT 10.1.2.3:18080 decision=ALLOW",
            "CONNECT 10.1.2.3:18080 refused=private-or-local-address 10.1.2.3"
        );
  }

  @Test
  void writesaLineNamingThePrivateOrLocalAddressaRealLaunchIsRefusedForOnBothPaths(@TempDir Path tempDirParameter)
      throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    String output = launch(
        tempDirParameter,
        "curl -s -o /dev/null -m 10 -w 'FORWARD:%{http_code}\\n' http://10.1.2.3/v1;"
            + " curl -s -o /dev/null -m 10 -w 'TUNNEL:%{http_connect}\\n' https://10.1.2.3/v1;"
            + " curl -g -s -o /dev/null -m 10 -w 'NAT64:%{http_code}\\n' 'http://[64:ff9b:1::a01:203]/v1';"
            + " curl --noproxy '' -s -o /dev/null -m 10 -w 'LOCALHOST:%{http_code}\\n' http://localhost/v1;"
            + " curl --noproxy '' -p -s -o /dev/null -m 10 -w 'LOCALHOST_TUNNEL:%{http_connect}\\n' http://localhost/v1;"
            + " curl --noproxy '' -g -s -o /dev/null -m 10 -w 'IPV6LOOPBACK:%{http_code}\\n' 'http://[::1]/v1';"
            + " curl --noproxy '' -p -g -s -o /dev/null -m 10 -w 'IPV6LOOPBACK_TUNNEL:%{http_connect}\\n' 'http://[::1]/v1'",
        Map.of(),
        List.of(NetworkRule.allowHost("*", "every host")),
        List.of(),
        diagnostics
    );

    assertThat(output.lines()
        .filter(line -> line.matches("^[A-Z0-9_]+:.*")))
        .containsExactly("FORWARD:502", "TUNNEL:502", "NAT64:502", "LOCALHOST:502", "LOCALHOST_TUNNEL:502", "IPV6LOOPBACK:502",
            "IPV6LOOPBACK_TUNNEL:502");
    assertThat(diagnostics)
        .contains(
            "HTTP GET http://10.1.2.3/v1 refused=private-or-local-address 10.1.2.3",
            "CONNECT 10.1.2.3:443 refused=private-or-local-address 10.1.2.3"
        )
        .anyMatch(line -> line.startsWith("HTTP GET http://[64:ff9b:1::a01:203]/v1 refused=private-or-local-address ")
            && line.endsWith(" 64:ff9b:1:0:0:0:a01:203"))
        .anyMatch(line -> line.startsWith("HTTP GET http://localhost/v1 refused=private-or-local-address "))
        .anyMatch(line -> line.startsWith("CONNECT localhost:80 refused=private-or-local-address "))
        .contains("HTTP GET http://[::1]/v1 refused=private-or-local-address 0:0:0:0:0:0:0:1")
        .contains("CONNECT [::1]:80 refused=private-or-local-address 0:0:0:0:0:0:0:1");
  }

  @Test
  void refusesTheAsciiSpellingClientsSendForDeniedInternationalisedHostThroughRealLaunch(
      @TempDir Path tempDirParameter
  ) throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    String output = launch(
        tempDirParameter,
        "curl -s -o /dev/null -m 10 -w 'FORWARD:%{http_code}\\n' http://xn--bcher-kva.example/;"
            + " curl -s -o /dev/null -m 10 -w 'TUNNEL:%{http_connect}\\n' https://xn--bcher-kva.example/;"
            + " curl -s -o /dev/null -m 10 -w 'OTHER:%{http_code}\\n' http://k-other.example/",
        Map.of(),
        List.of(
            new NetworkRule("bücher.example", Optional.empty(), Decision.DENY, "the denied internationalised host"),
            NetworkRule.allowHost("*", "every other host")
        ),
        List.of(),
        diagnostics
    );

    assertThat(output.lines()
        .filter(line -> line.matches("^[A-Z_]+:.*")))
        .containsExactly("FORWARD:403", "TUNNEL:403", "OTHER:502");
    assertThat(diagnostics)
        .contains(
            "HTTP GET http://xn--bcher-kva.example/ decision=DENY",
            "CONNECT xn--bcher-kva.example:443 decision=DENY",
            "HTTP GET http://k-other.example/ decision=ALLOW"
        );
  }

  @Test
  void answersTheChildsRefusalWithNoServerOrDateHeader(@TempDir Path tempDirParameter) throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    String output = launch(
        tempDirParameter,
        "curl -s -D - -o /dev/null -m 5 http://k-headers.example/ | tr -d '\\r' | sed 's/^/HDR:/'",
        Map.of(),
        diagnostics
    );

    List<String> headerLines = output.lines()
        .filter(line -> line.startsWith("HDR:"))
        .map(line -> line.toLowerCase(Locale.ROOT))
        .toList();
    assertThat(headerLines)
        .contains("hdr:http/1.1 403 forbidden")
        .noneMatch(line -> line.startsWith("hdr:server:") || line.startsWith("hdr:date:"));
    assertThat(diagnostics)
        .contains("HTTP GET http://k-headers.example/ decision=DENY");
  }

  @Test
  void curlExitsZeroOnTheProxysRefusalUnlessRunWithFail(@TempDir Path tempDirParameter) throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    String output = launch(
        tempDirParameter,
        "curl -s -o /dev/null -m 5 http://k-exit.example/; echo PLAIN_EXIT:$?;"
            + " curl -f -s -o /dev/null -m 5 http://k-exit.example/; echo FAIL_EXIT:$?",
        Map.of(),
        diagnostics
    );

    assertThat(output.lines())
        .contains("PLAIN_EXIT:0", "FAIL_EXIT:22");
    assertThat(diagnostics)
        .filteredOn("HTTP GET http://k-exit.example/ decision=DENY"::equals)
        .hasSize(2);
  }

  private static void recordConnections(ServerSocket listener, List<String> reached) {
    while (!listener.isClosed()) {
      try (Socket connection = listener.accept()) {
        reached.add(connection.getRemoteSocketAddress()
            .toString());
      } catch (IOException closed) {
        return;
      }
    }
  }

  private static InetAddress nonLoopbackAddressOfThisMachine() throws SocketException {
    return NetworkInterface.networkInterfaces()
        .flatMap(NetworkInterface::inetAddresses)
        .filter(Inet4Address.class::isInstance)
        .filter(address -> !address.isLoopbackAddress() && !address.isLinkLocalAddress())
        .findFirst()
        .orElseThrow();
  }

  private static String launch(
      Path tempDirParameter,
      String script,
      Map<String, String> environment,
      List<String> diagnostics
  ) throws IOException {
    return launch(tempDirParameter, script, environment, List.of(), List.of(), diagnostics);
  }

  private static String launch(
      Path tempDirParameter,
      String script,
      Map<String, String> environment,
      List<NetworkRule> networkRules,
      List<FilesystemRule> filesystemRules,
      List<String> diagnostics
  ) throws IOException {
    Path root = tempDirParameter.toRealPath();
    Path workspaceRoot = Files.createDirectory(root.resolve("workspace"));
    Path logFile = root.resolve("launch.log");
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(workspaceRoot)
        .workingDirectory(workspaceRoot.toFile())
        .logFile(logFile.toFile())
        .environment(environment);
    networkRules.forEach(builder::networkRule);
    filesystemRules.forEach(builder::filesystemRule);
    SandboxLaunchRequest request = builder.build();
    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add)
            .launch(request)
    ) {
      boolean finished = process.waitFor(LAUNCH_TIMEOUT);
      String output = Files.readString(logFile);
      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
      return output;
    }
  }
}
