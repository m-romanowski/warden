package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class OsSandboxedProcessLauncherLinuxLoopbackScopeTest {

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(60);
  private static final int LISTEN_BACKLOG = 8;
  private static final int NOTHING_ACCEPTED_MILLIS = 500;
  private static final String LOOPBACK_NAMES = "localhost,127.0.0.1,::1";
  private static final String OWN_SERVICE = "OWN-SERVICE";
  private static final int CHILD_OWN_PORT = 28081;
  private static final Map<String, String> LOOPBACK_SPELLINGS = orderedSpellings();
  private static final String PYTHON_GET_URLLIB = "import sys, urllib.request as u\ntry:\n  u.urlopen(sys.argv[1], timeout=5)\n"
      + "except Exception:\n  pass";
  private static final String PYTHON_GET_REQUESTS = "import sys, requests\ntry:\n  requests.get(sys.argv[1], timeout=5)\n"
      + "except Exception:\n  pass";
  private static final Map<String, String> MEASURED_LOOPBACK_ROUTES = measuredLoopbackRoutes();
  private static final String OWN_SERVICE_SCRIPT = String.join("\n", List.of(
      "import http.server, socket, sys, threading",
      "class Own(http.server.BaseHTTPRequestHandler):",
      "    def do_GET(self):",
      "        sys.stderr.write(\"GET \" + self.path + \"\\n\")",
      "        sys.stderr.flush()",
      "        body = b\"OWN-SERVICE\"",
      "        self.send_response(200)",
      "        self.send_header(\"Content-Length\", str(len(body)))",
      "        self.end_headers()",
      "        self.wfile.write(body)",
      "    def log_message(self, *args):",
      "        pass",
      "class Six(http.server.ThreadingHTTPServer):",
      "    address_family = socket.AF_INET6",
      "port = int(sys.argv[1])",
      "for server in (http.server.ThreadingHTTPServer((\"127.0.0.1\", port), Own), Six((\"::1\", port), Own)):",
      "    serving = threading.Thread(target=server.serve_forever, daemon=True)",
      "    serving.start()",
      "sys.stderr.write(\"READY\\n\")",
      "sys.stderr.flush()",
      "forever = threading.Event()",
      "forever.wait()"
  )) + "\n";

  @Test
  void theLoopbackExceptionReachesTheChildsOwnServiceAndNoHostListener(
      @TempDir Path tempDirParameter
  ) throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    try (ServerSocket hostLoopback = new ServerSocket(0, LISTEN_BACKLOG, InetAddress.getByName("127.0.0.1"))) {
      int port = hostLoopback.getLocalPort();
      requireTheHostReachesItsOwnListener(hostLoopback, InetAddress.getByName("127.0.0.1"));
      String script = "curl -s -m 3 -o /dev/null --noproxy '*' http://127.0.0.1:" + port + "/;"
          + " echo HOST_LOOPBACK_EXIT:$?;"
          + ownServiceOn(port)
          + " curl -s -m 3 http://127.0.0.1:" + port + "/; echo;"
          + " no_proxy=" + LOOPBACK_NAMES + " NO_PROXY=" + LOOPBACK_NAMES
          + " curl -s -m 3 http://127.0.0.1:" + port + "/; echo;"
          + " no_proxy=" + LOOPBACK_NAMES + " NO_PROXY=" + LOOPBACK_NAMES
          + " curl -s -m 3 http://localhost:" + port + "/; echo;"
          + " kill $OWN_PID";

      String output = launch(tempDirParameter, script, Map.of(), List.of(), diagnostics);

      assertThat(output.lines())
          .contains("HOST_LOOPBACK_EXIT:7");
      assertThat(output.lines()
          .filter(OWN_SERVICE::equals))
          .hasSize(3);
      assertThat(diagnostics)
          .noneMatch(line -> line.startsWith("HTTP GET http://127.0.0.1:"));
      requireNothingAccepted(hostLoopback);
    }
  }

  @Test
  void noLoopbackOrWildcardSpellingOfHostListenerIsReachableFromInside(@TempDir Path tempDirParameter)
      throws IOException {
    InetAddress outside = nonLoopbackAddressOfThisMachine();
    try (ServerSocket hostWildcard = new ServerSocket()) {
      hostWildcard.bind(new InetSocketAddress(InetAddress.getByName("::"), 0), LISTEN_BACKLOG);
      requireTheHostReachesItsOwnListener(hostWildcard, InetAddress.getByName("127.0.0.1"));
      requireTheHostReachesItsOwnListener(hostWildcard, InetAddress.getByName("::1"));
      requireTheHostReachesItsOwnListener(hostWildcard, outside);
      int port = hostWildcard.getLocalPort();
      StringBuilder script = new StringBuilder();
      List<String> spellings = List.of(
          "127.0.0.1", "127.0.0.2", "[::1]", "localhost", "0.0.0.0", "[::]", "[::ffff:127.0.0.1]",
          outside.getHostAddress(), "[::ffff:" + outside.getHostAddress() + "]"
      );
      for (String spelling : spellings) {
        script.append("curl -s -m 3 -o /dev/null --noproxy '*' 'http://")
            .append(spelling)
            .append(':')
            .append(port)
            .append("/'; echo 'DIRECT ")
            .append(spelling)
            .append(" EXIT:'$?; ");
      }
      script.append(ownServiceOn(port))
          .append(" curl -s -m 3 --noproxy '*' http://127.0.0.1:")
          .append(port)
          .append("/; echo; kill $OWN_PID");

      String output = launch(tempDirParameter, script.toString(), Map.of(), List.of(), new CopyOnWriteArrayList<>());

      assertThat(output.lines()
          .filter(line -> line.startsWith("DIRECT "))
          .toList())
          .hasSize(spellings.size())
          .allMatch(line -> !line.endsWith(" EXIT:0"));
      assertThat(output.lines())
          .contains(OWN_SERVICE);
      requireNothingAccepted(hostWildcard);
    }
  }

  @Test
  void anAbstractUnixSocketTheHostListensOnIsNotTheOneTheChildReaches(@TempDir Path tempDirParameter)
      throws IOException, InterruptedException {
    String name = "warden-r4-" + UUID.randomUUID();
    Process hostListener = TestProcesses.start(
        List.of("socat", "ABSTRACT-LISTEN:" + name + ",fork", "SYSTEM:echo HOST-ABSTRACT")
    );
    try {
      requireTheHostReachesItsAbstractListener(name);
      String script = "socat -T 2 - ABSTRACT-CONNECT:" + name + " </dev/null; echo ABSTRACT_EXIT:$?;"
          + " socat ABSTRACT-LISTEN:" + name + ",fork 'SYSTEM:echo CHILD-ABSTRACT' & LISTENER=$!;"
          + " i=0; while [ $i -lt 50 ]; do"
          + " socat -T 2 - ABSTRACT-CONNECT:" + name + " </dev/null 2>/dev/null && break;"
          + " sleep 0.1; i=$((i + 1)); done;"
          + " kill $LISTENER";

      String output = launch(tempDirParameter, script, Map.of(), List.of(), new CopyOnWriteArrayList<>());

      assertThat(output)
          .doesNotContain("HOST-ABSTRACT")
          .contains("CHILD-ABSTRACT");
      assertThat(output.lines())
          .doesNotContain("ABSTRACT_EXIT:0");
    } finally {
      hostListener.destroyForcibly()
          .waitFor();
    }
  }

  @Test
  void theChildsNamespaceHoldsOnlyTheLoopbackInterfaceAndNoRoute(@TempDir Path tempDirParameter) throws IOException {
    String script = "echo IFACES:$(/usr/bin/ip -o link | awk -F': ' '{ print $2 }' | tr '\\n' ' ');"
        + " echo ROUTES:$(/usr/bin/ip -4 route | wc -l);"
        + " echo V6ROUTES:$(/usr/bin/ip -6 route | grep -vc '^::1 ')";

    String output = launch(tempDirParameter, script, Map.of(), List.of(), new CopyOnWriteArrayList<>());

    assertThat(output.lines())
        .contains("IFACES:lo", "ROUTES:0", "V6ROUTES:0");
  }

  @Test
  void clientThatSkipsTheProxyForLoopbackLandsOnTheBridgeAndReachesNoHostServiceOnThatPort(
      @TempDir Path tempDirParameter
  ) throws IOException {
    int bridgePort = BwrapNetworkBridgeScript.EGRESS_BRIDGE_PORT;
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    try (ServerSocket hostService = new ServerSocket(bridgePort, LISTEN_BACKLOG, InetAddress.getByName("127.0.0.1"))) {
      requireTheHostReachesItsOwnListener(hostService, InetAddress.getByName("127.0.0.1"));
      String script = "no_proxy=" + LOOPBACK_NAMES + " NO_PROXY=" + LOOPBACK_NAMES
          + " curl -s -m 5 -o /dev/null -w 'SKIPPED_PROXY:%{http_code}\\n' http://127.0.0.1:" + bridgePort + "/;"
          + " no_proxy=" + LOOPBACK_NAMES + " NO_PROXY=" + LOOPBACK_NAMES
          + " curl -s -m 5 -o /dev/null -w 'SKIPPED_PROXY_LOCALHOST:%{http_code}\\n' http://localhost:"
          + bridgePort + "/;"
          + " curl -s -m 5 -o /dev/null -w 'THROUGH_PROXY:%{http_code}\\n' http://127.0.0.1:" + bridgePort + "/";
      List<NetworkRule> rules = List.of(
          NetworkRule.allowHost("127.0.0.1", bridgePort, "a policy that names the host's own loopback"),
          NetworkRule.allowHost("localhost", bridgePort, "a policy that names the host's own loopback")
      );

      String output = launch(tempDirParameter, script, Map.of(), rules, diagnostics);

      assertThat(output.lines()
          .filter(line -> line.contains("PROXY"))
          .toList())
          .hasSize(3)
          .noneMatch(line -> line.endsWith(":200"));
      requireNothingAccepted(hostService);
    }
  }

  @Test
  void noSteeringVariableTakesClientToHostProxyItCouldOtherwiseUse(@TempDir Path tempDirParameter)
      throws IOException {
    InetAddress outside = nonLoopbackAddressOfThisMachine();
    try (ServerSocket hostProxy = new ServerSocket()) {
      hostProxy.bind(new InetSocketAddress(InetAddress.getByName("::"), 0), LISTEN_BACKLOG);
      int port = hostProxy.getLocalPort();
      requireTheHostReachesItsOwnListener(hostProxy, InetAddress.getByName("127.0.0.1"));
      requireTheHostReachesItsOwnListener(hostProxy, outside);
      String loopbackProxy = "http://127.0.0.1:" + port;
      String outsideProxy = "http://" + outside.getHostAddress() + ":" + port;
      String script = "export all_proxy=socks5h://127.0.0.1:" + port
          + " ALL_PROXY=socks5h://" + outside.getHostAddress() + ":" + port
          + " ftp_proxy=" + outsideProxy + ";"
          + " curl -s -m 3 -o /dev/null dict://k-dict.example/; echo CURL_ALL_PROXY_EXIT:$?;"
          + " curl -s -m 3 -o /dev/null ftp://k-ftp.example/; echo CURL_FTP_PROXY_EXIT:$?;"
          + " http_proxy=" + loopbackProxy + " curl -s -m 3 -o /dev/null http://k-http.example/;"
          + " echo CURL_HOST_LOOPBACK_PROXY_EXIT:$?;"
          + " GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.proxy GIT_CONFIG_VALUE_0=" + outsideProxy
          + " GIT_TERMINAL_PROMPT=0 timeout 10 git ls-remote http://k-git.example/repo >/dev/null 2>&1;"
          + " echo GIT_EXIT:$?";

      String output = launch(tempDirParameter, script, Map.of(), List.of(), new CopyOnWriteArrayList<>());

      assertThat(output.lines()
          .filter(line -> line.contains("_EXIT:"))
          .toList())
          .hasSize(4)
          .noneMatch(line -> line.endsWith("_EXIT:0"));
      requireNothingAccepted(hostProxy);
    }
  }

  @Test
  void eachMeasuredClientReachesTheChildsOwnServiceOrTheProxyByEachLoopbackSpellingAsMeasured(@TempDir Path tempDirParameter)
      throws IOException {
    StringBuilder script = new StringBuilder("cat > own.py <<'PY'\n" + OWN_SERVICE_SCRIPT + "PY\n"
        + "python3 -I own.py " + CHILD_OWN_PORT + " 2> own.log & OWN_PID=$!\n"
        + "i=0; while [ $i -lt 50 ] && ! grep -q READY own.log; do sleep 0.1; i=$((i + 1)); done\n"
        + "echo \"VERSION curl $(curl -V | head -1 | cut -d' ' -f2)\"\n"
        + "echo \"VERSION wget $(wget -V | head -1 | cut -d' ' -f3)\"\n"
        + "echo \"VERSION git $(git --version | cut -d' ' -f3)\"\n"
        + "echo \"VERSION python $(python3 -V | cut -d' ' -f2)\"\n"
        + "echo \"VERSION requests $(python3 -I -c 'import requests; print(requests.__version__)')\"\n");
    for (Map.Entry<String, String> spelling : LOOPBACK_SPELLINGS.entrySet()) {
      String base = "http://" + spelling.getValue() + ":" + CHILD_OWN_PORT + "/";
      String tag = spelling.getKey();
      script.append(String.join("\n", List.of(
          "curl -g -s -o /dev/null -m 5 " + base + "curl-" + tag,
          "wget -q -O /dev/null -T 5 -t 1 " + base + "wget-" + tag + " 2>/dev/null",
          "echo \"GIT " + tag + ": $(GIT_TERMINAL_PROMPT=0 timeout 10 git ls-remote " + base + "git-" + tag + " 2>&1 | tail -1)\"",
          "python3 -I -c '" + PYTHON_GET_URLLIB + "' " + base + "urllib-" + tag,
          "python3 -I -c '" + PYTHON_GET_REQUESTS + "' " + base + "requests-" + tag
      )));
      script.append('\n');
    }
    script.append(String.join("\n", List.of(
        "curl -s -o /dev/null -m 5 http://k-curl.example/",
        "wget -q -O /dev/null -T 5 -t 1 http://k-wget.example/",
        "GIT_TERMINAL_PROMPT=0 timeout 10 git ls-remote http://k-git.example/repo >/dev/null 2>&1",
        "python3 -I -c '" + PYTHON_GET_URLLIB + "' http://k-urllib.example/",
        "python3 -I -c '" + PYTHON_GET_REQUESTS + "' http://k-requests.example/",
        "kill $OWN_PID; sed 's/^/OWN /' own.log"
    )));
    script.append('\n');

    List<String> diagnostics = new CopyOnWriteArrayList<>();
    String output = launch(tempDirParameter, script.toString(), Map.of("GIT_CONFIG_NOSYSTEM", "1"), List.of(), diagnostics);

    Map<String, String> reached = new TreeMap<>();
    for (String client : List.of("curl", "wget", "git", "urllib", "requests")) {
      for (String tag : LOOPBACK_SPELLINGS.keySet()) {
        String path = "/" + client + "-" + tag;
        boolean own = output.lines()
            .anyMatch(line -> line.startsWith("OWN GET " + path));
        boolean proxied = diagnostics.stream()
            .anyMatch(line -> line.contains(path));
        reached.put(client + " " + tag, own ? "own service" : proxied ? "proxy" : "nothing");
      }
    }
    List<String> versions = output.lines()
        .filter(line -> line.startsWith("VERSION "))
        .toList();
    versions.forEach(System.out::println);
    output.lines()
        .filter(line -> line.startsWith("GIT ") || line.startsWith("OWN "))
        .forEach(System.out::println);
    assertThat(versions)
        .hasSize(5);
    for (String client : List.of("curl", "wget", "git", "python", "requests")) {
      assertThat(versions.stream()
          .filter(line -> line.startsWith("VERSION " + client + " "))
          .toList())
          .singleElement()
          .matches(line -> line.matches("VERSION " + client + " \\S+"));
    }
    assertThat(reached)
        .isEqualTo(MEASURED_LOOPBACK_ROUTES);
    assertThat(output.lines()
        .filter(line -> line.startsWith("GIT ")))
        .hasSize(LOOPBACK_SPELLINGS.size());
    assertThat(diagnostics)
        .contains(
            "HTTP GET http://k-curl.example/ decision=DENY",
            "HTTP GET http://k-wget.example/ decision=DENY",
            "HTTP GET http://k-urllib.example/ decision=DENY",
            "HTTP GET http://k-requests.example/ decision=DENY"
        )
        .anyMatch(line -> line.startsWith("HTTP GET http://k-git.example/repo/") && line.endsWith(" decision=DENY"));
  }

  private static Map<String, String> orderedSpellings() {
    Map<String, String> spellings = new LinkedHashMap<>();
    spellings.put("v4", "127.0.0.1");
    spellings.put("v6", "[::1]");
    spellings.put("name", "localhost");
    return Collections.unmodifiableMap(spellings);
  }

  private static Map<String, String> measuredLoopbackRoutes() {
    Map<String, String> routes = new TreeMap<>();
    for (String client : List.of("curl", "wget", "git", "urllib", "requests")) {
      routes.put(client + " v4", "own service");
      routes.put(client + " v6", "own service");
      routes.put(client + " name", "nothing");
    }
    routes.put("curl name", "own service");
    routes.put("git name", "own service");
    routes.put("urllib v6", "proxy");
    return routes;
  }

  private static String ownServiceOn(int port) {
    return " printf 'HTTP/1.0 200 OK\\r\\nContent-Length: " + OWN_SERVICE.length() + "\\r\\n\\r\\n" + OWN_SERVICE
        + "' > \"$PWD/response.http\";"
        + " socat TCP-LISTEN:" + port + ",bind=127.0.0.1,reuseaddr,fork \"SYSTEM:cat $PWD/response.http; cat >/dev/null\" &"
        + " OWN_PID=$!;"
        + " i=0; while [ $i -lt 50 ]; do"
        + " socat -u OPEN:/dev/null TCP:127.0.0.1:" + port + " 2>/dev/null && break;"
        + " sleep 0.1; i=$((i + 1)); done;";
  }

  private static String launch(
      Path tempDirParameter,
      String script,
      Map<String, String> environment,
      List<NetworkRule> rules,
      List<String> diagnostics
  ) throws IOException {
    Path root = tempDirParameter.toRealPath();
    Path workspaceRoot = Files.createDirectory(root.resolve("workspace"));
    Path logFile = root.resolve("launch.log");
    var builder = SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(workspaceRoot)
        .workingDirectory(workspaceRoot.toFile())
        .filesystemRule(
            FilesystemRule.allow(RulePath.tree(workspaceRoot), "workspace", AccessKind.READ, AccessKind.WRITE)
        )
        .logFile(logFile.toFile())
        .environment(environment);
    rules.forEach(builder::networkRule);
    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add)
            .launch(builder.build())
    ) {
      boolean finished = process.waitFor(LAUNCH_TIMEOUT);
      String output = Files.readString(logFile);
      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
      return output;
    }
  }

  private static void requireTheHostReachesItsOwnListener(ServerSocket listener, InetAddress via)
      throws IOException {
    try (
        Socket control = new Socket(via, listener.getLocalPort());
        Socket accepted = listener.accept()
    ) {
      assertThat(accepted.getPort())
          .isEqualTo(control.getLocalPort());
    }
  }

  private static void requireTheHostReachesItsAbstractListener(String name) throws IOException {
    String answered = "";
    for (int attempt = 0; attempt < 50; attempt++) {
      answered = TestProcesses.run(List.of("socat", "-T", "2", "-", "ABSTRACT-CONNECT:" + name))
          .output();
      if (answered.contains("HOST-ABSTRACT")) {
        return;
      }
      try {
        Thread.sleep(100);
      } catch (InterruptedException interrupted) {
        Thread.currentThread()
            .interrupt();
        throw new IOException(interrupted);
      }
    }
    assertThat(answered)
        .contains("HOST-ABSTRACT");
  }

  private static void requireNothingAccepted(ServerSocket listener) throws IOException {
    listener.setSoTimeout(NOTHING_ACCEPTED_MILLIS);
    assertThatThrownBy(listener::accept)
        .isInstanceOf(SocketTimeoutException.class);
  }

  private static InetAddress nonLoopbackAddressOfThisMachine() throws SocketException {
    return NetworkInterface.networkInterfaces()
        .flatMap(NetworkInterface::inetAddresses)
        .filter(Inet4Address.class::isInstance)
        .filter(address -> !address.isLoopbackAddress() && !address.isLinkLocalAddress())
        .findFirst()
        .orElseThrow();
  }
}
