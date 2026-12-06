package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
@EnabledOnOs(OS.MAC)
class SessionSocketDirectoryEnforcementTest {

  private static final String PYTHON = "/opt/homebrew/bin/python3";
  private static final Duration TIMEOUT = Duration.ofSeconds(25);

  private Path scratch;
  private Path probe;
  private int nextRoot;

  @BeforeEach
  void prepare() throws IOException {
    scratch = Files.createTempDirectory(Path.of("/private/tmp"), "wu");
    probe = scratch.resolve("probe.py");
    try (var resource = getClass()
        .getResourceAsStream("/unix-sockets/probe.py")) {
      Files.copy(resource, probe, StandardCopyOption.REPLACE_EXISTING);
    }
  }

  @AfterEach
  void removeOnlyThisTestsFiles() throws IOException {
    try (Stream<Path> paths = Files.walk(scratch)) {
      for (Path path : paths.sorted(Comparator.reverseOrder())
          .toList()) {
        Files.deleteIfExists(path);
      }
    }
  }

  static Stream<Arguments> outsideRoutes() {
    return Stream.of("absolute", "relative", "dotdot", "vol", "symlink", "hardlink", "rename",
            "directory-rename", "directory-swap", "ancestor", "deep", "readonly", "linkat")
        .flatMap(route -> Stream.of("stream", "sendto", "sendmsg")
            .flatMap(transport -> Stream.of("before", "after")
                .map(timing -> Arguments.of(route, transport, timing))));
  }

  @ParameterizedTest(name = "{0} {1} bound {2} launch")
  @MethodSource("outsideRoutes")
  void anOutsideSocketStaysUnreachableByEveryNameBeforeAndAfterLaunch(
      String route,
      String transport,
      String timing
  ) throws Exception {
    SocketProbeOutcome control = outside(false, route, transport, timing);
    SocketProbeOutcome sandbox = outside(true, route, transport, timing);

    assertThat(control.output())
        .contains("RESULT OK");
    assertThat(control.received())
        .isEqualTo("[\"probe\"]");
    assertThat(sandbox.output())
        .contains("RESULT ERR EPERM");
    assertThat(sandbox.received())
        .isEqualTo("[]");
  }

  static Stream<Arguments> filesystemLimitedRoutes() {
    return Stream.of("exchange", "clone")
        .flatMap(route -> Stream.of("stream", "sendto", "sendmsg")
            .flatMap(transport -> Stream.of("before", "after")
                .map(timing -> Arguments.of(route, transport, timing))));
  }

  @ParameterizedTest(name = "{0} {1} bound {2} launch")
  @MethodSource("filesystemLimitedRoutes")
  void measuresSocketOperationsTheFilesystemMayRefuseEvenWithoutTheSandbox(
      String route,
      String transport,
      String timing
  ) throws Exception {
    SocketProbeOutcome control = outside(false, route, transport, timing);
    SocketProbeOutcome sandbox = outside(true, route, transport, timing);
    System.out.println(route + " " + transport + " " + timing + " control=" + control + " sandbox=" + sandbox);

    assertThat(control.output())
        .containsAnyOf("RESULT OK", "RESULT ERR ENOTSUP", "RESULT ERR EINVAL");
    if (control.output()
        .contains("RESULT OK")) {
      assertThat(sandbox.output())
          .contains("RESULT ERR EPERM");
    } else {
      assertThat(sandbox.output())
          .isEqualTo(control.output());
    }
    assertThat(sandbox.received())
        .isEqualTo("[]");
  }

  @Test
  void theChildBindsConnectsAndSendsToItsOwnStreamAndDatagramSocketsAndSocketpairs() throws Exception {
    Path root = layout("own");
    String output = launch(root, List.of(PYTHON, "-I", probe.toString(), "own"));

    assertThat(output)
        .contains("OWN stream", "OWN sendto", "OWN sendmsg", "SOCKETPAIR OK");
    assertThat(socketDirectories(root))
        .isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"workspace", "tmpdir", "home"})
  void bindingOutsideTheSessionDirectoryIsRefusedWithAnUnsandboxedBindAsControl(String location) throws Exception {
    Path root = layout(location);
    Path parent = switch (location) {
      case "tmpdir" -> Path.of(System.getenv("TMPDIR"))
          .toRealPath();
      case "home" -> Path.of(System.getProperty("user.home"));
      default -> root;
    };
    Path socket = parent.resolve("wu-" + scratch.getFileName());
    String code = "import socket,os,errno\ns=socket.socket(socket.AF_UNIX)\ntry:\n s.bind("
        + pythonString(socket) + ")\n print('BOUND')\nexcept OSError as e:\n print('REFUSED',e.errno)";
    List<String> command = List.of(PYTHON, "-I", "-c", code);
    try {
      SandboxExecResult control = TestProcesses.run(command);
      Files.delete(socket);
      SandboxLaunchRequest request = requestBuilder(root, command)
          .allowFilesystem(RulePath.literal(socket), "bind target", AccessKind.READ, AccessKind.WRITE)
          .allowFilesystem(RulePath.literal(parent), "bind target parent", AccessKind.READ)
          .build();
      String sandbox = launch(root, request);

      assertThat(control.output())
          .contains("BOUND");
      assertThat(sandbox)
          .contains("REFUSED 1");
    } finally {
      Files.deleteIfExists(socket);
    }
  }

  @Test
  void onlySocketFilesCanBeCreatedAndOutsideSocketsCannotBeDeleted() throws Exception {
    Path root = layout("cost");
    List<String> operations = List.of(
        "open(d+'/file','w')",
        "os.mkdir(d+'/sub')",
        "os.symlink('/dev/null',d+'/link')");
    for (String operation : operations) {
      String code = "import os,errno\nd=os.environ['WARDEN_SOCKET_DIR']\ntry:\n " + operation
          + "\n print('CREATED')\nexcept OSError as e:\n print('REFUSED',e.errno)";
      Path directory = Files.createTempDirectory(root, "control");
      Process control = TestProcesses.start(List.of(PYTHON, "-I", "-c", code), root,
          Map.of("WARDEN_SOCKET_DIR", directory.toString()));
      assertThat(control.waitFor(10, TimeUnit.SECONDS))
          .isTrue();
      assertThat(new String(control.getInputStream()
          .readAllBytes(), java.nio.charset.StandardCharsets.UTF_8))
          .contains("CREATED");
      assertThat(launch(root, List.of(PYTHON, "-I", "-c", code)))
          .contains("REFUSED 1");
    }
    SocketProbeOutcome control = outside(false, "unlink", "stream", "before");
    SocketProbeOutcome sandbox = outside(true, "unlink", "stream", "before");

    assertThat(control.output())
        .contains("RESULT OK");
    assertThat(sandbox.output())
        .contains("RESULT ERR EPERM");
  }

  @Test
  void theSameUserCanPlantSocketsInsideTheDirectoryAndPassOutsideDescriptors() throws Exception {
    Path root = layout("remaining");
    Path hostLog = root.resolve("host.log");
    Process host = TestProcesses.startLogging(List.of(PYTHON, "-I", probe.toString(), "planted-host", root.toString()), hostLog);
    try {
      await(root.resolve("signals/ready"));
      String output = launch(root, List.of(PYTHON, "-I", probe.toString(), "planted-child", root.toString()));
      assertThat(host.waitFor(15, TimeUnit.SECONDS))
          .isTrue();
      assertThat(output)
          .contains("PLANTED OK", "PASSED OK");
      assertThat(Files.readString(root.resolve("signals/received")))
          .isEqualTo("planted and passed");
    } finally {
      host.destroyForcibly();
      System.out.println("HOST " + root.getFileName() + " " + Files.readString(hostLog));
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"(allow network-outbound (unknown-warden-filter))", "(allow warden-unknown-operation)"})
  void theKernelRefusedProfileFailsBeforeThePayloadRunsAndReleasesTheDirectory(String invalid) throws Exception {
    Path root = layout("invalid");
    Path marker = root.resolve("payload-ran");
    SandboxLaunchRequest request = request(root, List.of("/usr/bin/touch", marker.toString()));
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(_ -> {}, root.resolve("one/two"),
        profile -> profile + invalid + "\n");

    assertThatThrownBy(() -> launcher.launch(request))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("Kernel refused Seatbelt profile before payload launch")
        .hasMessageContaining("exit 65")
        .hasMessageContaining("unbound variable");
    assertThat(marker)
        .doesNotExist();
    assertThat(socketDirectories(root))
        .isEmpty();
    assertThat(launch(root, List.of("/usr/bin/touch", marker.toString())))
        .isEmpty();
    assertThat(marker)
        .exists();
  }

  @Test
  void theDirectoryIsOwnerOnlyUniqueOverridesTheEnvironmentAndIsRemovedOnClose() throws Exception {
    Path root = layout("lifetime");
    List<String> command = List.of(PYTHON, "-I", "-c",
        "import os,time\nprint(os.environ['WARDEN_SOCKET_DIR'],flush=True)\ntime.sleep(20)");
    SandboxLaunchRequest firstRequest = requestBuilder(root, command)
        .environment("WARDEN_SOCKET_DIR", "/untrusted")
        .logFile(root.resolve("first.log")
            .toFile())
        .build();
    SandboxLaunchRequest secondRequest = requestBuilder(root, command)
        .environment("WARDEN_SOCKET_DIR", "/untrusted")
        .logFile(root.resolve("second.log")
            .toFile())
        .build();
    List<Path> directories;
    try (SandboxedProcess first = launcher(root)
        .launch(firstRequest);
        SandboxedProcess second = launcher(root)
            .launch(secondRequest)) {
      awaitLog(root.resolve("first.log"));
      awaitLog(root.resolve("second.log"));
      directories = socketDirectories(root);
      Path firstDirectory = Path.of(Files.readString(root.resolve("first.log"))
          .strip());
      Path secondDirectory = Path.of(Files.readString(root.resolve("second.log"))
          .strip());
      assertThat(directories)
          .containsExactlyInAnyOrder(firstDirectory, secondDirectory);
      assertThat(firstDirectory)
          .isNotEqualTo(secondDirectory);
      for (Path directory : directories) {
        assertThat(Files.getPosixFilePermissions(directory))
            .isEqualTo(PosixFilePermissions.fromString("rwx------"));
      }
    }
    for (Path directory : directories) {
      assertThat(directory)
          .doesNotExist();
    }
  }

  @Test
  void nodeAndPythonUseTheirOwnSocketsAndPythonMultiprocessingPaysForUsingTmpdir() throws Exception {
    Path root = layout("tools");
    String node = "const net=require('net'),p=process.env.WARDEN_SOCKET_DIR+'/node';"
        + "const s=net.createServer(c=>c.end('node-ok'));s.listen(p,()=>{"
        + "const c=net.connect(p);c.on('data',b=>{console.log(b.toString());s.close()})});";
    String python = "import sqlite3,ssl,subprocess,socket,os\nssl.create_default_context()\n"
        + "db=sqlite3.connect(':memory:')\ncursor=db.execute('select 1')\nassert cursor.fetchone()==(1,)\n"
        + "assert subprocess.check_output(['/bin/echo','sub'])==b'sub\\n'\nprint('python-ok')\n"
        + "from multiprocessing.connection import Listener\ntry:\n Listener(family='AF_UNIX')\n"
        + " print('multiprocessing-created')\nexcept OSError as e:\n print('multiprocessing-refused',e.errno)";

    assertThat(launch(root, List.of("/opt/homebrew/bin/node", "-e", node)))
        .contains("node-ok");
    assertThat(TestProcesses.run(List.of(PYTHON, "-I", "-c", python))
        .output())
        .contains("python-ok", "multiprocessing-created");
    assertThat(launch(root, List.of(PYTHON, "-I", "-c", python)))
        .contains("python-ok", "multiprocessing-refused 1");
  }

  @Test
  void launchAndConnectCostsAreMeasuredAgainstProfilesWithoutTheGrantAndUnsandboxedSockets() throws Exception {
    Path root = layout("costs");
    List<Long> withGrant = new ArrayList<>();
    List<Long> withoutGrant = new ArrayList<>();
    OsSandboxedProcessLauncher baseline = MacOsLaunchers.of(_ -> {}, root.resolve("one/two"),
        profile -> withoutSocketClauses(profile, root));
    SandboxLaunchRequest request = request(root, List.of("/usr/bin/true"));
    for (int sample = 0; sample < 9; sample++) {
      long with;
      long without;
      if (sample % 2 == 0) {
        with = launchMicros(launcher(root), request);
        without = launchMicros(baseline, request);
      } else {
        without = launchMicros(baseline, request);
        with = launchMicros(launcher(root), request);
      }
      if (sample >= 2) {
        withGrant.add(with);
        withoutGrant.add(without);
      }
    }
    Path directory = Files.createDirectory(root.resolve("baseline-sockets"));
    Process control = TestProcesses.start(List.of(PYTHON, "-I", probe.toString(), "bench"), root,
        Map.of("WARDEN_SOCKET_DIR", directory.toString()));
    assertThat(control.waitFor(10, TimeUnit.SECONDS))
        .isTrue();
    String controlOutput = new String(control.getInputStream()
        .readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
    String sandboxOutput = launch(root, List.of(PYTHON, "-I", probe.toString(), "bench"));
    System.out.println("launch-to-exit us with grant=" + withGrant + " without grant=" + withoutGrant);
    System.out.println("unsandboxed " + controlOutput + "sandboxed " + sandboxOutput);

    assertThat(controlOutput)
        .contains("CONNECT_NS");
    assertThat(sandboxOutput)
        .contains("CONNECT_NS");
  }

  @Test
  void theDefaultLauncherPublishesItsCanonicalSessionParentAndRemovesOnlyItsOwnDirectoryAtSessionEnd() throws Exception {
    Path root = layout("default");
    Path parent = MacOsUserTemporaryDirectory.path()
        .resolve(LauncherSessionDirectory.NAME);
    boolean parentExisted = Files.exists(parent, java.nio.file.LinkOption.NOFOLLOW_LINKS);
    String code = "import os\nprint(os.environ['WARDEN_SOCKET_DIR'])";
    try {
      try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
          .launch(request(root, List.of(PYTHON, "-I", "-c", code)))) {
        assertThat(process.waitFor(TIMEOUT))
            .isTrue();
        assertThat(process.exitCode())
            .contains(0);
      }
      Path directory = Path.of(Files.readString(root.resolve("child.log"))
          .strip());
      assertThat(directory.getParent())
          .isEqualTo(parent);
      assertThat(directory)
          .doesNotExist();
      assertThat(parent)
          .isDirectory();
      assertThat(Files.getPosixFilePermissions(parent))
          .isEqualTo(java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"));
    } finally {
      if (!parentExisted) {
        Files.delete(parent);
      }
    }
  }

  @Test
  void failureToStartThePayloadReleasesTheDirectory() throws Exception {
    Path root = layout("start-failure");
    SandboxLaunchRequest request = requestBuilder(root, List.of("/usr/bin/true"))
        .workingDirectory(root.resolve("absent")
            .toFile())
        .build();

    assertThatThrownBy(() -> launcher(root)
        .launch(request))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("Failed to start sandboxed process");
    assertThat(socketDirectories(root))
        .isEmpty();
  }

  @Test
  void theProxyRouteAndControlPlaneKeepWorkingWithTheSocketGrant() throws Exception {
    Path root = layout("network");
    int port;
    try (ServerSocket unused = new ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) {
      port = unused.getLocalPort();
    }
    SandboxLaunchRequest request = requestBuilder(root,
        List.of(PYTHON, "-I", probe.toString(), "network", root.toString(), Integer.toString(port)))
        .controlPlaneHint(URI.create("http://127.0.0.1:" + port))
        .build();
    try (SandboxedProcess process = launcher(root)
        .launch(request)) {
      await(root.resolve("signals/network-ready"));
      try (Socket connection = new Socket()) {
        connection.connect(new InetSocketAddress("127.0.0.1", port), 5000);
        connection.setSoTimeout(5000);
        connection.getOutputStream()
            .write("ping".getBytes(StandardCharsets.UTF_8));
        assertThat(new String(connection.getInputStream()
            .readNBytes(4), StandardCharsets.UTF_8))
            .isEqualTo("ping");
      }
      assertThat(process.waitFor(TIMEOUT))
          .isTrue();
      assertThat(process.exitCode())
          .contains(0);
    }
    assertThat(Files.readString(root.resolve("child.log")))
        .contains("PROXY HTTP/1.1 403", "CONTROL OK");
  }

  @Test
  void theSessionDirectoryPathIsQuotedAsSbplData() throws Exception {
    Path root = layout("quoting");
    Path parent = Files.createDirectory(root.resolve("q\"\\"));
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(_ -> {}, parent, UnaryOperator.identity());
    try (SandboxedProcess process = launcher.launch(request(root, List.of(PYTHON, "-I", probe.toString(), "own")))) {
      assertThat(process.waitFor(TIMEOUT))
          .isTrue();
      assertThat(process.exitCode())
          .contains(0);
    }
    assertThat(Files.readString(root.resolve("child.log")))
        .contains("OWN stream", "OWN sendto", "OWN sendmsg", "SOCKETPAIR OK");
    try (Stream<Path> children = Files.list(parent.resolve(LauncherSessionDirectory.NAME))) {
      assertThat(children.toList())
          .isEmpty();
    }
  }

  @Test
  void profileCheckCostIsMeasuredSeparatelyFromLaunchingThePayload() throws Exception {
    Path root = layout("check-cost");
    Path profile = Files.writeString(root.resolve("check.sb"),
        SeatbeltProfiles.generate(rules(root), 1, java.util.Optional.empty()));
    List<Long> micros = new ArrayList<>();
    for (int sample = 0; sample < 9; sample++) {
      long started = System.nanoTime();
      SeatbeltProfileValidator.verify(SeatbeltCommand.byFile(Path.of("/usr/bin/sandbox-exec"), profile), root, TIMEOUT);
      if (sample >= 2) {
        micros.add(TimeUnit.NANOSECONDS.toMicros(System.nanoTime() - started));
      }
    }
    System.out.println("profile-check us=" + micros);
    assertThat(micros)
        .hasSize(7);
  }

  private static String withoutSocketClauses(String profile, Path root) {
    try {
      Path directory = socketDirectories(root)
          .getFirst();
      return profile.replace(SessionSocketDirectory.filesystemGrant(directory), "")
          .replace(SessionSocketDirectory.restrictions(directory), "");
    } catch (IOException failure) {
      throw new java.io.UncheckedIOException(failure);
    }
  }

  private static long launchMicros(OsSandboxedProcessLauncher launcher, SandboxLaunchRequest request) {
    long start = System.nanoTime();
    try (SandboxedProcess process = launcher.launch(request)) {
      assertThat(process.waitFor(TIMEOUT))
          .isTrue();
      assertThat(process.exitCode())
          .contains(0);
    }
    return TimeUnit.NANOSECONDS.toMicros(System.nanoTime() - start);
  }

  private static void awaitLog(Path path) throws Exception {
    long deadline = System.nanoTime() + TIMEOUT.toNanos();
    while ((!Files.exists(path) || Files.size(path) == 0) && System.nanoTime() < deadline) {
      Thread.sleep(10);
    }
    assertThat(Files.readString(path))
        .isNotBlank();
  }

  private SocketProbeOutcome outside(boolean sandboxed, String route, String transport, String timing) throws Exception {
    Path root = layout((sandboxed ? "sandbox-" : "control-") + route + "-" + transport + "-" + timing);
    if (route.equals("readonly")) {
      Files.createFile(root.resolve("readonly"));
    }
    Path hostLog = root.resolve("host.log");
    Process host = TestProcesses.startLogging(
        List.of(PYTHON, "-I", probe.toString(), "host", root.toString(), route, transport, timing), hostLog);
    String output;
    try {
      await(root.resolve("signals/ready"));
      List<String> command = List.of(PYTHON, "-I", probe.toString(), "child", root.toString(), route, transport);
      if (sandboxed) {
        output = launch(root, command);
      } else {
        Path directory = Files.createTempDirectory(root.resolve("one/two"), "ws-");
        Process child = TestProcesses.start(command, root, Map.of("WARDEN_SOCKET_DIR", directory.toString()));
        assertThat(child.waitFor(20, TimeUnit.SECONDS))
            .isTrue();
        output = new String(child.getInputStream()
            .readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
      }
      Files.createFile(root.resolve("signals/stop"));
      assertThat(host.waitFor(5, TimeUnit.SECONDS))
          .isTrue();
      String hostOutput = Files.readString(hostLog);
      assertThat(new SandboxExecResult(host.exitValue(), hostOutput))
          .isEqualTo(new SandboxExecResult(0, ""));
      return new SocketProbeOutcome(output, Files.readString(root.resolve("signals/received")));
    } finally {
      host.destroyForcibly();
      System.out.println("HOST " + root.getFileName() + " " + Files.readString(hostLog));
    }
  }

  private Path layout(String name) throws IOException {
    Path root = Files.createDirectory(scratch.resolve(Integer.toString(nextRoot++)));
    Files.createDirectories(root.resolve("one/two"));
    Files.createDirectory(root.resolve("signals"));
    return root;
  }

  private OsSandboxedProcessLauncher launcher(Path root) {
    return MacOsLaunchers.of(_ -> {}, root.resolve("one/two"), UnaryOperator.identity());
  }

  private String launch(Path root, List<String> command) throws Exception {
    return launch(root, request(root, command));
  }

  private String launch(Path root, SandboxLaunchRequest request) throws Exception {
    try (SandboxedProcess process = launcher(root)
        .launch(request)) {
      assertThat(process.waitFor(TIMEOUT))
          .isTrue();
      assertThat(process.exitCode())
          .contains(0);
    }
    return Files.readString(root.resolve("child.log"));
  }

  private SandboxLaunchRequest request(Path root, List<String> command) {
    return requestBuilder(root, command)
        .build();
  }

  private SandboxLaunchRequestBuilder requestBuilder(Path root, List<String> command) {
    final SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command(command.toArray(String[]::new))
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(root.resolve("child.log")
            .toFile());
    rules(root)
        .forEach(builder::filesystemRule);
    return builder;
  }

  private List<FilesystemRule> rules(Path root) {
    List<FilesystemRule> rules = new ArrayList<>(ServicePayloads.installGrants("/opt/homebrew"));
    rules.add(FilesystemRule.allow(RulePath.tree(root), "workspace", AccessKind.READ, AccessKind.WRITE));
    rules.add(FilesystemRule.allow(RulePath.literal(probe), "probe", AccessKind.READ));
    for (Path step = root; step != null; step = step.getParent()) {
      rules.add(FilesystemRule.allow(RulePath.literal(step), "traversal", AccessKind.READ));
    }
    rules.add(FilesystemRule.allow(RulePath.literal("/opt"), "tool traversal", AccessKind.READ));
    rules.add(FilesystemRule.allow(RulePath.literal("/opt/homebrew"), "tool traversal", AccessKind.READ));
    if (Files.exists(root.resolve("readonly"))) {
      rules.add(FilesystemRule.deny(RulePath.tree(root.resolve("host")), "read-only grant", AccessKind.WRITE));
    }
    return rules;
  }

  private static List<Path> socketDirectories(Path root) throws IOException {
    try (Stream<Path> children = Files.list(root.resolve("one/two")
        .resolve(LauncherSessionDirectory.NAME))) {
      return children.filter(path -> path.getFileName()
          .toString()
          .startsWith("ws-"))
          .toList();
    }
  }

  private static void await(Path path) throws InterruptedException {
    long deadline = System.nanoTime() + Duration.ofSeconds(15)
        .toNanos();
    while (!Files.exists(path) && System.nanoTime() < deadline) {
      Thread.sleep(10);
    }
    assertThat(path)
        .exists();
  }

  private static String pythonString(Path path) {
    return "'" + path.toString()
        .replace("\\", "\\\\")
        .replace("'", "\\'") + "'";
  }

}
