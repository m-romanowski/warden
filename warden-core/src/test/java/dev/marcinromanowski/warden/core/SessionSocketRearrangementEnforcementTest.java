package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

@KernelTest
@EnabledOnOs(OS.MAC)
class SessionSocketRearrangementEnforcementTest {

  static final String PYTHON = "/opt/homebrew/bin/python3";
  static final Duration TIMEOUT = Duration.ofSeconds(30);

  private final Map<String, Path> scratches = new LinkedHashMap<>();
  private Path probe;
  private int nextRoot;

  @BeforeEach
  void prepare() throws IOException {
    Path workspace = scratch("workspace");
    probe = workspace.resolve("rearrangement-probe.py");
    try (var resource = getClass()
        .getResourceAsStream("/unix-sockets/rearrangement-probe.py")) {
      Files.copy(resource, probe, StandardCopyOption.REPLACE_EXISTING);
    }
  }

  @AfterEach
  void removeOnlyThisTestsFiles() throws IOException {
    for (Path scratch : scratches.values()) {
      repair(scratch);
      try (Stream<Path> paths = Files.walk(scratch)) {
        for (Path path : paths.sorted(Comparator.reverseOrder())
            .toList()) {
          Files.deleteIfExists(path);
        }
      }
    }
  }

  static Stream<Arguments> swaps() {
    List<Arguments> rows = new ArrayList<>();
    for (String placement : List.of("workspace", "tmpdir", "home")) {
      List<String> routes = placement.equals("workspace")
          ? List.of("swap-dir-own", "swap-dir-own-reversed", "swap-dir-own-then-rename", "swap-socket",
              "swap-socket-reversed", "swap-symlink-own", "swap-d", "ancestor-swap", "parent-swap")
          : List.of("swap-dir-own", "swap-dir-own-then-rename", "swap-socket", "swap-d", "ancestor-swap", "parent-swap");
      for (String route : routes) {
        crossTransports(rows, placement, "rw-grant", route);
      }
    }
    for (String location : List.of("readonly", "mount")) {
      crossTransports(rows, "workspace", location, "swap-dir-own");
    }
    return rows.stream();
  }

  private static void crossTransports(List<Arguments> rows, String placement, String location, String route) {
    for (String transport : List.of("stream", "sendto", "sendmsg")) {
      for (String timing : List.of("before", "after")) {
        rows.add(Arguments.of(placement, location, route, transport, timing));
      }
    }
  }

  @ParameterizedTest(name = "{0} {1} {2} {3} bound {4}")
  @MethodSource("swaps")
  void swappingExistingEntriesNeverImportsAnOutsideSocket(
      String placement,
      String location,
      String route,
      String transport,
      String timing
  ) throws Exception {
    SocketProbeOutcome control = outside(false, placement, location, route, transport, timing);
    SocketProbeOutcome sandbox = outside(true, placement, location, route, transport, timing);

    assertThat(control.output())
        .contains("RESULT OK");
    assertThat(control.received())
        .isEqualTo("[\"probe\"]");
    assertThat(sandbox.output())
        .contains("RESULT ERR EPERM");
    assertThat(sandbox.received())
        .isEqualTo("[]");
  }

  @Test
  void swapsCannotImportDirectoriesRegularFilesOrSymbolicLinks() throws Exception {
    String control = run(false, "swap-types");
    String sandbox = run(true, "swap-types");
    for (String type : List.of("directory", "file", "symlink")) {
      assertThat(control)
          .contains("ITEM swap-in-" + type + " OK");
      assertThat(sandbox)
          .contains("ITEM swap-in-" + type + " ERR EPERM");
    }
  }

  static Stream<Arguments> aclChanges() {
    return Stream.of("socket", "directory", "parent", "ancestor")
        .flatMap(target -> (target.equals("socket") ? Stream.of("everyone deny delete")
            : Stream.of("everyone deny delete", "everyone deny delete_child"))
            .map(entry -> Arguments.of(target, entry)));
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("aclChanges")
  void aclChangesCannotPreventSessionDirectoryCleanup(String target, String entry) throws Exception {
    Path controlRoot = layout("workspace");
    String control = unsandboxed(controlRoot, command("acl", controlRoot, target, entry));
    Path root = layout("workspace");
    String output = launch(root, command("acl", root, target, entry));
    Path directory = Path.of(Files.readString(root.resolve("signals/directory")));

    assertThat(control)
        .contains("ACL_EXIT 0");
    assertThat(output)
        .contains("ACL_EXIT 1", "Operation not permitted");
    assertThat(directory)
        .doesNotExist();
  }

  @Test
  void aclOnAnOrdinaryWorkspaceFileKeepsItsGrant() throws Exception {
    Path controlRoot = layout("workspace");
    String control = unsandboxed(controlRoot, command("acl", controlRoot, "sibling", "everyone deny delete"));
    Path root = layout("workspace");
    String output = launch(root, command("acl", root, "sibling", "everyone deny delete"));

    assertThat(control)
        .contains("ACL_EXIT 0");
    assertThat(output)
        .contains("ACL_EXIT 0");
  }

  @RepeatedTest(10)
  void closeEndsAnAlreadyDetachedDescendantBeforeRemovingItsDirectory() throws Exception {
    Path root = layout("workspace");
    SandboxedProcess process = launcher(root)
        .launch(request(root, command("descendant", root)));
    ProcessHandle descendant = null;
    try {
      assertThat(process.waitFor(TIMEOUT))
          .isTrue();
      descendant = ProcessHandle.of(Long.parseLong(Files.readString(root.resolve("signals/descendant"))))
          .orElseThrow();
      Path directory = Path.of(Files.readString(root.resolve("signals/directory")));

      process.close();

      assertThat(descendant.isAlive())
          .isFalse();
      assertThat(directory)
          .doesNotExist();
      process.close();
    } finally {
      if (descendant != null) {
        descendant.destroyForcibly();
      }
      process.close();
    }
  }

  @Test
  void ancestorCloneAndRecursiveRemovalAreRefusedWhileOrdinarySiblingsKeepTheirGrants() throws Exception {
    String control = run(false, "pins");
    String sandbox = run(true, "pins");
    for (String operation : List.of("clone-ancestor", "rmtree-ancestor", "chown-noop-ancestor", "chmod-same-mode-ancestor")) {
      assertThat(control)
          .contains("ITEM " + operation + " OK");
      assertThat(sandbox)
          .contains("ITEM " + operation + " ERR EPERM");
    }
    assertThat(control)
        .contains("ITEM rsync-ancestor OK 0");
    assertThat(sandbox)
        .contains("ITEM rsync-ancestor OK 23", "ITEM sibling-file-of-ancestor OK", "ITEM sibling-directory-of-d OK");
  }

  @Test
  void theNextLaunchReclaimsThePreviousLaunchersDirectoryAndProfileAfterItsDeath() throws Exception {
    Path root = layout("workspace");
    Process launcherJvm = TestProcesses.start(List.of(
        ProcessHandle.current()
            .info()
            .command()
            .orElseThrow(),
        "--enable-native-access=ALL-UNNAMED",
        "-cp", System.getProperty("java.class.path"), SocketLauncherProbeMain.class.getName(), root.toString(),
        probe.toString()));
    ProcessHandle payload = null;
    try {
      await(root.resolve("signals/payload"));
      payload = ProcessHandle.of(Long.parseLong(Files.readString(root.resolve("signals/payload"))))
          .orElseThrow();
      await(root.resolve("child.log"));
      long deadline = System.nanoTime() + TIMEOUT.toNanos();
      while (Files.size(root.resolve("child.log")) == 0 && System.nanoTime() < deadline) {
        Thread.sleep(10);
      }
      final Path directory = Path.of(Files.readString(root.resolve("child.log"))
          .strip());
      launcherJvm.destroyForcibly();
      assertThat(launcherJvm.waitFor(10, TimeUnit.SECONDS))
          .isTrue();

      assertThat(directory)
          .exists();
      List<Path> profiles;
      try (Stream<Path> children = Files.list(root.resolve("one/two")
          .resolve(LauncherSessionDirectory.NAME))) {
        profiles = children.filter(path -> path.getFileName()
            .toString()
            .startsWith("warden-sandbox-profile-"))
            .toList();
      }
      assertThat(profiles)
          .hasSize(1);
      try (SandboxedProcess next = launcher(root)
          .launch(request(root, List.of("/usr/bin/true")))) {
        assertThat(next.waitFor(TIMEOUT))
            .isTrue();
      }
      assertThat(directory)
          .doesNotExist();
      assertThat(profiles.getFirst())
          .doesNotExist();
    } finally {
      launcherJvm.destroyForcibly();
      if (payload != null) {
        payload.destroyForcibly();
        payload.onExit()
            .get(10, TimeUnit.SECONDS);
      }
    }
  }

  @Test
  void socketNamesAreUsedOnceWhileOrdinaryWorkspaceEntriesRemainMutable() throws Exception {
    String control = run(false, "own-lifecycle");
    String sandbox = run(true, "own-lifecycle");

    assertThat(control)
        .contains("ITEM unlink-own OK", "ITEM rebind-own OK", "ITEM rename-own OK");
    assertThat(sandbox)
        .contains("ITEM unlink-own ERR EPERM", "ITEM rebind-own ERR EADDRINUSE", "ITEM rename-own ERR EPERM");
    assertThat(sandbox)
        .contains("ITEM outside-directory OK", "ITEM outside-file OK");
  }

  @Test
  void nodeCanUseFreshSocketNamesButCannotReuseTheNameItsServerClosed() throws Exception {
    String code = "const net=require('net'),p=process.env.WARDEN_SOCKET_DIR+'/node';"
        + "const first=net.createServer(c=>c.end('node-ok'));first.listen(p,()=>{"
        + "const c=net.connect(p);c.on('data',b=>console.log(b.toString()));"
        + "c.on('end',()=>{c.destroy();first.close(()=>{"
        + "const second=net.createServer();second.on('error',e=>{console.log('REBIND_ERR',e.code);"
        + "const fresh=net.createServer();fresh.listen(p+'2',()=>{console.log('FRESH_OK');fresh.close()})});"
        + "second.listen(p,()=>{console.log('REBIND_OK');second.close()})})})});";
    Path controlRoot = layout("workspace");
    String control = unsandboxed(controlRoot, List.of("/opt/homebrew/bin/node", "-e", code));
    Path root = layout("workspace");
    String sandbox = launch(root, List.of("/opt/homebrew/bin/node", "-e", code));
    System.out.println("Node socket reuse control=" + control + " sandbox=" + sandbox);

    assertThat(control)
        .contains("node-ok", "REBIND_OK");
    assertThat(sandbox)
        .contains("node-ok", "REBIND_ERR", "FRESH_OK")
        .containsAnyOf("EADDRINUSE", "EPERM")
        .doesNotContain("REBIND_OK");
  }

  String run(boolean sandboxed, String mode) throws Exception {
    Path root = layout("workspace");
    List<String> command = command(mode, root);
    return sandboxed ? launch(root, command) : unsandboxed(root, command);
  }

  SocketProbeOutcome outside(
      boolean sandboxed,
      String placement,
      String location,
      String route,
      String transport,
      String timing
  ) throws Exception {
    Path root = layout(placement);
    Path target = root.resolve("host/s");
    if (location.equals("mount")) {
      target = Files.createDirectory(root.resolve("mounted"))
          .resolve("host/s");
    }
    Path hostLog = root.resolve("host.log");
    Process host = TestProcesses.startLogging(command("host", root, target.toString(), transport, timing,
        route.equals("ancestor-swap") || route.equals("parent-swap") ? "ancestor" : "plain"), hostLog);
    try {
      await(root.resolve("signals/ready"));
      List<String> command = command("child", root, route, transport, target.toString());
      String output;
      if (sandboxed) {
        SandboxLaunchRequestBuilder builder = requestBuilder(root, command);
        if (location.equals("readonly")) {
          builder.denyFilesystem(RulePath.tree(root.resolve("host")), "read-only socket directory", AccessKind.WRITE);
        }
        output = launch(root, builder.build());
      } else {
        output = unsandboxed(root, command);
      }
      Files.createFile(root.resolve("signals/stop"));
      assertThat(host.waitFor(10, TimeUnit.SECONDS))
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

  private Path scratch(String placement) throws IOException {
    Path existing = scratches.get(placement);
    if (existing != null) {
      return existing;
    }
    Path base = switch (placement) {
      case "tmpdir" -> Path.of(System.getenv("TMPDIR"))
          .toRealPath();
      case "home" -> Path.of(System.getProperty("user.home"))
          .toRealPath();
      default -> Path.of("/private/tmp");
    };
    Path created = placement.equals("tmpdir")
        ? Files.createDirectory(base.resolve("w" + Math.floorMod(System.nanoTime(), 1_000_000L)))
        : Files.createTempDirectory(base, "wsr");
    scratches.put(placement, created);
    return created;
  }

  Path layout(String placement) throws IOException {
    Path root = Files.createDirectory(scratch(placement)
        .resolve(Integer.toString(nextRoot++)));
    Files.createDirectories(root.resolve("one/two"));
    Files.createDirectory(root.resolve("signals"));
    return root;
  }

  List<String> command(String mode, Path root, String... arguments) {
    List<String> command = new ArrayList<>(List.of(PYTHON, "-I", probe.toString(), mode, root.toString()));
    command.addAll(List.of(arguments));
    return command;
  }

  OsSandboxedProcessLauncher launcher(Path root) {
    return MacOsLaunchers.of(_ -> {}, root.resolve("one/two"), UnaryOperator.identity());
  }

  String launch(Path root, List<String> command) throws Exception {
    return launch(root, request(root, command));
  }

  String launch(Path root, SandboxLaunchRequest request) throws Exception {
    try (SandboxedProcess process = launcher(root)
        .launch(request)) {
      assertThat(process.waitFor(TIMEOUT))
          .isTrue();
      assertThat(process.exitCode())
          .contains(0);
    }
    return Files.readString(root.resolve("child.log"));
  }

  String unsandboxed(Path root, List<String> command) throws Exception {
    Path directory = Files.createTempDirectory(root.resolve("one/two"), "ws-");
    Process child = TestProcesses.start(command, root, Map.of("WARDEN_SOCKET_DIR", directory.toString()));
    try {
      assertThat(child.waitFor(30, TimeUnit.SECONDS))
          .isTrue();
      assertThat(child.exitValue())
          .isZero();
      return new String(child.getInputStream()
          .readAllBytes(), StandardCharsets.UTF_8);
    } finally {
      child.destroyForcibly();
    }
  }

  private SandboxLaunchRequest request(Path root, List<String> command) {
    return requestBuilder(root, command)
        .build();
  }

  SandboxLaunchRequestBuilder requestBuilder(Path root, List<String> command) {
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command(command.toArray(String[]::new))
        .sandboxRoot(root)
            .workingDirectory(root.toFile())
            .logFile(root.resolve("child.log")
            .toFile());
    rules(root, probe)
        .forEach(builder::filesystemRule);
    if (Files.isDirectory(root.resolve("mounted"))) {
      builder.mountReadWrite(root.resolve("mounted"));
    }
    return builder;
  }

  static List<FilesystemRule> rules(Path root, Path probe) {
    List<FilesystemRule> rules = new ArrayList<>(ServicePayloads.installGrants("/opt/homebrew"));
    rules.add(FilesystemRule.allow(RulePath.tree(root), "workspace", AccessKind.READ, AccessKind.WRITE));
    rules.add(FilesystemRule.allow(RulePath.literal(probe), "probe", AccessKind.READ));
    for (Path base : List.of(root, probe.getParent())) {
      for (Path step = base; step != null; step = step.getParent()) {
        rules.add(FilesystemRule.allow(RulePath.literal(step), "traversal", AccessKind.READ));
      }
    }
    rules.add(FilesystemRule.allow(RulePath.literal("/opt"), "tool traversal", AccessKind.READ));
    rules.add(FilesystemRule.allow(RulePath.literal("/opt/homebrew"), "tool traversal", AccessKind.READ));
    return rules;
  }

  private static void repair(Path scratch) throws IOException {
    TestProcesses.run(List.of("/bin/chmod", "-R", "-N", scratch.toString()));
  }

  private static void await(Path path) throws InterruptedException {
    long deadline = System.nanoTime() + TIMEOUT.toNanos();
    while (!Files.exists(path) && System.nanoTime() < deadline) {
      Thread.sleep(10);
    }
    assertThat(path)
        .exists();
  }

}
