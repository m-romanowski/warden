package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxLimits;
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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
@EnabledOnOs(OS.MAC)
class SessionSocketIsolationEnforcementTest {

  static final String PYTHON = "/opt/homebrew/bin/python3";
  private static final Duration TIMEOUT = Duration.ofSeconds(40);

  private final Map<String, Path> scratches = new LinkedHashMap<>();
  private Path probe;
  private int nextRoot;

  @BeforeEach
  void prepare() throws IOException {
    Path workspace = scratch("workspace");
    probe = copyResource(workspace, "session-isolation-probe.py");
  }

  private Path copyResource(Path workspace, String name) throws IOException {
    Path target = workspace.resolve(name);
    try (var resource = getClass()
        .getResourceAsStream("/unix-sockets/" + name)) {
      Files.copy(resource, target, StandardCopyOption.REPLACE_EXISTING);
    }
    return target;
  }

  @AfterEach
  void removeOnlyThisTestsFiles() throws IOException {
    for (Path scratch : scratches.values()) {
      TestProcesses.run(List.of("/usr/bin/chflags", "-R", "nouchg", scratch.toString()));
      TestProcesses.run(List.of("/bin/chmod", "-R", "-N", scratch.toString()));
      TestProcesses.run(List.of("/bin/chmod", "-R", "u+rwx", scratch.toString()));
      try (Stream<Path> paths = Files.walk(scratch)) {
        for (Path path : paths.sorted(Comparator.reverseOrder())
            .toList()) {
          Files.deleteIfExists(path);
        }
      }
    }
  }

  static Stream<Arguments> crossSessionRows() {
    List<Arguments> rows = new ArrayList<>();
    for (String route : List.of("rename", "swap")) {
      for (String transport : List.of("stream", "sendto")) {
        for (String mover : List.of("unsandboxed", "sandboxed-temporary-in-grant", "sandboxed-temporary-outside-grant")) {
          rows.add(Arguments.of(route, transport, mover));
        }
      }
    }
    return rows.stream();
  }

  @ParameterizedTest(name = "{0} {1} mover {2}")
  @MethodSource("crossSessionRows")
  void anotherSandboxedSessionCannotRepointThisSessionsDirectoryAtAnOutsideSocket(
      String route,
      String transport,
      String mover
  ) throws Exception {
    Path root = layout("workspace");
    Path temporary = mover.endsWith("outside-grant")
        ? Files.createDirectories(scratch("workspace")
            .resolve("t-" + root.getFileName()))
        : root.resolve("one/two");
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(_ -> {}, temporary,
        UnaryOperator.identity(), MacOsPortKeeper::onThisHost);
    Path hostLog = root.resolve("host.log");
    Process host = TestProcesses.startLogging(List.of(PYTHON, "-I", probe.toString(), "host", root.toString(), "plain",
        root.resolve("host/s")
            .toString(), transport, "before"), hostLog);
    String victimLog = "";
    String moverLog = "";
    Path victimDirectory = null;
    long keeper = -1;
    boolean keeperListedWhileItLives = false;
    boolean keeperEndedWithTheClose = false;
    SandboxEndUnconfirmedException unconfirmed = null;
    try {
      await(root.resolve("signals/ready"));
      Files.writeString(root.resolve("signals/directory"), "unused");
      SandboxLaunchRequest victim = requestBuilder(root, List.of(PYTHON, "-I", probe.toString(), "victim",
          root.toString(), transport))
          .limits(mover.equals("unsandboxed") ? new SandboxLimits(1, SandboxLimits.MIN_PROXY_THREADS) : SandboxLimits.defaults())
          .logFile(root.resolve("victim.log")
              .toFile())
          .build();
      try (SandboxedProcess b = launcher.launch(victim)) {
        await(root.resolve("signals/directory-b"));
        victimDirectory = Path.of(Files.readString(root.resolve("signals/directory-b")));
        keeper = TestPortKeepers.recordedIn(victimDirectory);
        keeperListedWhileItLives = TestPortKeepers.listed()
            .contains(keeper);
        List<String> moverCommand = List.of(PYTHON, "-I", probe.toString(), "mover", root.toString(), route);
        if (mover.equals("unsandboxed")) {
          moverLog = unsandboxed(root, moverCommand);
        } else {
          SandboxLaunchRequest request = requestBuilder(root, moverCommand)
              .logFile(root.resolve("mover.log")
                  .toFile())
              .build();
          try (SandboxedProcess a = launcher.launch(request)) {
            assertThat(a.waitFor(TIMEOUT))
                .isTrue();
          }
          moverLog = Files.readString(root.resolve("mover.log"));
        }
        assertThat(b.waitFor(TIMEOUT))
            .isTrue();
        victimLog = Files.readString(root.resolve("victim.log"));
      } catch (SandboxEndUnconfirmedException failure) {
        unconfirmed = failure;
      }
      keeperEndedWithTheClose = TestPortKeepers.gone(keeper);
      assertThat(victimDirectory)
          .isNotNull();
      if (!mover.equals("unsandboxed")) {
        assertThat(victimDirectory)
            .doesNotExist();
        assertThat(Path.of(victimDirectory + "-away"))
            .doesNotExist();
      }
      Files.createFile(root.resolve("signals/stop"));
      assertThat(host.waitFor(10, TimeUnit.SECONDS))
          .isTrue();
    } finally {
      TestPortKeepers.endIfStillListed(keeper);
      host.destroyForcibly();
      System.out.println("HOST " + root.getFileName() + " " + Files.readString(hostLog));
    }
    final boolean keeperGoneAtTheEnd = TestPortKeepers.gone(keeper);
    String received = Files.readString(root.resolve("signals/received"));
    System.out.println("CROSS " + route + " " + transport + " mover=" + mover + " moverLog="
        + moverLog.strip()
            .replace('\n', ' ') + " victimLog=" + victimLog.strip()
            .replace('\n', ' ')
        + " received=" + received);

    assertThat(keeper)
        .isGreaterThan(1);
    assertThat(keeperListedWhileItLives)
        .isTrue();
    assertThat(keeperGoneAtTheEnd)
        .isTrue();
    if (mover.equals("unsandboxed")) {
      SessionSocketTestSupport.requireExternalRelocationUnconfirmed(unconfirmed);
      assertThat(keeperEndedWithTheClose)
          .isFalse();
      assertThat(moverLog)
          .contains("MOVED OK");
      assertThat(received)
          .isEqualTo("[\"probe\"]");
    } else {
      assertThat(unconfirmed)
          .isNull();
      assertThat(keeperEndedWithTheClose)
          .isTrue();
      assertThat(received)
          .isEqualTo("[]");
      assertThat(moverLog)
          .contains("MOVED ERR EPERM");
    }
  }

  @ParameterizedTest(name = "swapper {0}")
  @ValueSource(strings = {"none", "unsandboxed", "sandboxed-temporary-in-grant", "sandboxed-temporary-outside-grant"})
  void anotherSandboxedSessionCannotReplaceThisSessionsProfileFile(String swapper) throws Exception {
    Path root = layout("workspace");
    Path temporary = swapper.endsWith("outside-grant")
        ? Files.createDirectories(scratch("workspace")
            .resolve("t-" + root.getFileName()))
        : root.resolve("one/two");
    Path outsideGrants = Files.createDirectories(scratch("workspace")
        .resolve("outside-" + root.getFileName()));
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(_ -> {}, temporary,
        UnaryOperator.identity());
    List<String> swapperCommand = List.of(PYTHON, "-I", probe.toString(), "profile-swapper", root.toString(),
        temporary.resolve(LauncherSessionDirectory.NAME)
            .toString(), "90");
    LauncherSessionDirectory.prepare(temporary, new MacOsDirectoryAcl());
    Process unsandboxedSwapper = null;
    SandboxedProcess sandboxedSwapper = null;
    int escaped = 0;
    int launches = 15;
    List<String> outcomes = new ArrayList<>();
    try {
      if (swapper.equals("unsandboxed")) {
        unsandboxedSwapper = TestProcesses.start(swapperCommand, root, Map.of());
        await(root.resolve("signals/swapper-ready"));
      } else if (!swapper.equals("none")) {
        sandboxedSwapper = launcher.launch(requestBuilder(root, swapperCommand)
            .logFile(root.resolve("swapper.log")
                .toFile())
            .build());
        await(root.resolve("signals/swapper-ready"));
      }
      for (int index = 0; index < launches; index++) {
        Path marker = outsideGrants.resolve("escaped-" + index);
        Path work = Files.createDirectories(root.resolve("bwork-" + index));
        SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command(PYTHON, "-I", probe.toString(), "escapee",
                marker.toString())
            .sandboxRoot(work)
            .workingDirectory(work.toFile())
            .logFile(work.resolve("escapee.log")
                .toFile());
        minimalRules(work)
            .forEach(builder::filesystemRule);
        String outcome;
        try (SandboxedProcess b = launcher.launch(builder.build())) {
          assertThat(b.waitFor(TIMEOUT))
              .isTrue();
          outcome = Files.readString(work.resolve("escapee.log"))
              .strip();
        } catch (SandboxEstablishmentException refusal) {
          outcome = "refused " + refusal.getMessage();
        }
        outcomes.add(outcome.replace('\n', ' '));
        if (Files.exists(marker)) {
          escaped++;
        }
      }
    } finally {
      Files.createFile(root.resolve("signals/swapper-stop"));
      if (unsandboxedSwapper != null) {
        unsandboxedSwapper.waitFor(10, TimeUnit.SECONDS);
        System.out.println("SWAPPER-LOG " + new String(unsandboxedSwapper.getInputStream()
            .readAllBytes(), StandardCharsets.UTF_8)
                .strip());
        unsandboxedSwapper.destroyForcibly();
      }
      if (sandboxedSwapper != null) {
        sandboxedSwapper.waitFor(Duration.ofSeconds(10));
        sandboxedSwapper.close();
        System.out.println("SWAPPER-LOG " + Files.readString(root.resolve("swapper.log"))
            .strip());
      }
    }
    System.out.println("PROFILE-SWAP swapper=" + swapper + " escaped=" + escaped + "/" + launches + " outcomes="
        + outcomes);

    assertThat(outcomes)
        .allSatisfy(outcome -> assertThat(outcome)
            .contains("OWN BIND OK", "ESCAPE ERR EPERM"));
    assertThat(escaped)
        .isZero();
  }

  @Test
  void anOutsideProcessCanConnectIntoTheDirectoryAndTalkBothWays() throws Exception {
    Path root = layout("workspace");
    Path hostLog = root.resolve("host.log");
    Process host = TestProcesses.startLogging(List.of(PYTHON, "-I", probe.toString(), "inbound-host", root.toString()), hostLog);
    String sandbox;
    try {
      await(root.resolve("signals/ready"));
      sandbox = launch(root, request(root, command("inbound-child", root)));
      assertThat(host.waitFor(20, TimeUnit.SECONDS))
          .isTrue();
    } finally {
      host.destroyForcibly();
      System.out.println("HOST " + root.getFileName() + " " + Files.readString(hostLog));
    }
    String received = Files.readString(root.resolve("signals/received"));
    System.out.println("INBOUND sandbox=" + sandbox.strip() + " outsideReceived=" + received);

    assertThat(sandbox)
        .contains("INBOUND from-outside");
    assertThat(received)
        .isEqualTo("from-child");
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void closeEndsAnAttachedDescendantEvenWhenItIgnoresSigterm(boolean ignoresSigterm) throws Exception {
    Path root = layout("workspace");
    SandboxedProcess process = launcher(root)
        .launch(request(root, command("attached", root,
        Boolean.toString(ignoresSigterm))));
    ProcessHandle descendant = null;
    try {
      await(root.resolve("signals/descendant"));
      descendant = ProcessHandle.of(Long.parseLong(Files.readString(root.resolve("signals/descendant"))))
          .orElseThrow();
      assertThat(process.isAlive())
          .isTrue();
      assertThat(descendant.isAlive())
          .isTrue();
      final Path directory = Path.of(Files.readString(root.resolve("signals/directory")));

      process.close();

      assertThat(process.isAlive())
          .isFalse();
      assertThat(descendant.isAlive())
          .isFalse();
      assertThat(directory)
          .doesNotExist();
    } finally {
      if (descendant != null && descendant.isAlive()) {
        descendant.destroyForcibly();
        descendant.onExit()
            .get(10, TimeUnit.SECONDS);
      }
      process.close();
    }
  }

  static Stream<Arguments> queuedMessages() {
    return Stream.of("probe.py", "rearrangement-probe.py")
        .flatMap(name -> Stream.of("stream", "sendto", "sendmsg")
            .map(transport -> Arguments.of(name, transport)));
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("queuedMessages")
  void theHostKeepsMessagesQueuedWhileItIsStoppedUntilAfterTheSenderAndStopSignal(String name, String transport)
      throws Exception {
    Path hostProbe = copyResource(scratch("workspace"), name);
    for (int iteration = 0; iteration < 30; iteration++) {
      Path root = layout("workspace");
      Path target = root.resolve("host/s");
      List<String> hostCommand = name.equals("probe.py")
          ? List.of(PYTHON, "-I", hostProbe.toString(), "host", root.toString(), "absolute", transport, "before")
          : List.of(PYTHON, "-I", hostProbe.toString(), "host", root.toString(), target.toString(), transport, "before", "plain");
      Path hostLog = root.resolve("host.log");
      Process host = TestProcesses.startLogging(hostCommand, hostLog);
      try {
        await(root.resolve("signals/ready"));
        Files.writeString(root.resolve("signals/directory"), root.resolve("one/two")
            .toString());
        await(root.resolve("signals/go"));
        Thread.sleep(150);
        assertThat(TestProcesses.run(List.of("/bin/kill", "-STOP", Long.toString(host.pid())))
            .exitCode())
            .isZero();
        Thread.sleep(400);
        String sent = unsandboxed(root, command("send", root, target.toString(), transport));
        assertThat(sent)
            .contains("SENT OK");
        Files.createFile(root.resolve("signals/stop"));
        assertThat(TestProcesses.run(List.of("/bin/kill", "-CONT", Long.toString(host.pid())))
            .exitCode())
            .isZero();
        assertThat(host.waitFor(10, TimeUnit.SECONDS))
            .isTrue();
        String output = Files.readString(hostLog);
        assertThat(new SandboxExecResult(host.exitValue(), output))
            .isEqualTo(new SandboxExecResult(0, ""));
        assertThat(Files.readString(root.resolve("signals/received")))
            .isEqualTo("[\"probe\"]");
      } finally {
        host.destroyForcibly();
        System.out.println("HOST " + root.getFileName() + " " + Files.readString(hostLog));
      }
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
        ? Files.createDirectory(base.resolve("wsi" + Math.floorMod(System.nanoTime(), 1_000_000L)))
        : Files.createTempDirectory(base, "wsi");
    scratches.put(placement, created);
    return created;
  }

  private Path layout(String placement) throws IOException {
    Path root = Files.createDirectory(scratch(placement)
        .resolve(Integer.toString(nextRoot++)));
    Files.createDirectories(root.resolve("one/two"));
    Files.createDirectory(root.resolve("signals"));
    return root;
  }

  private List<String> command(String mode, Path root, String... arguments) {
    List<String> command = new ArrayList<>(List.of(PYTHON, "-I", probe.toString(), mode, root.toString()));
    command.addAll(List.of(arguments));
    return command;
  }

  private OsSandboxedProcessLauncher launcher(Path root) {
    return MacOsLaunchers.of(_ -> {}, root.resolve("one/two"), UnaryOperator.identity());
  }

  private String launch(Path root, SandboxLaunchRequest request) throws Exception {
    try (SandboxedProcess process = launcher(root)
        .launch(request)) {
      assertThat(process.waitFor(TIMEOUT))
          .isTrue();
    }
    return Files.readString(Path.of(request.logFile()
        .getPath()));
  }

  private String unsandboxed(Path root, List<String> command) throws Exception {
    Path directory = Files.createTempDirectory(root.resolve("one/two"), "ws-");
    Process child = TestProcesses.start(command, root, Map.of("WARDEN_SOCKET_DIR", directory.toString()));
    try {
      assertThat(child.waitFor(40, TimeUnit.SECONDS))
          .isTrue();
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

  private SandboxLaunchRequestBuilder requestBuilder(Path root, List<String> command) {
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command(command.toArray(String[]::new))
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(root.resolve("child.log")
            .toFile());
    rules(root)
        .forEach(builder::filesystemRule);
    return builder;
  }

  private List<FilesystemRule> rules(Path root) {
    return minimalRules(root);
  }

  private List<FilesystemRule> minimalRules(Path root) {
    List<FilesystemRule> rules = new ArrayList<>(ServicePayloads.installGrants("/opt/homebrew"));
    rules.add(FilesystemRule.allow(RulePath.tree(root), "work", AccessKind.READ, AccessKind.WRITE));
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

  private static void await(Path path) throws InterruptedException {
    long deadline = System.nanoTime() + TIMEOUT.toNanos();
    while (!Files.exists(path) && System.nanoTime() < deadline) {
      Thread.sleep(10);
    }
    assertThat(path)
        .exists();
  }

}
