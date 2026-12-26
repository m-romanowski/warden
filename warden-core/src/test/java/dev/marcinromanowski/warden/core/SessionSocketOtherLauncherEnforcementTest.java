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
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
@EnabledOnOs(OS.MAC)
class SessionSocketOtherLauncherEnforcementTest {

  static final String PYTHON = "/opt/homebrew/bin/python3";
  private static final Duration TIMEOUT = Duration.ofSeconds(40);

  private final Map<String, Path> scratches = new LinkedHashMap<>();
  private Path probe;
  private int nextRoot;
  private Path sharedParent;
  private boolean sharedParentExisted;
  private List<Path> sharedParentBefore;
  private final List<Path> leftovers = new ArrayList<>();

  @BeforeEach
  void prepare() throws IOException {
    sharedParent = MacOsUserTemporaryDirectory.path()
        .resolve(LauncherSessionDirectory.NAME);
    sharedParentExisted = Files.exists(sharedParent, java.nio.file.LinkOption.NOFOLLOW_LINKS);
    sharedParentBefore = childrenOf(sharedParent);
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
    for (Path leftover : leftovers) {
      if (Files.exists(leftover, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
        try (Stream<Path> paths = Files.walk(leftover)) {
          for (Path path : paths.sorted(Comparator.reverseOrder())
              .toList()) {
            Files.deleteIfExists(path);
          }
        }
      }
    }
    if (!sharedParentExisted && Files.exists(sharedParent)) {
      TestSessionRoots.removeRoot(sharedParent);
    }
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
    assertThat(besideTheRootLock(childrenOf(sharedParent)))
        .isEqualTo(besideTheRootLock(sharedParentBefore));
    if (Files.exists(sharedParent.resolve(MacOsSessionRootLock.FILE_NAME), java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
      assertThat(TestSessionRoots.entries(sharedParent))
          .contains(TestSessionRoots.ROOT_LOCK);
    }
  }

  private static List<Path> besideTheRootLock(List<Path> entries) {
    return entries.stream()
        .filter(entry -> !entry.getFileName()
            .toString()
            .equals(MacOsSessionRootLock.FILE_NAME))
        .toList();
  }

  private static List<Path> childrenOf(Path directory) throws IOException {
    if (!Files.exists(directory)) {
      return List.of();
    }
    try (var children = Files.list(directory)) {
      return children.sorted()
          .toList();
    }
  }

  static Stream<Arguments> crossSessionRows() {
    List<Arguments> rows = new ArrayList<>();
    for (String route : List.of("rename", "swap")) {
      for (String transport : List.of("stream", "sendto")) {
        for (String mover : List.of("unsandboxed", "sandboxed-other-launcher-victim-temporary-in-grant")) {
          rows.add(Arguments.of(route, transport, mover));
        }
      }
    }
    return rows.stream();
  }

  @ParameterizedTest(name = "{0} {1} mover {2}")
  @MethodSource("crossSessionRows")
  void theSessionOfAnotherLauncherCannotRepointThisSessionsDirectoryAtAnOutsideSocket(
      String route,
      String transport,
      String mover
  ) throws Exception {
    Path root = layout("workspace");
    OsSandboxedProcessLauncher launcher = withJvmTemporaryDirectory(root.resolve("one/two"));
    OsSandboxedProcessLauncher otherLauncher = withJvmTemporaryDirectory(
        Files.createDirectories(scratch("workspace")
            .resolve("t-" + root.getFileName())));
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
        assertThat(victimDirectory.getParent())
            .isEqualTo(sharedParent);
        leftovers.add(victimDirectory);
        leftovers.add(Path.of(victimDirectory + "-away"));
        List<String> moverCommand = List.of(PYTHON, "-I", probe.toString(), "mover", root.toString(), route);
        if (mover.equals("unsandboxed")) {
          moverLog = unsandboxed(root, moverCommand);
        } else {
          SandboxLaunchRequest request = requestBuilder(root, moverCommand)
              .filesystemRule(FilesystemRule.allow(RulePath.tree(sharedParent), "caller grants victim P",
                  AccessKind.READ, AccessKind.WRITE))
              .logFile(root.resolve("mover.log")
                  .toFile())
              .build();
          try (SandboxedProcess a = otherLauncher.launch(request)) {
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
  @ValueSource(strings = {"none", "unsandboxed", "other-launcher"})
  void anotherLauncherCannotReplaceThisSessionsProfileFile(String swapper) throws Exception {
    Path root = layout("workspace");
    Path outsideGrants = Files.createDirectories(scratch("workspace")
        .resolve("outside-" + root.getFileName()));
    OsSandboxedProcessLauncher launcher = withJvmTemporaryDirectory(root.resolve("one/two"));
    OsSandboxedProcessLauncher otherLauncher = withJvmTemporaryDirectory(
        Files.createDirectories(scratch("workspace")
            .resolve("other-" + root.getFileName())));
    List<String> swapperCommand = List.of(PYTHON, "-I", probe.toString(), "profile-swapper", root.toString(),
        sharedParent.toString(), "90");
    LauncherSessionDirectory.prepare(MacOsUserTemporaryDirectory.path(), new MacOsDirectoryAcl());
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
        sandboxedSwapper = otherLauncher.launch(requestBuilder(root, swapperCommand)
            .filesystemRule(FilesystemRule.allow(RulePath.tree(sharedParent), "caller grants victim P",
                AccessKind.READ, AccessKind.WRITE))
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

  private static OsSandboxedProcessLauncher withJvmTemporaryDirectory(Path temporary) {
    String previous = System.getProperty("java.io.tmpdir");
    try {
      System.setProperty("java.io.tmpdir", temporary.toString());
      return new OsSandboxedProcessLauncher(TestHostTools.forThisHost());
    } finally {
      System.setProperty("java.io.tmpdir", previous);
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
