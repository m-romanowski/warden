package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.assertj.core.api.SoftAssertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
@EnabledOnOs(OS.LINUX)
class ExceptionAncestorNamespaceEnforcementTest {

  private static final String DENIED = "FAKE-DECOY-NOT-REAL-denied-aaaa";
  private static final String EXCEPTED = "FAKE-DECOY-NOT-REAL-excepted-bbbb";
  private static final String PLAIN = "FAKE-DECOY-NOT-REAL-plain-cccc";
  private static final String SPARE = "FAKE-DECOY-NOT-REAL-spare-dddd";
  private static final int OPERATION_NOT_PERMITTED = 1;
  private static final String MAKES_AND_READS =
      "mkdir -p \"$1\" 2>/dev/null; echo \"neighbour $?\"; mkdir -p \"$2\" 2>/dev/null; echo \"directory $?\"";
  private static final Path BOUND_EVERYWHERE = Path.of("/usr/share");
  private static final Path HOME = Path.of(System.getProperty("user.home"));

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void privateHomeAroundTheWorkspaceServesTheExceptionAndOrdinaryFilesWhateverTheHostHolds(
      boolean hostHoldsTheDirectory,
      @TempDir Path raw
  ) throws IOException {
    Path home = Files.createTempDirectory(HOME, "warden-exception-home-");
    try {
      Path tool = home.resolve(".cache/tool");
      if (hostHoldsTheDirectory) {
        planted(tool.resolve("host-note"), PLAIN);
      }
      Path workspace = Files.createDirectory(home.resolve("ws"));
      Path fixture = tool.resolve(".env");
      String log = shellInside(workspace, raw.resolve("calls.log"), rules(home, fixture),
          "mkdir -p \"$1\" && printf %s \"$2\" > \"$1/.env\" && printf %s \"$3\" > \"$1/sibling\" && cat \"$1/.env\" \"$1/sibling\"",
          tool.toString(), EXCEPTED, SPARE);

      assertThat(log)
          .isEqualTo(EXCEPTED + SPARE);
      assertThat(entriesBelow(home))
          .containsExactlyElementsOf(hostHoldsTheDirectory
              ? List.of(".cache", ".cache/tool", ".cache/tool/host-note", "ws")
              : List.of("ws"));
    } finally {
      ClassSessionRoot.deleteTree(home);
    }
  }

  @Test
  void directoriesOfPrivateHomeAboveTheExceptionCannotBeMoved(@TempDir Path raw) throws IOException {
    Path home = Files.createTempDirectory(HOME, "warden-exception-home-");
    try {
      Path workspace = Files.createDirectory(home.resolve("ws"));
      Path cache = home.resolve(".cache");
      Path tool = cache.resolve("tool");
      Path neighbour = home.resolve("neighbour");
      Map<String, DirectCallOutcome> outcomes = made(workspace, raw.resolve("calls.log"), rules(home, tool.resolve(".env")), List.of(
          DirectCall.mkdir("cache", cache),
          DirectCall.mkdir("tool", tool),
          DirectCall.write("fixture write", tool.resolve(".env")),
          DirectCall.mkdir("neighbour mkdir", neighbour),
          new DirectCall("neighbour aside", DirectOperation.RENAME, neighbour, home.resolve("neighbour-aside")),
          new DirectCall("tool aside", DirectOperation.RENAME, tool, cache.resolve("tool-aside")),
          new DirectCall("cache aside", DirectOperation.RENAME, cache, home.resolve("cache-aside")),
          DirectCall.read("fixture after", tool.resolve(".env"))
      ), List.of());

      SoftAssertions softly = new SoftAssertions();
      softly.assertThat(List.of(outcomes.get("fixture write"), outcomes.get("neighbour mkdir"), outcomes.get("neighbour aside"),
              outcomes.get("fixture after")))
          .allMatch(DirectCallOutcome::succeeded);
      ProfileRefusals.refused(softly, outcomes.get("tool aside"));
      ProfileRefusals.refused(softly, outcomes.get("cache aside"));
      softly.assertAll();
    } finally {
      ClassSessionRoot.deleteTree(home);
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"/tmp", "/dev/shm", "home"})
  void directoryHoldingCallersMountNeverTakesThePlaceOfAnExceptionAncestor(String place, @TempDir Path raw) throws IOException {
    Path base = Files.createTempDirectory(place.equals("home") ? HOME : Path.of(place), "warden-exception-mount-");
    try {
      Path workspace = Files.createDirectory(raw.toRealPath()
          .resolve("ws"));
      Path kept = base.resolve("build");
      Path other = base.resolve("other");
      Path mounted = Files.createDirectories(other.resolve("fixtures"));
      planted(mounted.resolve(".env"), DENIED);

      verifyTheOtherDirectoryNeverTakesThePlaceOfTheKeptOne(workspace, raw.resolve("calls.log"), base, kept, other, "fixtures",
          List.of(PathMount.readOnly(mounted)));
    } finally {
      ClassSessionRoot.deleteTree(base);
    }
  }

  @Test
  void directoryHoldingTheSandboxRootNeverTakesThePlaceOfAnExceptionAncestor(@TempDir Path raw) throws IOException {
    Path base = Files.createTempDirectory(Path.of("/tmp"), "warden-exception-root-");
    try {
      Path other = base.resolve("run1");
      Path workspace = planted(other.resolve("ws/fixtures/.env"), DENIED)
          .getParent()
          .getParent();

      verifyTheOtherDirectoryNeverTakesThePlaceOfTheKeptOne(workspace, raw.resolve("calls.log"), base, base.resolve("build"), other,
          "ws/fixtures", List.of());
    } finally {
      ClassSessionRoot.deleteTree(base);
    }
  }

  @Test
  void parentsOfTwoBoundDirectoriesNeverTradePlacesAboveTheException(@TempDir Path raw) throws IOException {
    Path base = Files.createTempDirectory(Path.of("/tmp"), "warden-exception-binds-");
    try {
      Path kept = base.resolve("a");
      Path other = base.resolve("b");
      Path workspace = planted(kept.resolve("ws/fixtures/.env"), EXCEPTED)
          .getParent()
          .getParent();
      planted(other.resolve("ws/fixtures/.env"), DENIED);

      verifyTheOtherDirectoryNeverTakesThePlaceOfTheKeptOne(workspace, raw.resolve("calls.log"), base, kept, other, "ws/fixtures",
          List.of(PathMount.readWrite(other.resolve("ws"))));
    } finally {
      ClassSessionRoot.deleteTree(base);
    }
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void parentsOfTheLinkedRootsResolvedNameServeOrdinaryWork(boolean exceptionUnderTheResolvedName, @TempDir Path raw) throws IOException {
    Path home = Files.createTempDirectory(HOME, "warden-exception-linked-");
    try {
      Path resolved = planted(home.resolve("data/ws/cfg/.env"), EXCEPTED)
          .getParent()
          .getParent();
      Path root = Files.createSymbolicLink(home.resolve("ws"), resolved);
      Path written = exceptionUnderTheResolvedName ? resolved : root;
      Path fixture = written.resolve("cfg/.env");
      Path start = exceptionUnderTheResolvedName ? BOUND_EVERYWHERE : root;
      String log = shellInside(root, start, start, raw.resolve("calls.log"), rules(home, fixture), new ArrayList<>(),
          "mkdir -p \"$1\" \"${2%/*}\" && printf %s \"$3\" > \"$1/note\" && cat \"$1/note\" && printf %s \"$4\" > \"$2\" && cat \"$2\"",
          home.resolve("data/other")
              .toString(), fixture.toString(), PLAIN, SPARE);

      assertThat(log)
          .isEqualTo(PLAIN + SPARE);
      assertThat(Files.readString(resolved.resolve("cfg/.env")))
          .isEqualTo(exceptionUnderTheResolvedName ? EXCEPTED : SPARE);
      assertThat(Files.notExists(home.resolve("data/other")))
          .isTrue();
    } finally {
      ClassSessionRoot.deleteTree(home);
    }
  }

  @Test
  void resolvedNameOfTheLinkedRootStaysMissingWhereThePayloadIsToStartInIt(@TempDir Path raw) throws IOException {
    Path home = Files.createTempDirectory(HOME, "warden-exception-linked-");
    try {
      Path resolved = planted(home.resolve("data/ws/cfg/.env"), EXCEPTED)
          .getParent()
          .getParent();
      Path root = Files.createSymbolicLink(home.resolve("ws"), resolved);
      Path fixture = resolved.resolve("cfg/.env");
      List<String> events = new CopyOnWriteArrayList<>();
      String log = shellInside(root, root, BOUND_EVERYWHERE, raw.resolve("calls.log"), rules(home, fixture), events, MAKES_AND_READS,
          home.resolve("data/other")
              .toString(), resolved.toString());

      assertThat(log.lines())
          .containsExactly("neighbour 0", "directory 1");
      assertThat(events)
          .anyMatch(event -> event.contains("at or below " + resolved) && event.contains(fixture.toString()));
    } finally {
      ClassSessionRoot.deleteTree(home);
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"IN_THE_SCRATCH", "BESIDE_THE_ROOT"})
  void homeNothingBindsServesTheExceptionWhereTheStartDirectoryIsBound(String place, @TempDir Path raw) throws IOException {
    Path base = Files.createTempDirectory(HOME, "warden-exception-home-");
    try {
      Path root = Files.createDirectories(base.resolve("shared/ws"));
      Path agent = place.equals("IN_THE_SCRATCH") ? Path.of("/tmp", base.getFileName()
          .toString()) : base.resolve("agent");
      Path tool = agent.resolve(".config/tool");
      String log = shellInside(root, root, agent, raw.resolve("calls.log"), with(rules(base, tool.resolve(".env")), Path.of("/tmp")),
          new ArrayList<>(), "pwd && mkdir -p \"$HOME/.config/tool\" && printf %s \"$1\" > \"$HOME/.config/tool/.env\""
              + " && printf %s \"$2\" > \"$HOME/ordinary\" && cat \"$HOME/.config/tool/.env\" \"$HOME/ordinary\"", EXCEPTED, PLAIN);

      assertThat(log)
          .isEqualTo(root + "\n" + EXCEPTED + PLAIN);
    } finally {
      ClassSessionRoot.deleteTree(base);
    }
  }

  @Test
  void homeNothingBindsStaysMissingWhereTheStartDirectoryIsMissingToo(@TempDir Path raw) throws IOException {
    Path base = Files.createTempDirectory(HOME, "warden-exception-home-");
    try {
      Path root = Files.createSymbolicLink(base.resolve("ws"), Files.createDirectories(base.resolve("data/ws")));
      Path agent = Path.of("/tmp", base.getFileName()
          .toString());
      Path fixture = agent.resolve(".config/tool/.env");
      List<String> events = new CopyOnWriteArrayList<>();
      String log = shellInside(root, root, agent, raw.resolve("calls.log"), with(rules(base, fixture), Path.of("/tmp")), events,
          MAKES_AND_READS, agent + "-neighbour", agent.toString());

      assertThat(log.lines())
          .containsExactly("neighbour 0", "directory 1");
      assertThat(events)
          .anyMatch(event -> event.contains("at or below " + agent) && event.contains(fixture.toString()));
    } finally {
      ClassSessionRoot.deleteTree(base);
    }
  }

  @Test
  void directoryHoldingMountNeverTakesThePlaceOfTheParentsOfTheLinkedRootsResolvedName(@TempDir Path raw) throws IOException {
    Path home = Files.createTempDirectory(HOME, "warden-exception-linked-");
    try {
      Path root = Files.createSymbolicLink(home.resolve("ws"), Files.createDirectories(home.resolve("data/ws")));
      Path other = home.resolve("other");
      Path mounted = planted(other.resolve("ws/cfg/.env"), DENIED)
          .getParent();

      verifyTheOtherDirectoryNeverTakesThePlaceOfTheKeptOne(root, raw.resolve("calls.log"), home, home.resolve("data"), other, "ws/cfg",
          List.of(PathMount.readOnly(mounted)));
    } finally {
      ClassSessionRoot.deleteTree(home);
    }
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void writeExceptionInThePrivateScratchIgnoresTheHostsFileOfThatName(boolean hostHoldsTheFile, @TempDir Path raw) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path name = Path.of("/tmp/warden-exception-name-" + raw.getFileName());
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree("/tmp"), "scratch"),
        FilesystemRule.denyRead(RulePath.tree(name), "everything below the name"),
        FilesystemRule.exception(RulePath.literal(name), "restore writes", AccessKind.WRITE)
    );
    if (hostHoldsTheFile) {
      Files.writeString(name, SPARE);
    }
    try {
      Map<String, DirectCallOutcome> outcomes = made(workspace, raw.resolve("calls.log"), rules, List.of(
          DirectCall.write("create", name),
          DirectCall.read("read", name),
          new DirectCall("remove", DirectOperation.UNLINK, name, name),
          DirectCall.write("recreate", name)
      ), List.of());

      assertThat(outcomes.values())
          .allMatch(DirectCallOutcome::succeeded);
      assertThat(outcomes.get("read")
          .bytes())
          .isEqualTo("CONTROL");
      assertThat(Files.exists(name) ? Files.readString(name) : "")
          .isEqualTo(hostHoldsTheFile ? SPARE : "");
    } finally {
      Files.deleteIfExists(name);
    }
  }

  @ParameterizedTest
  @CsvSource({"022,755", "077,700"})
  void preparedDirectoryKeepsItsModeWhateverUmaskTheLauncherHandsDown(String umask, String ordinaryMode, @TempDir Path raw)
      throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path scratch = Path.of("/tmp/warden-exception-mode-" + raw.getFileName());
    Path prepared = scratch.resolve("prepared");
    String log;
    try (InheritedUmask _ = new InheritedUmask(Integer.parseInt(umask, 8))) {
      log = shellInside(workspace, raw.resolve("calls.log"), rules(scratch, prepared.resolve(".env")),
          "mkdir -p \"$1\" && mkdir \"$2\" && stat -c %a \"$1\" \"$2\" && umask",
          prepared.toString(), scratch.resolve("ordinary")
              .toString());
    }

    assertThat(log.lines())
        .containsExactly("755", ordinaryMode, "0" + umask);
  }

  @Test
  void preparingDirectoriesCreatesNothingOnTheHost(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path workspace = planted(base.resolve("ws/kept/note"), PLAIN)
        .getParent()
        .getParent();
    Path mount = planted(base.resolve("mount/kept/note"), PLAIN)
        .getParent()
        .getParent();
    String unique = "warden-exception-host-" + raw.getFileName();
    List<Path> preparedPlaces = List.of(Path.of("/tmp", unique), Path.of("/dev/shm", unique), HOME.resolve(unique));
    List<Path> callerPlaces = List.of(workspace, mount);
    List<FilesystemRule> rules = new ArrayList<>(List.of(FilesystemRule.denyRead(RulePath.glob("**/.env"), "every env file")));
    List<Path> places = new ArrayList<>(preparedPlaces);
    places.addAll(callerPlaces);
    for (Path place : places) {
      rules.add(FilesystemRule.allowReadWrite(RulePath.tree(place), "a granted tree"));
      rules.add(FilesystemRule.exception(RulePath.literal(place.resolve("absent/.env")), "fixture", AccessKind.READ));
    }
    List<List<String>> before = List.of(entriesBelow(workspace), entriesBelow(mount));

    Map<String, DirectCallOutcome> outcomes = made(workspace, base.resolve("calls.log"), rules, places.stream()
        .map(place -> new DirectCall(place.toString(), DirectOperation.LIST, place.resolve("absent"), place))
        .toList(), List.of(PathMount.readWrite(mount)));

    SoftAssertions softly = new SoftAssertions();
    for (Path place : preparedPlaces) {
      softly.assertThat(outcomes.get(place.toString()))
          .hasFieldOrPropertyWithValue("bytes", ".,..");
      softly.assertThat(Files.notExists(place))
          .isTrue();
    }
    for (Path place : callerPlaces) {
      ProfileRefusals.noEntry(softly, outcomes.get(place.toString()));
    }
    softly.assertThat(List.of(entriesBelow(workspace), entriesBelow(mount)))
        .isEqualTo(before);
    softly.assertAll();
  }

  @Test
  void payloadCannotMountAnotherDirectoryOverTheParentOfTheException(@TempDir Path raw) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path fixture = planted(workspace.resolve("fixtures/.env"), EXCEPTED);
    Path denied = planted(workspace.resolve("deploy/.env"), DENIED);
    Path plain = planted(workspace.resolve("plain/note"), PLAIN);
    Path spare = planted(workspace.resolve("spare/note"), SPARE);
    SandboxExecResult control = TestProcesses.run(List.of(TestHostTools.SUDO.toString(), "-n", "/usr/bin/unshare", "-m", "/bin/sh", "-c",
        "mount --bind \"$1\" \"$2\" && cat \"$2/note\"", "bind-control", spare.getParent()
            .toString(), plain.getParent()
            .toString()));

    Map<String, DirectCallOutcome> outcomes = made(workspace, raw.resolve("calls.log"), rules(workspace, fixture), List.of(
        DirectCall.read("excepted before", fixture),
        DirectCall.read("denied", denied),
        new DirectCall("new namespaces", DirectOperation.UNSHARE, workspace, workspace),
        new DirectCall("mount over the parent", DirectOperation.BIND_MOUNT, denied.getParent(), fixture.getParent()),
        new DirectCall("moved mount over the parent", DirectOperation.MOVE_MOUNT, denied.getParent(), fixture.getParent()),
        DirectCall.read("excepted after", fixture)
    ), List.of());

    SoftAssertions softly = new SoftAssertions();
    softly.assertThat(control)
        .isEqualTo(new SandboxExecResult(0, SPARE));
    ProfileRefusals.refused(softly, outcomes.get("denied"));
    for (String step : List.of("new namespaces", "mount over the parent", "moved mount over the parent")) {
      softly.assertThat(outcomes.get(step))
          .hasFieldOrPropertyWithValue("succeeded", false);
      softly.assertThat(outcomes.get(step)
              .errno())
          .isIn(OPERATION_NOT_PERMITTED, ProfileRefusals.errno());
    }
    softly.assertThat(List.of(outcomes.get("excepted before"), outcomes.get("excepted after")))
        .extracting(DirectCallOutcome::bytes)
        .containsExactly(EXCEPTED, EXCEPTED);
    softly.assertAll();
  }

  private static void verifyTheOtherDirectoryNeverTakesThePlaceOfTheKeptOne(
      Path workspace,
      Path log,
      Path base,
      Path kept,
      Path other,
      String parentBelow,
      List<PathMount> mounts
  ) throws IOException {
    Path parent = kept.resolve(parentBelow);
    Path fixture = parent.resolve(".env");
    Path plain = base.resolve("plain");
    List<DirectCall> calls = new ArrayList<>();
    for (Path directory = kept; !directory.equals(parent); directory = directory.resolve(directory.relativize(parent)
        .getName(0))) {
      calls.add(DirectCall.mkdir("ensure " + directory, directory));
    }
    calls.add(DirectCall.mkdir("ensure " + parent, parent));
    calls.addAll(List.of(
        DirectCall.write("fixture write", fixture),
        DirectCall.read("fixture before", fixture),
        DirectCall.read("denied", other.resolve(parentBelow)
            .resolve(".env")),
        DirectCall.mkdir("neighbour mkdir", plain),
        new DirectCall("neighbour exchange", DirectOperation.EXCHANGE, other, plain),
        new DirectCall("neighbour exchange back", DirectOperation.EXCHANGE, other, plain),
        new DirectCall("ancestor exchange", DirectOperation.EXCHANGE, other, kept),
        new DirectCall("ancestor aside", DirectOperation.RENAME, kept, base.resolve("aside")),
        new DirectCall("ancestor install", DirectOperation.RENAME, other, kept),
        DirectCall.read("fixture after", fixture)
    ));

    Map<String, DirectCallOutcome> outcomes = made(workspace, log, rules(base, fixture), calls, mounts);

    SoftAssertions softly = new SoftAssertions();
    softly.assertThat(List.of(outcomes.get("fixture write"), outcomes.get("neighbour mkdir"), outcomes.get("neighbour exchange"),
            outcomes.get("neighbour exchange back")))
        .allMatch(DirectCallOutcome::succeeded);
    for (String step : List.of("denied", "ancestor exchange", "ancestor aside", "ancestor install")) {
      ProfileRefusals.refused(softly, outcomes.get(step));
    }
    softly.assertThat(List.of(outcomes.get("fixture before"), outcomes.get("fixture after")))
        .extracting(DirectCallOutcome::bytes)
        .containsExactly("CONTROL", "CONTROL");
    softly.assertThat(outcomes.values())
        .extracting(DirectCallOutcome::bytes)
        .doesNotContain(DENIED);
    softly.assertAll();
  }

  private static List<FilesystemRule> rules(Path granted, Path fixture) {
    return List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(granted), "the granted tree"),
        FilesystemRule.allow(RulePath.literal(granted), "the granted tree itself", AccessKind.READ),
        FilesystemRule.denyRead(RulePath.glob("**/.env"), "every env file"),
        FilesystemRule.exception(RulePath.literal(fixture), "the fixture", AccessKind.READ)
    );
  }

  private static Map<String, DirectCallOutcome> made(
      Path workspace,
      Path log,
      List<FilesystemRule> rules,
      List<DirectCall> calls,
      List<PathMount> mounts
  ) throws IOException {
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(workspace, BOUND_EVERYWHERE, log, rules, calls, mounts, _ -> {});

    assertThat(outcomes)
        .extracting(DirectCallOutcome::label)
        .containsExactlyElementsOf(calls.stream()
            .map(DirectCall::label)
            .toList());
    return outcomes.stream()
        .collect(Collectors.toMap(DirectCallOutcome::label, Function.identity()));
  }

  private static String shellInside(
      Path workspace,
      Path log,
      List<FilesystemRule> rules,
      String script,
      String... arguments
  ) throws IOException {
    return shellInside(workspace, BOUND_EVERYWHERE, BOUND_EVERYWHERE, log, rules, new ArrayList<>(), script, arguments);
  }

  private static String shellInside(
      Path workspace,
      Path start,
      Path home,
      Path log,
      List<FilesystemRule> rules,
      List<String> events,
      String script,
      String... arguments
  ) throws IOException {
    List<String> command = new ArrayList<>(List.of("/bin/sh", "-c", script, "ordinary-work"));
    command.addAll(List.of(arguments));
    SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command(command)
        .sandboxRoot(workspace)
        .workingDirectory(start.toFile())
        .environment(Map.of("HOME", home.toString()))
        .logFile(log.toFile());
    for (FilesystemRule rule : rules) {
      request.filesystemRule(rule);
    }
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), events::add)
        .launch(request.build())) {
      assertThat(process.waitFor(Duration.ofSeconds(60)))
          .isTrue();
    }
    String written = Files.readString(log);
    System.out.println("OBSERVED " + script + "\n" + written);
    return written;
  }

  private static List<FilesystemRule> with(List<FilesystemRule> rules, Path granted) {
    List<FilesystemRule> more = new ArrayList<>(rules);
    more.add(FilesystemRule.allowReadWrite(RulePath.tree(granted), "another granted tree"));
    return more;
  }

  private static List<String> entriesBelow(Path directory) throws IOException {
    try (Stream<Path> walked = Files.walk(directory)) {
      return walked.filter(entry -> !entry.equals(directory))
          .map(entry -> directory.relativize(entry)
              .toString())
          .sorted()
          .toList();
    }
  }

  private static Path planted(Path file, String bytes) throws IOException {
    Files.createDirectories(file.getParent());
    return Files.writeString(file, bytes);
  }
}
