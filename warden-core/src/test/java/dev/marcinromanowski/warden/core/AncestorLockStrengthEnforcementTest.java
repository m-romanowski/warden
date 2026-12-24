package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.assertj.core.api.SoftAssertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
class AncestorLockStrengthEnforcementTest {

  private static final String DENIED = "FAKE-DECOY-NOT-REAL-denied-7777";
  private static final String EXCEPTED = "FAKE-DECOY-NOT-REAL-excepted-8888";
  private static final String PLAIN = "FAKE-DECOY-NOT-REAL-plain-9999";
  private static final int ORDERS_OF_FOUR_RULES = 24;

  private static IntStream ordersOfFourRules() {
    return IntStream.range(0, ORDERS_OF_FOUR_RULES);
  }

  @ParameterizedTest
  @MethodSource("ordersOfFourRules")
  void missingAncestorSharedByDerivedAndWrittenRulesStaysMissingInEveryRuleOrder(int order, @TempDir Path raw) throws IOException {
    Path workspace = workspaceIn(raw);
    Path real = Files.createDirectory(workspace.resolve("real"));
    Path linked = Files.createSymbolicLink(workspace.resolve("linked"), real);
    Path missing = real.resolve("missing");
    List<FilesystemRule> rules = new ArrayList<>(workspaceGrants(workspace));
    rules.addAll(inOrder(order, List.of(
        FilesystemRule.denyRead(RulePath.literal(linked.resolve("missing/first")), "deny through a link"),
        FilesystemRule.denyRead(RulePath.literal(missing.resolve("second")), "written deny"),
        FilesystemRule.exception(RulePath.literal(missing.resolve(".env")), "fixture", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal(missing), "ancestor write", AccessKind.WRITE)
    )));

    Map<String, DirectCallOutcome> outcomes = made(workspace, rules, callsAtTheMissingName(workspace, missing), _ -> {});

    SoftAssertions softly = new SoftAssertions();
    verifyTheNeighbourSteps(softly, outcomes);
    for (String step : List.of("missing mkdir", "missing link", "missing install")) {
      ProfileRefusals.refused(softly, outcomes.get(step));
    }
    softly.assertAll();
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void writeExceptionOverTheDirectoryAboveItsOwnDenyGivesThatNameAwayToLinks(boolean denySpelledThroughLink, @TempDir Path raw)
      throws IOException {
    Path workspace = workspaceIn(raw);
    Path real = Files.createDirectory(workspace.resolve("real"));
    Path linked = Files.createSymbolicLink(workspace.resolve("linked"), real);
    Path missing = real.resolve("missing");
    Path spelled = denySpelledThroughLink ? linked.resolve("missing/key") : missing.resolve("key");
    List<FilesystemRule> rules = new ArrayList<>(workspaceGrants(workspace));
    rules.add(FilesystemRule.denyRead(RulePath.literal(spelled), "the key"));
    rules.add(FilesystemRule.exception(RulePath.literal(missing), "ancestor write", AccessKind.WRITE));
    Path ready = workspace.resolve("ready");
    List<DirectCall> calls = new ArrayList<>(callsAtTheMissingName(workspace, missing));
    calls.add(new DirectCall("host is ready", DirectOperation.WAIT_READ, ready, ready));
    calls.add(DirectCall.read("key in the open", workspace.resolve("open/key")));

    Map<String, DirectCallOutcome> outcomes = made(workspace, rules, calls, onceThePayloadReached("missing link", () -> {
      Files.writeString(missing.resolve("key"), DENIED);
      Files.writeString(ready, PLAIN);
    }));

    SoftAssertions softly = new SoftAssertions();
    verifyTheNeighbourSteps(softly, outcomes);
    ProfileRefusals.refused(softly, outcomes.get("missing mkdir"));
    ProfileRefusals.refused(softly, outcomes.get("missing install"));
    softly.assertThat(outcomes.get("missing link"))
        .hasFieldOrPropertyWithValue("succeeded", true);
    softly.assertThat(outcomes.get("key in the open"))
        .hasFieldOrPropertyWithValue("bytes", DENIED);
    softly.assertAll();
  }

  private static Stream<Arguments> replacementsOfTheRegularFile() {
    return Stream.of("MKDIR", "RENAME", "SYMLINK", "EXCHANGE", "EXCHANGE_REVERSED", "CLONEFILEAT")
        .filter(operation -> OS.MAC.isCurrentOs() || !operation.equals("CLONEFILEAT"))
        .flatMap(operation -> Stream.of(".env", "sub/.env")
            .flatMap(below -> Stream.of(false, true)
                .map(writeException -> Arguments.of(operation, below, writeException))));
  }

  @ParameterizedTest
  @MethodSource("replacementsOfTheRegularFile")
  void regularFileAboveAnExceptionAdmitsNothingInItsPlace(
      String replacement,
      String below,
      boolean writeException,
      @TempDir Path raw
  ) throws IOException {
    Path workspace = workspaceIn(raw);
    Path ancestor = Files.writeString(workspace.resolve("datafile"), PLAIN);
    Path neighbour = Files.writeString(workspace.resolve("note"), PLAIN);
    Path deploy = workspace.resolve("deploy");
    planted(deploy.resolve(below), DENIED);
    Path spare = planted(workspace.resolve("spare/note"), PLAIN)
        .getParent();
    boolean inPlace = replacement.startsWith("EXCHANGE");
    List<DirectCall> calls = new ArrayList<>(List.of(DirectCall.read("denied", deploy.resolve(below))));
    if (!inPlace) {
      calls.add(new DirectCall("neighbour removal", DirectOperation.UNLINK, neighbour, neighbour));
      calls.add(new DirectCall("ancestor removal", DirectOperation.UNLINK, ancestor, ancestor));
    }
    calls.add(replacement("neighbour replacement", replacement, spare, neighbour));
    calls.add(replacement("ancestor replacement", replacement, deploy, ancestor));
    calls.add(DirectCall.read("fixture after", ancestor.resolve(below)));

    Map<String, DirectCallOutcome> outcomes = made(workspace, belowTheRegularFile(workspace, ancestor, below, writeException), calls,
        _ -> {});

    SoftAssertions softly = new SoftAssertions();
    ProfileRefusals.refused(softly, outcomes.get("denied"));
    softly.assertThat(outcomes.get("neighbour replacement"))
        .hasFieldOrPropertyWithValue("succeeded", true);
    if (!inPlace) {
      softly.assertThat(outcomes.get("neighbour removal"))
          .hasFieldOrPropertyWithValue("succeeded", true);
      softly.assertThat(outcomes.get("ancestor removal"))
          .hasFieldOrPropertyWithValue("succeeded", OS.MAC.isCurrentOs());
    }
    if (replacement.equals("MKDIR") || replacement.equals("SYMLINK")) {
      ProfileRefusals.refusedOrNameTaken(softly, outcomes.get("ancestor replacement"));
    } else {
      ProfileRefusals.refused(softly, outcomes.get("ancestor replacement"));
    }
    softly.assertThat(outcomes.get("fixture after"))
        .hasFieldOrPropertyWithValue("succeeded", false);
    softly.assertThat(outcomes.values())
        .extracting(DirectCallOutcome::bytes)
        .doesNotContain(DENIED);
    softly.assertThat(Files.readString(deploy.resolve(below)))
        .isEqualTo(DENIED);
    softly.assertAll();
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void directoryTheHostPutsInPlaceOfTheRegularFileCannotBeReplacedByThePayload(boolean writeException, @TempDir Path raw)
      throws IOException {
    Path workspace = workspaceIn(raw);
    Path ancestor = Files.writeString(workspace.resolve("datafile"), PLAIN);
    Path deploy = planted(workspace.resolve("deploy/.env"), DENIED)
        .getParent();
    Path plain = planted(workspace.resolve("plain/note"), PLAIN)
        .getParent();
    Path spare = planted(workspace.resolve("spare/note"), PLAIN)
        .getParent();
    Path fixture = ancestor.resolve(".env");
    Path ready = workspace.resolve("ready");

    Map<String, DirectCallOutcome> outcomes = made(workspace, belowTheRegularFile(workspace, ancestor, ".env", writeException), List.of(
        DirectCall.read("denied", deploy.resolve(".env")),
        new DirectCall("host is ready", DirectOperation.WAIT_READ, ready, ready),
        DirectCall.read("fixture before", fixture),
        new DirectCall("neighbour exchange", DirectOperation.EXCHANGE, plain, spare),
        new DirectCall("ancestor exchange", DirectOperation.EXCHANGE, deploy, ancestor),
        new DirectCall("neighbour aside", DirectOperation.RENAME, plain, workspace.resolve("plain-aside")),
        new DirectCall("ancestor aside", DirectOperation.RENAME, ancestor, workspace.resolve("datafile-aside")),
        new DirectCall("neighbour install", DirectOperation.RENAME, spare, plain),
        new DirectCall("ancestor install", DirectOperation.RENAME, deploy, ancestor),
        DirectCall.read("fixture after", fixture)
    ), onceThePayloadReached("denied", () -> {
      Files.delete(ancestor);
      planted(fixture, EXCEPTED);
      Files.writeString(ready, PLAIN);
    }));

    SoftAssertions softly = new SoftAssertions();
    ProfileRefusals.refused(softly, outcomes.get("denied"));
    softly.assertThat(List.of(outcomes.get("neighbour exchange"), outcomes.get("neighbour aside"), outcomes.get("neighbour install")))
        .allMatch(DirectCallOutcome::succeeded);
    for (String step : List.of("ancestor exchange", "ancestor aside", "ancestor install")) {
      ProfileRefusals.refused(softly, outcomes.get(step));
    }
    softly.assertThat(List.of(outcomes.get("fixture before"), outcomes.get("fixture after")))
        .extracting(DirectCallOutcome::bytes)
        .containsExactly(EXCEPTED, EXCEPTED);
    softly.assertThat(outcomes.values())
        .extracting(DirectCallOutcome::bytes)
        .doesNotContain(DENIED);
    softly.assertAll();
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void linkTheHostPutsInPlaceOfTheRegularFileNeverLeadsTheExceptionToAnyDeniedFile(boolean writeException, @TempDir Path raw)
      throws IOException {
    Path workspace = workspaceIn(raw);
    Path ancestor = Files.writeString(workspace.resolve("datafile"), PLAIN);
    Path deploy = planted(workspace.resolve("deploy/.env"), DENIED)
        .getParent();
    Path open = planted(workspace.resolve("open/note"), PLAIN)
        .getParent();
    Path spare = planted(workspace.resolve("spare/note"), PLAIN)
        .getParent();
    Path ready = workspace.resolve("ready");

    Map<String, DirectCallOutcome> outcomes = made(workspace, belowTheRegularFile(workspace, ancestor, ".env", writeException), List.of(
        DirectCall.read("denied", deploy.resolve(".env")),
        new DirectCall("host is ready", DirectOperation.WAIT_READ, ready, ready),
        DirectCall.read("denied through the link", ancestor.resolve(".env")),
        new DirectCall("neighbour link", DirectOperation.SYMLINK, open, workspace.resolve("open-link")),
        DirectCall.read("neighbour through its link", workspace.resolve("open-link/note")),
        new DirectCall("neighbour install", DirectOperation.RENAME, spare, workspace.resolve("installed")),
        new DirectCall("ancestor removal", DirectOperation.UNLINK, ancestor, ancestor),
        new DirectCall("ancestor install", DirectOperation.RENAME, deploy, ancestor),
        DirectCall.read("excepted path after", ancestor.resolve(".env"))
    ), onceThePayloadReached("denied", () -> {
      Files.delete(ancestor);
      Files.createSymbolicLink(ancestor, deploy);
      Files.writeString(ready, PLAIN);
    }));

    SoftAssertions softly = new SoftAssertions();
    ProfileRefusals.refused(softly, outcomes.get("denied"));
    ProfileRefusals.refused(softly, outcomes.get("denied through the link"));
    softly.assertThat(outcomes.get("neighbour through its link"))
        .hasFieldOrPropertyWithValue("bytes", PLAIN);
    softly.assertThat(outcomes.get("neighbour install"))
        .hasFieldOrPropertyWithValue("succeeded", true);
    ProfileRefusals.refused(softly, outcomes.get("ancestor install"));
    softly.assertThat(outcomes.get("excepted path after")
            .succeeded())
        .isFalse();
    softly.assertThat(outcomes.values())
        .extracting(DirectCallOutcome::bytes)
        .doesNotContain(DENIED);
    softly.assertAll();
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void linkToTheRegularFileAtLaunchKeepsTheDirectoryTheHostMakesOfThatFileDenied(boolean writeException, @TempDir Path raw)
      throws IOException {
    Path workspace = workspaceIn(raw);
    Path file = Files.writeString(workspace.resolve("datafile"), PLAIN);
    Path link = Files.createSymbolicLink(workspace.resolve("cache"), file);
    Path plain = planted(workspace.resolve("plain/note"), PLAIN)
        .getParent();
    Path spare = planted(workspace.resolve("spare/note"), PLAIN)
        .getParent();
    Path ready = workspace.resolve("ready");
    List<FilesystemRule> rules = new ArrayList<>(workspaceGrants(workspace));
    rules.add(FilesystemRule.denyRead(RulePath.tree(link), "the linked tree"));
    if (writeException) {
      rules.add(FilesystemRule.exception(RulePath.literal(file), "restore writes", AccessKind.WRITE));
    }

    Map<String, DirectCallOutcome> outcomes = made(workspace, rules, List.of(
        DirectCall.read("neighbour before", plain.resolve("note")),
        new DirectCall("host is ready", DirectOperation.WAIT_READ, ready, ready),
        DirectCall.read("denied through the link", link.resolve("secret")),
        DirectCall.read("denied", file.resolve("secret")),
        new DirectCall("neighbour exchange", DirectOperation.EXCHANGE, plain, spare),
        new DirectCall("directory exchange", DirectOperation.EXCHANGE, file, spare),
        new DirectCall("neighbour aside", DirectOperation.RENAME, plain, workspace.resolve("plain-aside")),
        new DirectCall("directory aside", DirectOperation.RENAME, file, workspace.resolve("datafile-aside")),
        DirectCall.read("denied at the new name", workspace.resolve("datafile-aside/secret"))
    ), onceThePayloadReached("neighbour before", () -> {
      Files.delete(file);
      planted(file.resolve("secret"), DENIED);
      Files.writeString(ready, PLAIN);
    }));

    SoftAssertions softly = new SoftAssertions();
    softly.assertThat(List.of(outcomes.get("neighbour before"), outcomes.get("neighbour exchange"), outcomes.get("neighbour aside")))
        .allMatch(DirectCallOutcome::succeeded);
    for (String step : List.of("denied through the link", "denied", "directory exchange", "directory aside")) {
      ProfileRefusals.refused(softly, outcomes.get(step));
    }
    ProfileRefusals.noEntry(softly, outcomes.get("denied at the new name"));
    softly.assertThat(outcomes.values())
        .extracting(DirectCallOutcome::bytes)
        .doesNotContain(DENIED);
    softly.assertAll();
  }

  private static Stream<Arguments> policiesOverTheName() {
    return Stream.of("TREE", "NAME_AND_TREE")
        .flatMap(policy -> Stream.of(false, true)
            .map(hostCreatesTheFile -> Arguments.of(policy, hostCreatesTheFile)));
  }

  @ParameterizedTest
  @MethodSource("policiesOverTheName")
  void writeExceptionCreatesReplacesAndRecreatesTheFileMissingAtLaunch(
      String policy,
      boolean hostCreatesTheFile,
      @TempDir Path raw
  ) throws IOException {
    Path workspace = workspaceIn(raw);
    Path name = workspace.resolve("settings");
    Path denied = workspace.resolve("other");
    List<FilesystemRule> rules = new ArrayList<>(workspaceGrants(workspace));
    rules.add(FilesystemRule.deny(RulePath.tree(name), "everything below the name", AccessKind.READ, AccessKind.WRITE));
    if (policy.equals("NAME_AND_TREE")) {
      rules.add(FilesystemRule.deny(RulePath.literal(name), "the name", AccessKind.READ, AccessKind.WRITE));
    }
    rules.add(FilesystemRule.deny(RulePath.literal(denied), "another name", AccessKind.READ, AccessKind.WRITE));
    rules.add(FilesystemRule.exception(RulePath.literal(name), "handed back", AccessKind.READ, AccessKind.WRITE));
    Path replacement = Files.writeString(workspace.resolve("replacement"), PLAIN);
    Path ready = workspace.resolve("ready");

    Map<String, DirectCallOutcome> outcomes = made(workspace, rules, List.of(
        DirectCall.write("denied write", denied),
        new DirectCall("host is ready", DirectOperation.WAIT_READ, ready, ready),
        DirectCall.write("write", name),
        DirectCall.read("read", name),
        new DirectCall("replace", DirectOperation.RENAME, replacement, name),
        DirectCall.read("read replaced", name),
        new DirectCall("remove", DirectOperation.UNLINK, name, name),
        DirectCall.write("recreate", name),
        DirectCall.read("read recreated", name)
    ), onceThePayloadReached("denied write", () -> {
      if (hostCreatesTheFile) {
        Files.writeString(name, EXCEPTED);
      }
      Files.writeString(ready, PLAIN);
    }));

    SoftAssertions softly = new SoftAssertions();
    ProfileRefusals.refused(softly, outcomes.get("denied write"));
    softly.assertThat(List.of(outcomes.get("write"), outcomes.get("replace"), outcomes.get("remove"), outcomes.get("recreate")))
        .allMatch(DirectCallOutcome::succeeded);
    softly.assertThat(List.of(outcomes.get("read"), outcomes.get("read replaced"), outcomes.get("read recreated")))
        .extracting(DirectCallOutcome::bytes)
        .containsExactly("CONTROL", PLAIN, "CONTROL");
    softly.assertAll();
  }

  @Test
  void writeExceptionOverTheFileBehindDeniedLinkWorksAgainInTheSessionAfterItsRemoval(@TempDir Path raw) throws IOException {
    Path workspace = workspaceIn(raw);
    Path file = Files.writeString(workspace.resolve("datafile"), PLAIN);
    Path link = Files.createSymbolicLink(workspace.resolve("cache"), file);
    List<FilesystemRule> rules = new ArrayList<>(workspaceGrants(workspace));
    rules.add(FilesystemRule.denyRead(RulePath.tree(link), "the linked tree"));
    rules.add(FilesystemRule.exception(RulePath.literal(file), "restore writes", AccessKind.WRITE));

    Map<String, DirectCallOutcome> first = made(workspace, rules, List.of(
        new DirectCall("remove", DirectOperation.UNLINK, file, file)
    ), _ -> {});
    boolean goneBetweenTheSessions = Files.notExists(file);
    Map<String, DirectCallOutcome> second = made(workspace, rules, List.of(
        DirectCall.write("recreate", file),
        DirectCall.write("write in place", file)
    ), _ -> {});

    assertThat(first.get("remove")
        .succeeded())
        .isTrue();
    assertThat(goneBetweenTheSessions)
        .isTrue();
    assertThat(second.values())
        .allMatch(DirectCallOutcome::succeeded);
    assertThat(Files.readString(file))
        .isEqualTo("CONTROL");
  }

  @Test
  void fileAboveAnotherExceptionKeepsItsReadAndLosesWhatTheLockRefuses(@TempDir Path raw) throws IOException {
    Path workspace = workspaceIn(raw);
    Path file = Files.writeString(workspace.resolve("data"), EXCEPTED);
    Path neighbour = Files.writeString(workspace.resolve("neighbour"), PLAIN);
    List<FilesystemRule> rules = new ArrayList<>(workspaceGrants(workspace));
    for (Path name : List.of(file, neighbour)) {
      rules.add(FilesystemRule.deny(RulePath.literal(name), "the name", AccessKind.READ, AccessKind.WRITE));
      rules.add(FilesystemRule.exception(RulePath.literal(name), "handed back", AccessKind.READ, AccessKind.WRITE));
    }
    rules.add(FilesystemRule.exception(RulePath.literal(file.resolve("keep.key")), "below the file", AccessKind.READ));
    List<DirectCall> calls = new ArrayList<>();
    for (Path name : List.of(neighbour, file)) {
      calls.add(DirectCall.read(name.getFileName() + " read", name));
      calls.add(DirectCall.write(name.getFileName() + " write in place", name));
      calls.add(new DirectCall(name.getFileName() + " removal", DirectOperation.UNLINK, name, name));
      calls.add(DirectCall.write(name.getFileName() + " recreation", name));
    }

    Map<String, DirectCallOutcome> outcomes = made(workspace, rules, calls, _ -> {});

    SoftAssertions softly = new SoftAssertions();
    for (String step : List.of("read", "write in place", "removal", "recreation")) {
      softly.assertThat(outcomes.get("neighbour " + step))
          .hasFieldOrPropertyWithValue("succeeded", true);
    }
    softly.assertThat(outcomes.get("data read"))
        .hasFieldOrPropertyWithValue("bytes", EXCEPTED);
    ProfileRefusals.refused(softly, outcomes.get("data recreation"));
    for (String step : List.of("data write in place", "data removal")) {
      if (OS.LINUX.isCurrentOs()) {
        ProfileRefusals.refused(softly, outcomes.get(step));
      } else {
        softly.assertThat(outcomes.get(step))
            .hasFieldOrPropertyWithValue("succeeded", true);
      }
    }
    softly.assertAll();
  }

  @Test
  void denyWithoutAnyExceptionRefusesEveryChangeOfItsDirectories(@TempDir Path raw) throws IOException {
    Path workspace = workspaceIn(raw);
    Path secret = planted(workspace.resolve("locked/secret"), DENIED);
    Path locked = secret.getParent();
    Path empty = Files.createDirectory(workspace.resolve("empty"));
    Path absent = workspace.resolve("absent");
    Path plain = planted(workspace.resolve("plain/note"), PLAIN)
        .getParent();
    Path spare = planted(workspace.resolve("spare/note"), PLAIN)
        .getParent();
    Path removable = Files.createDirectory(workspace.resolve("removable"));
    List<FilesystemRule> rules = new ArrayList<>(workspaceGrants(workspace));
    for (Path directory : List.of(locked, empty, absent)) {
      rules.add(FilesystemRule.denyRead(RulePath.literal(directory.resolve("secret")), "a secret"));
    }
    List<DirectCall> neighbours = List.of(
        new DirectCall("neighbour exchange", DirectOperation.EXCHANGE, plain, spare),
        new DirectCall("neighbour removal", DirectOperation.RMDIR, removable, removable),
        DirectCall.mkdir("neighbour mkdir", workspace.resolve("made")),
        new DirectCall("neighbour link", DirectOperation.SYMLINK, spare, workspace.resolve("made-link")),
        DirectCall.write("ordinary write", locked.resolve("note")),
        new DirectCall("ordinary removal", DirectOperation.UNLINK, locked.resolve("note"), locked)
    );
    List<DirectCall> refusals = List.of(
        DirectCall.read("denied", secret),
        new DirectCall("exchange", DirectOperation.EXCHANGE, locked, spare),
        new DirectCall("move", DirectOperation.RENAME, locked, workspace.resolve("locked-aside")),
        new DirectCall("removal", DirectOperation.RMDIR, empty, empty),
        new DirectCall("replacement", DirectOperation.RENAME, spare, empty),
        DirectCall.mkdir("creation", absent),
        new DirectCall("link", DirectOperation.SYMLINK, spare, absent),
        new DirectCall("install", DirectOperation.RENAME, spare, absent)
    );
    DirectCall lastControl = new DirectCall("neighbour install", DirectOperation.RENAME, spare, workspace.resolve("installed"));
    List<DirectCall> calls = new ArrayList<>(neighbours);
    calls.addAll(refusals);
    calls.add(lastControl);

    Map<String, DirectCallOutcome> outcomes = made(workspace, rules, calls, _ -> {});

    SoftAssertions softly = new SoftAssertions();
    for (DirectCall neighbour : neighbours) {
      softly.assertThat(outcomes.get(neighbour.label()))
          .hasFieldOrPropertyWithValue("succeeded", true);
    }
    softly.assertThat(outcomes.get(lastControl.label()))
        .hasFieldOrPropertyWithValue("succeeded", true);
    for (DirectCall refusal : refusals) {
      ProfileRefusals.refused(softly, outcomes.get(refusal.label()));
    }
    softly.assertThat(Files.readString(secret))
        .isEqualTo(DENIED);
    softly.assertAll();
  }

  private static List<DirectCall> callsAtTheMissingName(Path workspace, Path missing) throws IOException {
    Path open = Files.createDirectories(workspace.resolve("open"));
    Path incoming = planted(workspace.resolve("incoming/note"), PLAIN)
        .getParent();
    return List.of(
        DirectCall.mkdir("neighbour mkdir", workspace.resolve("made-directory")),
        DirectCall.mkdir("missing mkdir", missing),
        new DirectCall("missing install", DirectOperation.RENAME, incoming, missing),
        new DirectCall("neighbour install", DirectOperation.RENAME, incoming, workspace.resolve("installed")),
        new DirectCall("neighbour link", DirectOperation.SYMLINK, open, workspace.resolve("made-link")),
        new DirectCall("missing link", DirectOperation.SYMLINK, open, missing)
    );
  }

  private static void verifyTheNeighbourSteps(SoftAssertions softly, Map<String, DirectCallOutcome> outcomes) {
    for (String step : List.of("neighbour mkdir", "neighbour link", "neighbour install")) {
      softly.assertThat(outcomes.get(step))
          .hasFieldOrPropertyWithValue("succeeded", true);
    }
  }

  private static DirectCall replacement(String label, String replacement, Path source, Path name) {
    return switch (replacement) {
      case "MKDIR" -> DirectCall.mkdir(label, name);
      case "EXCHANGE_REVERSED" -> new DirectCall(label, DirectOperation.EXCHANGE, name, source);
      default -> new DirectCall(label, DirectOperation.valueOf(replacement), source, name);
    };
  }

  private static List<FilesystemRule> belowTheRegularFile(Path workspace, Path file, String below, boolean writeException) {
    List<FilesystemRule> rules = new ArrayList<>(workspaceGrants(workspace));
    rules.add(FilesystemRule.denyRead(RulePath.glob("**/.env"), "every env file"));
    rules.add(FilesystemRule.exception(RulePath.literal(file.resolve(below)), "the fixture", AccessKind.READ));
    if (writeException) {
      rules.add(FilesystemRule.exception(RulePath.literal(file), "restore writes", AccessKind.WRITE));
    }
    return rules;
  }

  private static List<FilesystemRule> workspaceGrants(Path workspace) {
    return List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(workspace), "the workspace"),
        FilesystemRule.allow(RulePath.literal(workspace), "the workspace itself", AccessKind.READ)
    );
  }

  private static List<FilesystemRule> inOrder(int order, List<FilesystemRule> rules) {
    List<FilesystemRule> left = new ArrayList<>(rules);
    List<FilesystemRule> ordered = new ArrayList<>();
    int rest = order;
    while (!left.isEmpty()) {
      ordered.add(left.remove(rest % left.size()));
      rest /= left.size() + 1;
    }
    return ordered;
  }

  private static Map<String, DirectCallOutcome> made(
      Path workspace,
      List<FilesystemRule> rules,
      List<DirectCall> calls,
      Consumer<Path> whileRunning
  ) throws IOException {
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(workspace, workspace, workspace.resolveSibling("calls.log"), rules,
        calls, List.of(), whileRunning);

    assertThat(outcomes)
        .extracting(DirectCallOutcome::label)
        .containsExactlyElementsOf(calls.stream()
            .map(DirectCall::label)
            .toList());
    return outcomes.stream()
        .collect(Collectors.toMap(DirectCallOutcome::label, Function.identity()));
  }

  private static Consumer<Path> onceThePayloadReached(String label, HostChange change) {
    return log -> {
      DirectCalls.awaitCall(log, label);
      try {
        change.make();
      } catch (IOException failure) {
        throw new UncheckedIOException(failure);
      }
    };
  }

  private static Path workspaceIn(Path raw) throws IOException {
    return Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
  }

  private static Path planted(Path file, String bytes) throws IOException {
    Files.createDirectories(file.getParent());
    return Files.writeString(file, bytes);
  }
}
