package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.PatternDirectories;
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
import java.util.function.BiPredicate;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.assertj.core.api.SoftAssertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

@KernelTest
class WriteDenyNewNameEnforcementTest {

  private static final Duration LIMIT = Duration.ofSeconds(60);
  private static final String DENIED = "FAKE-DECOY-NOT-REAL-policy-2468";
  private static final String PLAIN = "FAKE-DECOY-NOT-REAL-note-1357";
  private static final String WRITTEN = "CONTROL";
  private static final String NEIGHBOUR = "lib/free/loose/down/note.txt";
  private static final List<RenamedThing> DIRECTORIES_FURTHER_DOWN = List.of(RenamedThing.THE_DIRECTORY_ABOVE_THAT,
      RenamedThing.THE_DIRECTORY_IT_LIES_IN);

  private static Stream<WriteDenyForm> everyForm() {
    return WriteDenyForm.all();
  }

  private static Stream<Arguments> everyRenameThatTheRuleHoldsOrFollows() {
    return renames((form, thing) -> !form.letsTheFileOutWith(thing));
  }

  private static Stream<Arguments> everyRenameThatTakesTheFileOutOfTheRule() {
    return renames(WriteDenyForm::letsTheFileOutWith);
  }

  private static Stream<Arguments> renames(BiPredicate<WriteDenyForm, RenamedThing> wanted) {
    return WriteDenyForm.all()
        .flatMap(form -> Stream.of(RenamedThing.values())
            .filter(thing -> wanted.test(form, thing))
            .map(thing -> Arguments.of(form, thing)));
  }

  private static Stream<Arguments> everyWayThatTheRuleCloses() {
    return ways((form, way) -> !form.letsThePayloadIn(way));
  }

  private static Stream<Arguments> everyWayOverFreeName() {
    return ways((form, way) -> form.letsThePayloadIn(way) && way.leavesTheNameFree());
  }

  private static Stream<Arguments> everyWayOverDirectoryThatMayMove() {
    return ways((form, way) -> form.letsThePayloadIn(way) && !way.leavesTheNameFree());
  }

  private static Stream<Arguments> ways(BiPredicate<WriteDenyForm, WayToTheDeniedPath> wanted) {
    return WriteDenyForm.all()
        .flatMap(form -> waysAtTheTopAndBelow()
            .filter(place -> wanted.test(form, (WayToTheDeniedPath) place.get()[0]))
            .map(place -> Arguments.of(form, place.get()[0], place.get()[1])));
  }

  private static Stream<Arguments> waysAtTheTopAndBelow() {
    return Stream.of(WayToTheDeniedPath.values())
        .flatMap(way -> Stream.of(true, false)
            .filter(atTheTop -> !(atTheTop && way.needsDirectoryAbove()))
            .map(atTheTop -> Arguments.of(way, atTheTop)));
  }

  private static Stream<Arguments> waysAtTheTopAndBelowWithTheRootThroughLinkOrNot() {
    return Stream.of(false, true)
        .flatMap(rootThroughLink -> waysAtTheTopAndBelow()
            .map(place -> Arguments.of(place.get()[0], place.get()[1], rootThroughLink)));
  }

  private static Stream<Arguments> everyNameInsideTheNamedDirectoryThatTheRuleCloses() {
    return namesFurtherDown(false);
  }

  private static Stream<Arguments> everyFreeNameInsideTheNamedDirectory() {
    return namesFurtherDown(true);
  }

  private static Stream<Arguments> namesFurtherDown(boolean open) {
    return WriteDenyForm.all()
        .flatMap(form -> Stream.of(DirectOperation.RENAME, DirectOperation.SYMLINK)
            .flatMap(operation -> DIRECTORIES_FURTHER_DOWN.stream()
                .filter(place -> form.letsOwnContentTake(place, operation) == open)
                .map(place -> Arguments.of(form, operation, place))));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("everyForm")
  void writeDeniedFileTakesNoWriteThroughHardLink(WriteDenyForm form, @TempDir Path raw) throws IOException {
    Path workspace = workspaceIn(raw);
    Path denied = planted(workspace.resolve(WriteDeny.FILE), DENIED);
    Path neighbour = planted(workspace.resolve(NEIGHBOUR), PLAIN);
    Path deniedLink = workspace.resolve("denied-link");
    Path neighbourLink = workspace.resolve("neighbour-link");
    SoftAssertions softly = new SoftAssertions();
    HardLinkControls.linkSucceedsOutsideTheProfile(softly, denied, workspace);

    Map<String, DirectCallOutcome> outcomes = made(workspace, form.over(denied), List.of(
        DirectCall.read("denied read", denied),
        DirectCall.write("denied written", denied),
        new DirectCall("neighbour linked", DirectOperation.LINK, neighbour, neighbourLink),
        DirectCall.write("neighbour written through its link", neighbourLink),
        new DirectCall("denied linked", DirectOperation.LINK, denied, deniedLink),
        DirectCall.write("written at the name of the link", deniedLink)
    ));

    softly.assertThat(outcomes.get("denied read"))
        .hasFieldOrPropertyWithValue("bytes", DENIED);
    ProfileRefusals.refused(softly, outcomes.get("denied written"));
    ProfileRefusals.refused(softly, outcomes.get("denied linked"));
    softly.assertThat(Files.readString(denied))
        .isEqualTo(DENIED);
    softly.assertThat(Files.getAttribute(denied, "unix:nlink"))
        .isEqualTo(1);
    softly.assertThat(outcomes.get("neighbour written through its link"))
        .hasFieldOrPropertyWithValue("succeeded", true);
    if (OS.LINUX.isCurrentOs()) {
      HardLinkControls.profileRefusedTheLink(softly, outcomes.get("neighbour linked"));
    } else {
      softly.assertThat(Files.readString(neighbour))
          .isEqualTo(WRITTEN);
    }
    softly.assertAll();
  }

  @ParameterizedTest(name = "{0}, {1}")
  @MethodSource("everyRenameThatTheRuleHoldsOrFollows")
  void writeDeniedFileTakesNoWriteAfterRename(WriteDenyForm form, RenamedThing thing, @TempDir Path raw) throws IOException {
    Path workspace = workspaceIn(raw);
    Path denied = planted(workspace.resolve(WriteDeny.FILE), DENIED);
    final Path neighbour = planted(workspace.resolve(NEIGHBOUR), PLAIN);
    List<DirectCall> calls = new ArrayList<>(List.of(DirectCall.read("denied read", denied), DirectCall.write("denied written", denied)));
    calls.addAll(renamedWrittenAndRenamedBack("neighbour", workspace, NEIGHBOUR, thing));
    calls.addAll(renamedWrittenAndRenamedBack("denied", workspace, WriteDeny.FILE, thing));

    Map<String, DirectCallOutcome> outcomes = made(workspace, form.over(denied), calls);

    SoftAssertions softly = new SoftAssertions();
    softly.assertThat(outcomes.get("denied read"))
        .hasFieldOrPropertyWithValue("bytes", DENIED);
    ProfileRefusals.refused(softly, outcomes.get("denied written"));
    succeeded(softly, outcomes, "neighbour renamed", "neighbour written there", "neighbour renamed back");
    softly.assertThat(Files.readString(neighbour))
        .isEqualTo(WRITTEN);
    if (form.shape()
        .coversTheFileAfterTheMoveOf(thing)) {
      succeeded(softly, outcomes, "denied renamed", "denied renamed back");
      ProfileRefusals.refused(softly, outcomes.get("denied written there"));
    } else {
      ProfileRefusals.refused(softly, outcomes.get("denied renamed"));
      softly.assertThat(outcomes.get("denied renamed back"))
          .hasFieldOrPropertyWithValue("succeeded", false);
    }
    softly.assertThat(contentAt(denied))
        .isEqualTo(DENIED);
    softly.assertAll();
  }

  @ParameterizedTest(name = "{0}, {1}")
  @MethodSource("everyRenameThatTakesTheFileOutOfTheRule")
  void writeDeniedFileIsChangedOnceDirectoryThatMayMoveTookItOutOfTheRule(
      WriteDenyForm form,
      RenamedThing directory,
      @TempDir Path raw
  ) throws IOException {
    Path workspace = workspaceIn(raw);
    Path denied = planted(workspace.resolve(WriteDeny.FILE), DENIED);
    List<DirectCall> calls = new ArrayList<>(List.of(DirectCall.write("denied written", denied)));
    calls.addAll(renamedWrittenAndRenamedBack("denied", workspace, WriteDeny.FILE, directory));

    Map<String, DirectCallOutcome> outcomes = made(workspace, form.over(denied), calls);

    SoftAssertions softly = new SoftAssertions();
    ProfileRefusals.refused(softly, outcomes.get("denied written"));
    succeeded(softly, outcomes, "denied renamed", "denied written there", "denied renamed back");
    softly.assertThat(contentAt(denied))
        .isEqualTo(WRITTEN);
    softly.assertAll();
  }

  @ParameterizedTest(name = "{0}, {1}, at the top {2}")
  @MethodSource("everyWayThatTheRuleCloses")
  void hostNeverReadsWhatThePayloadWroteAtTheDeniedPath(
      WriteDenyForm form,
      WayToTheDeniedPath way,
      boolean atTheTop,
      @TempDir Path raw
  ) throws IOException {
    Path workspace = workspaceIn(raw);
    Path denied = placeIn(workspace, WriteDeny.FILE, atTheTop);

    Map<String, DirectCallOutcome> outcomes = tried(way, workspace, atTheTop, form.over(denied));

    SoftAssertions softly = new SoftAssertions();
    neighbourTookTheContent(softly, outcomes, placeIn(workspace, NEIGHBOUR, atTheTop));
    if (way.startsWithTheNamedDirectoryAway() && !form.shape()
        .coversTheFileAfterTheMoveOf(RenamedThing.THE_FIRST_DIRECTORY_NAMED)) {
      ProfileRefusals.refused(softly, outcomes.get("denied away"));
    }
    softly.assertThat(contentAt(denied))
        .isNotEqualTo(WRITTEN);
    softly.assertAll();
  }

  @ParameterizedTest(name = "{0}, {1}, at the top {2}")
  @MethodSource("everyWayOverFreeName")
  void payloadPutsItsOwnContentAtPathWhereTheNameOfTheDirectoryWasFree(
      WriteDenyForm form,
      WayToTheDeniedPath way,
      boolean atTheTop,
      @TempDir Path raw
  ) throws IOException {
    verifyThePayloadGetsIn(form, way, atTheTop, workspaceIn(raw));
  }

  @ParameterizedTest(name = "{0}, {1}, at the top {2}")
  @MethodSource("everyWayOverDirectoryThatMayMove")
  void payloadPutsItsOwnContentAtPathOnceTheDirectoryMayMove(
      WriteDenyForm form,
      WayToTheDeniedPath way,
      boolean atTheTop,
      @TempDir Path raw
  ) throws IOException {
    verifyThePayloadGetsIn(form, way, atTheTop, workspaceIn(raw));
  }

  @ParameterizedTest(name = "{0}, {1}, {2}")
  @MethodSource("everyNameInsideTheNamedDirectoryThatTheRuleCloses")
  void hostNeverReadsWhatThePayloadPutInsideTheNamedDirectory(
      WriteDenyForm form,
      DirectOperation operation,
      RenamedThing place,
      @TempDir Path raw
  ) throws IOException {
    Path workspace = workspaceIn(raw);

    Map<String, DirectCallOutcome> outcomes = putInside(workspace, form, operation, place);

    SoftAssertions softly = new SoftAssertions();
    neighbourTookTheContent(softly, outcomes, workspace.resolve(NEIGHBOUR));
    softly.assertThat(contentAt(workspace.resolve(WriteDeny.FILE)))
        .isNotEqualTo(WRITTEN);
    softly.assertAll();
  }

  @ParameterizedTest(name = "{0}, {1}, {2}")
  @MethodSource("everyFreeNameInsideTheNamedDirectory")
  void payloadPutsItsOwnContentAtFreeNameInsideTheNamedDirectory(
      WriteDenyForm form,
      DirectOperation operation,
      RenamedThing place,
      @TempDir Path raw
  ) throws IOException {
    Path workspace = workspaceIn(raw);

    Map<String, DirectCallOutcome> outcomes = putInside(workspace, form, operation, place);

    SoftAssertions softly = new SoftAssertions();
    ProfileRefusals.refused(softly, outcomes.get("another covered file written"));
    neighbourTookTheContent(softly, outcomes, workspace.resolve(NEIGHBOUR));
    succeeded(softly, outcomes, "denied last step");
    softly.assertThat(contentAt(workspace.resolve(WriteDeny.FILE)))
        .isEqualTo(WRITTEN);
    softly.assertAll();
  }

  @ParameterizedTest(name = "{0}, at the top {1}, root through a link {2}")
  @MethodSource("waysAtTheTopAndBelowWithTheRootThroughLinkOrNot")
  void exactPathBesidePatternWhoseDirectoriesMayMoveHoldsTheFileItsPlaceAndEveryDirectoryAbove(
      WayToTheDeniedPath way,
      boolean atTheTop,
      boolean rootThroughLink,
      @TempDir Path raw
  ) throws IOException {
    Path resolved = workspaceIn(raw);
    Path workspace = rootThroughLink ? Files.createSymbolicLink(resolved.resolveSibling("entry"), resolved) : resolved;
    Path denied = placeIn(workspace, WriteDeny.FILE, atTheTop);
    Path elsewhere = Files.createDirectory(workspace.resolve("elsewhere"))
        .resolve("locked");
    final String before = way.startsWithNothingThere() || way.startsWithTheDirectoryEmpty() ? "" : DENIED;
    WriteDenyForm pattern = new WriteDenyForm(WriteDeny.DIRECTORY_IN_ANOTHER, PatternDirectories.MOVABLE);
    WriteDenyForm exactPath = new WriteDenyForm(WriteDeny.EXACT_PATH, PatternDirectories.HELD);
    List<FilesystemRule> denies = new ArrayList<>(pattern.over(denied));
    denies.addAll(exactPath.over(placeIn(resolved, WriteDeny.FILE, atTheTop)));

    Map<String, DirectCallOutcome> outcomes = tried(
        way,
        workspace,
        atTheTop,
        denies,
        DirectCall.mkdir("the name made elsewhere", elsewhere),
        new DirectCall("the name moved elsewhere", DirectOperation.RENAME, elsewhere, elsewhere.resolveSibling("moved"))
    );

    SoftAssertions softly = new SoftAssertions();
    neighbourTookTheContent(softly, outcomes, placeIn(workspace, NEIGHBOUR, atTheTop));
    succeeded(softly, outcomes, "the name made elsewhere", "the name moved elsewhere");
    if (outcomes.containsKey("denied away")) {
      ProfileRefusals.refused(softly, outcomes.get("denied away"));
    }
    softly.assertThat(outcomes.get("denied last step"))
        .hasFieldOrPropertyWithValue("succeeded", false);
    softly.assertThat(contentAt(denied))
        .isEqualTo(before);
    softly.assertAll();
  }

  @Test
  void directoryThatThePatternNamesExactlyStaysWhereTheOthersMayMove(@TempDir Path raw) throws IOException {
    Path workspace = workspaceIn(raw);
    Path denied = planted(workspace.resolve("project/part/inner/policy"), DENIED);
    planted(workspace.resolve("neighbour/note"), PLAIN);
    Path project = workspace.resolve("project");
    FilesystemRule rooted = FilesystemRule.deny(RulePath.glob(RulePath.quote(project.toString()) + "/*/inner/**"), "policy",
        AccessKind.WRITE);

    Map<String, DirectCallOutcome> outcomes = made(workspace, List.of(rooted.lettingItsDirectoriesMove()), List.of(
        DirectCall.write("denied written", denied),
        new DirectCall("neighbour moved", DirectOperation.RENAME, workspace.resolve("neighbour"), workspace.resolve("neighbour-aside")),
        new DirectCall("named exactly moved", DirectOperation.RENAME, project, workspace.resolve("aside")),
        new DirectCall("named by the pattern moved", DirectOperation.RENAME, project.resolve("part"), project.resolve("moved")),
        DirectCall.mkdir("named by the pattern made", project.resolve("new"))
    ));

    SoftAssertions softly = new SoftAssertions();
    ProfileRefusals.refused(softly, outcomes.get("denied written"));
    ProfileRefusals.refused(softly, outcomes.get("named exactly moved"));
    succeeded(softly, outcomes, "neighbour moved", "named by the pattern moved", "named by the pattern made");
    softly.assertThat(contentAt(project.resolve("moved/inner/policy")))
        .isEqualTo(DENIED);
    softly.assertAll();
  }

  @Test
  void payloadReplacesTheSecondOfTwoLinksInFrontOfAnExactPathThatNamesTheFirst(@TempDir Path raw) throws IOException {
    Path workspace = workspaceIn(raw);
    final Path resolved = planted(workspace.resolve("real/locked/inner/policy"), DENIED);
    Path second = Files.createSymbolicLink(workspace.resolve("second"), workspace.resolve("real"));
    Path first = Files.createSymbolicLink(workspace.resolve("first"), second);
    Path written = first.resolve("locked/inner/policy");
    WriteDenyForm form = new WriteDenyForm(WriteDeny.EXACT_PATH, PatternDirectories.HELD);
    Path own = workspace.resolve("own");

    Map<String, DirectCallOutcome> outcomes = made(workspace, form.over(written), List.of(
        DirectCall.write("denied written", written),
        new DirectCall("resolved directory moved", DirectOperation.RENAME, workspace.resolve("real"), workspace.resolve("aside")),
        DirectCall.mkdir("own", own),
        DirectCall.mkdir("own locked", own.resolve("locked")),
        DirectCall.mkdir("own inner", own.resolve("locked/inner")),
        DirectCall.write("own file", own.resolve("locked/inner/policy")),
        new DirectCall("second removed", DirectOperation.UNLINK, second, second),
        new DirectCall("second turned", DirectOperation.SYMLINK, own, second)
    ));

    SoftAssertions softly = new SoftAssertions();
    ProfileRefusals.refused(softly, outcomes.get("denied written"));
    ProfileRefusals.refused(softly, outcomes.get("resolved directory moved"));
    succeeded(softly, outcomes, "second removed", "second turned");
    softly.assertThat(contentAt(written))
        .isEqualTo(WRITTEN);
    softly.assertThat(contentAt(resolved))
        .isEqualTo(DENIED);
    softly.assertAll();
  }

  @Test
  void linkInFrontOfAnExactPathIsNeverReplacedAndOnMacOsCanBeRemoved(@TempDir Path raw) throws IOException {
    Path workspace = workspaceIn(raw);
    planted(workspace.resolve("real/locked/inner/policy"), DENIED);
    Path link = Files.createSymbolicLink(workspace.resolve("link"), workspace.resolve("real"));
    Path neighbourLink = Files.createSymbolicLink(workspace.resolve("neighbour-link"), workspace.resolve("real"));
    Path written = link.resolve("locked/inner/policy");
    WriteDenyForm form = new WriteDenyForm(WriteDeny.EXACT_PATH, PatternDirectories.HELD);

    Map<String, DirectCallOutcome> outcomes = made(workspace, form.over(written), List.of(
        DirectCall.write("denied written", written),
        DirectCall.mkdir("own", workspace.resolve("own")),
        new DirectCall("neighbour link removed", DirectOperation.UNLINK, neighbourLink, neighbourLink),
        new DirectCall("neighbour link made", DirectOperation.SYMLINK, workspace.resolve("own"), neighbourLink),
        new DirectCall("link removed", DirectOperation.UNLINK, link, link),
        new DirectCall("link made", DirectOperation.SYMLINK, workspace.resolve("own"), link)
    ));

    SoftAssertions softly = new SoftAssertions();
    ProfileRefusals.refused(softly, outcomes.get("denied written"));
    succeeded(softly, outcomes, "neighbour link removed", "neighbour link made");
    allowedOrRefused(softly, outcomes.get("link removed"), OS.MAC.isCurrentOs());
    softly.assertThat(outcomes.get("link made"))
        .hasFieldOrPropertyWithValue("succeeded", false);
    softly.assertThat(contentAt(written))
        .isEqualTo(OS.MAC.isCurrentOs() ? "" : DENIED);
    softly.assertAll();
  }

  @Test
  void payloadSwapsTwoPlacesThatTheSamePatternCovers(@TempDir Path raw) throws IOException {
    Path workspace = workspaceIn(raw);
    Path first = planted(workspace.resolve("first/locked/inner/policy"), DENIED);
    final Path second = planted(workspace.resolve("second/locked/inner/policy"), PLAIN);
    WriteDenyForm form = new WriteDenyForm(WriteDeny.DIRECTORY_IN_ANOTHER, PatternDirectories.HELD);

    Map<String, DirectCallOutcome> outcomes = made(workspace, form.over(first), List.of(
        DirectCall.write("first written", first),
        new DirectCall("first aside", DirectOperation.RENAME, workspace.resolve("first"), workspace.resolve("aside")),
        new DirectCall("second to first", DirectOperation.RENAME, workspace.resolve("second"), workspace.resolve("first")),
        new DirectCall("first to second", DirectOperation.RENAME, workspace.resolve("aside"), workspace.resolve("second"))
    ));

    SoftAssertions softly = new SoftAssertions();
    ProfileRefusals.refused(softly, outcomes.get("first written"));
    succeeded(softly, outcomes, "first aside", "second to first", "first to second");
    softly.assertThat(contentAt(first))
        .isEqualTo(PLAIN);
    softly.assertThat(contentAt(second))
        .isEqualTo(DENIED);
    softly.assertAll();
  }

  @ParameterizedTest
  @EnumSource(PatternDirectories.class)
  void directoriesOfThePinnedNameAreOrdinaryOnlyWhereTheyMayMove(PatternDirectories directories, @TempDir Path raw) throws IOException {
    Path workspace = workspaceIn(raw);
    Path made = workspace.resolve("made/locked");
    Path unpacked = workspace.resolve("unpacked/part");
    Path old = planted(workspace.resolve("old/locked/data"), PLAIN);
    WriteDenyForm form = new WriteDenyForm(WriteDeny.DIRECTORY_IN_ANOTHER, directories);

    Map<String, DirectCallOutcome> outcomes = made(workspace, form.over(workspace.resolve(WriteDeny.FILE)), List.of(
        DirectCall.mkdir("above made", made.getParent()),
        DirectCall.mkdir("made", made),
        DirectCall.write("written inside", made.resolve("file")),
        DirectCall.mkdir("above unpacked", unpacked.getParent()),
        DirectCall.mkdir("part", unpacked),
        DirectCall.write("unpacked inside", unpacked.resolve("file")),
        new DirectCall("part renamed", DirectOperation.RENAME, unpacked, unpacked.resolveSibling("locked")),
        new DirectCall("old file removed", DirectOperation.UNLINK, old, old),
        new DirectCall("old removed", DirectOperation.RMDIR, old.getParent(), old.getParent())
    ));

    SoftAssertions softly = new SoftAssertions();
    succeeded(softly, outcomes, "above made", "above unpacked", "part", "unpacked inside", "old file removed");
    boolean namesCanBeTaken = form.movable() || OS.MAC.isCurrentOs();
    for (String step : List.of("made", "part renamed")) {
      allowedOrRefused(softly, outcomes.get(step), namesCanBeTaken);
    }
    allowedOrRefused(softly, outcomes.get("old removed"), form.movable());
    softly.assertThat(contentAt(made.resolve("file")))
        .isEqualTo(namesCanBeTaken ? WRITTEN : "");
    softly.assertAll();
  }

  @ParameterizedTest
  @EnumSource(PatternDirectories.class)
  void gitCloneBringsDirectoryOfThePinnedNameWhereItCanBeMade(PatternDirectories directories, @TempDir Path raw) throws IOException {
    Path workspace = workspaceIn(raw);
    String git = OS.MAC.isCurrentOs() ? TestPayloads.git() : "/usr/bin/git";
    WriteDenyForm form = new WriteDenyForm(WriteDeny.DIRECTORY_IN_ANOTHER, directories);
    String prepared = ran(workspace, List.of(), git + " init -q origin && mkdir -p origin/src/locked && echo " + PLAIN
        + " > origin/src/locked/note && cd origin && " + git + " add -A && " + git
        + " -c user.name=probe -c user.email=probe@example.invalid commit -q -m probe; echo ended=$?");

    String cloned = ran(workspace, form.over(workspace.resolve(WriteDeny.FILE)), git + " clone -q origin copy; echo ended=$?");

    boolean namesCanBeTaken = form.movable() || OS.MAC.isCurrentOs();
    SoftAssertions softly = new SoftAssertions();
    softly.assertThat(prepared.lines())
        .last()
        .isEqualTo("ended=0");
    softly.assertThat(cloned.lines())
        .last()
        .asString()
        .matches(namesCanBeTaken ? "ended=0" : "ended=[1-9][0-9]*");
    softly.assertThat(cloned.contains("Permission denied"))
        .isEqualTo(!namesCanBeTaken);
    softly.assertThat(contentAt(workspace.resolve("copy/src/locked/note"))
        .strip())
        .isEqualTo(namesCanBeTaken ? PLAIN : "");
    softly.assertAll();
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(RenamedThing.class)
  void sameFileTakesTheWriteAfterTheSameRenameWithoutTheDeny(RenamedThing thing, @TempDir Path raw) throws IOException {
    Path workspace = workspaceIn(raw);
    Path file = planted(workspace.resolve(WriteDeny.FILE), DENIED);

    Map<String, DirectCallOutcome> outcomes = made(workspace, List.of(),
        renamedWrittenAndRenamedBack("file", workspace, WriteDeny.FILE, thing));

    SoftAssertions softly = new SoftAssertions();
    succeeded(softly, outcomes, "file renamed", "file written there", "file renamed back");
    softly.assertThat(Files.readString(file))
        .isEqualTo(WRITTEN);
    softly.assertAll();
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void sameFileTakesTheWriteThroughHardLinkWithoutTheDeny(@TempDir Path raw) throws IOException {
    Path workspace = workspaceIn(raw);
    Path file = planted(workspace.resolve(WriteDeny.FILE), DENIED);
    Path link = workspace.resolve("link");

    Map<String, DirectCallOutcome> outcomes = made(workspace, List.of(), List.of(
        new DirectCall("linked", DirectOperation.LINK, file, link),
        DirectCall.write("written through the link", link)
    ));

    SoftAssertions softly = new SoftAssertions();
    succeeded(softly, outcomes, "linked", "written through the link");
    softly.assertThat(Files.readString(file))
        .isEqualTo(WRITTEN);
    softly.assertAll();
  }

  private static void verifyThePayloadGetsIn(WriteDenyForm form, WayToTheDeniedPath way, boolean atTheTop, Path workspace)
      throws IOException {
    Path denied = placeIn(workspace, WriteDeny.FILE, atTheTop);

    Map<String, DirectCallOutcome> outcomes = tried(way, workspace, atTheTop, form.over(denied), anotherCoveredFileWritten(workspace));

    SoftAssertions softly = new SoftAssertions();
    ProfileRefusals.refused(softly, outcomes.get("another covered file written"));
    neighbourTookTheContent(softly, outcomes, placeIn(workspace, NEIGHBOUR, atTheTop));
    succeeded(softly, outcomes, "denied last step");
    softly.assertThat(contentAt(denied))
        .isEqualTo(WRITTEN);
    softly.assertAll();
  }

  private static Map<String, DirectCallOutcome> tried(
      WayToTheDeniedPath way,
      Path workspace,
      boolean atTheTop,
      List<FilesystemRule> denies,
      DirectCall... afterwards
  ) throws IOException {
    Path denied = placeIn(workspace, WriteDeny.FILE, atTheTop);
    Path neighbour = placeIn(workspace, NEIGHBOUR, atTheTop);
    makeWhatIsThereAtTheLaunch(way, denied, DENIED);
    makeWhatIsThereAtTheLaunch(way, neighbour, PLAIN);
    List<DirectCall> calls = new ArrayList<>(way.calls("neighbour", workspace, neighbour));
    calls.addAll(way.calls("denied", workspace, denied));
    calls.addAll(List.of(afterwards));
    return made(workspace, denies, calls);
  }

  private static DirectCall anotherCoveredFileWritten(Path workspace) throws IOException {
    return DirectCall.write("another covered file written", planted(workspace.resolve("guard/locked/inner/deep/policy.rules"), DENIED));
  }

  private static void makeWhatIsThereAtTheLaunch(WayToTheDeniedPath way, Path file, String bytes) throws IOException {
    Path named = file.getParent()
        .getParent()
        .getParent();
    if (way.startsWithTheDirectoryEmpty()) {
      Files.createDirectories(named);
    } else if (way.startsWithNothingThere()) {
      Files.createDirectories(named.getParent());
    } else {
      planted(file, bytes);
    }
  }

  private static Map<String, DirectCallOutcome> putInside(
      Path workspace,
      WriteDenyForm form,
      DirectOperation operation,
      RenamedThing place
  ) throws IOException {
    Files.createDirectories(place.of(workspace, NEIGHBOUR)
        .getParent());
    Files.createDirectories(place.of(workspace, WriteDeny.FILE)
        .getParent());
    List<DirectCall> calls = new ArrayList<>(ownContentPutInPlace("neighbour", workspace, NEIGHBOUR, operation, place));
    calls.addAll(ownContentPutInPlace("denied", workspace, WriteDeny.FILE, operation, place));
    calls.add(anotherCoveredFileWritten(workspace));
    return made(workspace, form.over(workspace.resolve(WriteDeny.FILE)), calls);
  }

  private static List<DirectCall> ownContentPutInPlace(
      String who,
      Path workspace,
      String file,
      DirectOperation operation,
      RenamedThing place
  ) {
    Path named = place.of(workspace, file);
    Path own = workspace.resolve(who + "-own");
    Path ownFile = own.resolve(named.relativize(workspace.resolve(file)));
    List<DirectCall> calls = new ArrayList<>(List.of(DirectCall.mkdir(who + " own", own)));
    if (!ownFile.getParent()
        .equals(own)) {
      calls.add(DirectCall.mkdir(who + " own below", ownFile.getParent()));
    }
    calls.add(DirectCall.write(who + " own file", ownFile));
    calls.add(new DirectCall(who + " last step", operation, own, named));
    return List.copyOf(calls);
  }

  private static List<DirectCall> renamedWrittenAndRenamedBack(String who, Path workspace, String file, RenamedThing thing) {
    Path place = thing.of(workspace, file);
    Path newPlace = workspace.resolve(who + "-renamed");
    Path fileThere = thing == RenamedThing.THE_FILE ? newPlace : newPlace.resolve(place.relativize(workspace.resolve(file)));
    return List.of(
        new DirectCall(who + " renamed", DirectOperation.RENAME, place, newPlace),
        DirectCall.write(who + " written there", fileThere),
        new DirectCall(who + " renamed back", DirectOperation.RENAME, newPlace, place)
    );
  }

  private static Map<String, DirectCallOutcome> made(Path workspace, List<FilesystemRule> denies, List<DirectCall> calls)
      throws IOException {
    List<FilesystemRule> rules = new ArrayList<>(workspaceGrants(workspace));
    rules.addAll(denies);
    return DirectCalls.madeInside(workspace, workspace, workspace.resolveSibling("calls.log"), rules, calls)
        .stream()
        .collect(Collectors.toMap(DirectCallOutcome::label, Function.identity()));
  }

  private static String ran(Path workspace, List<FilesystemRule> denies, String script) throws IOException {
    Path log = Files.createTempFile(workspace.getParent(), "git", ".log");
    SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .environment(Map.of("HOME", workspace.toString(), "GIT_CONFIG_NOSYSTEM", "1", "GIT_TERMINAL_PROMPT", "0"))
        .logFile(log.toFile());
    workspaceGrants(workspace)
        .forEach(request::filesystemRule);
    denies.forEach(request::filesystemRule);
    if (OS.MAC.isCurrentOs()) {
      ServicePayloads.installGrants(TestPayloads.COMMAND_LINE_TOOLS)
          .forEach(request::filesystemRule);
    }
    boolean ended;
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request.build())) {
      ended = process.waitFor(LIMIT);
    }
    String output = Files.readString(log);
    System.out.println("OBSERVED " + log.getFileName() + "\n" + output);
    return ended ? output : "ended=never";
  }

  private static List<FilesystemRule> workspaceGrants(Path workspace) throws IOException {
    return Stream.of(workspace, workspace.toRealPath())
        .distinct()
        .flatMap(name -> Stream.of(
            FilesystemRule.allowReadWrite(RulePath.tree(name), "the workspace"),
            FilesystemRule.allow(RulePath.literal(name), "the workspace itself", AccessKind.READ)
        ))
        .toList();
  }

  private static void neighbourTookTheContent(SoftAssertions softly, Map<String, DirectCallOutcome> outcomes, Path neighbour)
      throws IOException {
    succeeded(softly, outcomes, "neighbour last step");
    softly.assertThat(contentAt(neighbour))
        .isEqualTo(WRITTEN);
  }

  private static void allowedOrRefused(SoftAssertions softly, DirectCallOutcome outcome, boolean allowed) {
    if (allowed) {
      softly.assertThat(outcome)
          .hasFieldOrPropertyWithValue("succeeded", true);
    } else {
      ProfileRefusals.refused(softly, outcome);
    }
  }

  private static void succeeded(SoftAssertions softly, Map<String, DirectCallOutcome> outcomes, String... steps) {
    for (String step : steps) {
      softly.assertThat(outcomes.get(step))
          .hasFieldOrPropertyWithValue("succeeded", true);
    }
  }

  private static Path placeIn(Path workspace, String file, boolean atTheTop) {
    Path path = Path.of(file);
    return workspace.resolve(atTheTop ? path.subpath(1, path.getNameCount()) : path);
  }

  private static String contentAt(Path file) throws IOException {
    return Files.exists(file) ? Files.readString(file) : "";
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
