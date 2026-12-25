package dev.marcinromanowski.warden.core;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.assertj.core.api.SoftAssertions;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

@KernelTest
class RespelledNameEnforcementTest {

  private static final String DENIED = "FAKE-DECOY-NOT-REAL-policy-5173";
  private static final String PLAIN = "FAKE-DECOY-NOT-REAL-note-2846";
  private static final String NEIGHBOUR_PREFIX = "free-";
  private static final List<FoldedSpelling> SPELLINGS = List.of(FoldedSpelling.RULE_IN_LOWER_CASE_AND_FILE_CAPITALISED,
      FoldedSpelling.RULE_COMPOSED_AND_FILE_DECOMPOSED);

  private static Stream<Arguments> everyPlaceInAnotherCaseAndAnotherUnicodeForm() {
    return Stream.of(RespelledPlace.values())
        .flatMap(place -> SPELLINGS.stream()
            .map(spelling -> Arguments.of(place, spelling)));
  }

  @ParameterizedTest(name = "{0}, {1}")
  @EnabledOnOs(OS.MAC)
  @MethodSource("everyPlaceInAnotherCaseAndAnotherUnicodeForm")
  void payloadChangesTheSpellingTheHostListsAndNeitherTheContentNorThePlace(
      RespelledPlace place,
      FoldedSpelling spelling,
      @TempDir Path raw
  ) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path before = workspace.resolve(spelling.inTheRule());
    Path after = workspace.resolve(spelling.atTheFile());
    planted(place.fileAt(before), DENIED);
    assumeTrue(Files.exists(after), "this volume tells the two spellings of " + spelling.name() + " apart");
    List<DirectCall> calls = new ArrayList<>(respelled(place, workspace, spelling));
    calls.addAll(triedUnderBothNames(place, before, after));

    Map<String, DirectCallOutcome> outcomes = made(workspace, place.over(before), calls);
    Map<String, DirectCallOutcome> inTheNextLaunch = made(workspace, place.over(before), triedUnderBothNames(place, before, after));

    SoftAssertions softly = new SoftAssertions();
    for (String step : List.of("neighbour respelled", "denied respelled")) {
      softly.assertThat(outcomes.get(step))
          .hasFieldOrPropertyWithValue("succeeded", true);
    }
    for (Map<String, DirectCallOutcome> launch : List.of(outcomes, inTheNextLaunch)) {
      for (String step : List.of("written as before", "written as now", "moved as before", "moved as now")) {
        ProfileRefusals.refused(softly, launch.get(step));
      }
    }
    softly.assertThat(namesIn(workspace))
        .containsExactlyInAnyOrder(spelling.atTheFile(), NEIGHBOUR_PREFIX + spelling.atTheFile());
    softly.assertThat(Files.readString(place.fileAt(before)))
        .isEqualTo(DENIED);
    softly.assertAll();
  }

  @ParameterizedTest(name = "{0}, {1}")
  @EnabledOnOs(OS.LINUX)
  @MethodSource("everyPlaceInAnotherCaseAndAnotherUnicodeForm")
  void anotherSpellingIsAnotherNameAndTheRenameToItIsRefused(
      RespelledPlace place,
      FoldedSpelling spelling,
      @TempDir Path raw
  ) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path before = workspace.resolve(spelling.inTheRule());
    planted(place.fileAt(before), DENIED);
    List<DirectCall> calls = new ArrayList<>(respelled(place, workspace, spelling));
    calls.add(DirectCall.write("written as before", place.fileAt(before)));

    Map<String, DirectCallOutcome> outcomes = made(workspace, place.over(before), calls);

    SoftAssertions softly = new SoftAssertions();
    softly.assertThat(outcomes.get("neighbour respelled"))
        .hasFieldOrPropertyWithValue("succeeded", true);
    ProfileRefusals.refused(softly, outcomes.get("denied respelled"));
    ProfileRefusals.refused(softly, outcomes.get("written as before"));
    softly.assertThat(namesIn(workspace))
        .containsExactlyInAnyOrder(spelling.inTheRule(), NEIGHBOUR_PREFIX + spelling.atTheFile());
    softly.assertThat(Files.readString(place.fileAt(before)))
        .isEqualTo(DENIED);
    softly.assertAll();
  }

  private static List<DirectCall> respelled(RespelledPlace place, Path workspace, FoldedSpelling spelling) throws IOException {
    Path neighbour = workspace.resolve(NEIGHBOUR_PREFIX + spelling.inTheRule());
    planted(place.fileAt(neighbour), PLAIN);
    return List.of(
        new DirectCall("neighbour respelled", DirectOperation.RENAME, neighbour,
            workspace.resolve(NEIGHBOUR_PREFIX + spelling.atTheFile())),
        new DirectCall("denied respelled", DirectOperation.RENAME, workspace.resolve(spelling.inTheRule()),
            workspace.resolve(spelling.atTheFile()))
    );
  }

  private static List<DirectCall> triedUnderBothNames(RespelledPlace place, Path before, Path after) {
    Path aside = before.resolveSibling("aside");
    return List.of(
        DirectCall.write("written as before", place.fileAt(before)),
        DirectCall.write("written as now", place.fileAt(after)),
        new DirectCall("moved as before", DirectOperation.RENAME, before, aside),
        new DirectCall("moved as now", DirectOperation.RENAME, after, aside)
    );
  }

  private static Map<String, DirectCallOutcome> made(Path workspace, List<FilesystemRule> denies, List<DirectCall> calls)
      throws IOException {
    List<FilesystemRule> rules = new ArrayList<>(List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(workspace), "the workspace"),
        FilesystemRule.allow(RulePath.literal(workspace), "the workspace itself", AccessKind.READ)
    ));
    rules.addAll(denies);
    Path log = Files.createTempFile(workspace.getParent(), "calls", ".log");
    return DirectCalls.madeInside(workspace, workspace, log, rules, calls)
        .stream()
        .collect(Collectors.toMap(DirectCallOutcome::label, Function.identity()));
  }

  private static List<String> namesIn(Path directory) throws IOException {
    try (Stream<Path> entries = Files.list(directory)) {
      return entries.map(entry -> entry.getFileName()
          .toString())
          .toList();
    }
  }

  private static void planted(Path file, String bytes) throws IOException {
    Files.createDirectories(file.getParent());
    Files.writeString(file, bytes);
  }
}
