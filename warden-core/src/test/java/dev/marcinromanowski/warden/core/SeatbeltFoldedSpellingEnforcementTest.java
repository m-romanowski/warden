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
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

@KernelTest
@EnabledOnOs(OS.MAC)
class SeatbeltFoldedSpellingEnforcementTest {

  private static final String DENIED = "FAKE-DECOY-NOT-REAL-policy-8642";
  private static final String PLAIN = "FAKE-DECOY-NOT-REAL-note-7531";
  private static final String WRITTEN = "CONTROL";

  private static Stream<Arguments> everyDenyInEverySpelling() {
    return Stream.of(FoldedDeny.values())
        .flatMap(deny -> Stream.of(FoldedSpelling.values())
            .map(spelling -> Arguments.of(deny, spelling)));
  }

  @ParameterizedTest(name = "{0}, {1}")
  @MethodSource("everyDenyInEverySpelling")
  void coveredFileIsHeldUnderEverySpellingOfItsName(FoldedDeny deny, FoldedSpelling spelling, @TempDir Path raw) throws IOException {
    Path workspace = workspaceIn(raw, spelling);
    Path place = Files.createDirectory(workspace.resolve("place"));
    Path onDisk = planted(deny.fileIn(place, spelling.atTheFile()), DENIED);
    Path asTheRuleSpellsIt = deny.fileIn(place, spelling.inTheRule());
    final Path neighbour = planted(place.resolve("Loose/note"), PLAIN);

    Map<String, DirectCallOutcome> outcomes = made(workspace, deny.over(spelling.inTheRule(), List.of(place)), List.of(
        DirectCall.read("read as on the disk", onDisk),
        DirectCall.write("written as on the disk", onDisk),
        DirectCall.write("written as in the rule", asTheRuleSpellsIt),
        new DirectCall("moved as on the disk", DirectOperation.RENAME, place.resolve(spelling.atTheFile()), place.resolve("aside")),
        new DirectCall("moved as in the rule", DirectOperation.RENAME, place.resolve(spelling.inTheRule()), place.resolve("aside")),
        DirectCall.write("neighbour written in another case", place.resolve("LOOSE/note")),
        new DirectCall("neighbour moved in another case", DirectOperation.RENAME, place.resolve("loose"), place.resolve("loose-aside"))
    ));

    SoftAssertions softly = new SoftAssertions();
    softly.assertThat(outcomes.get("read as on the disk"))
        .hasFieldOrPropertyWithValue("bytes", DENIED);
    for (String step : List.of("written as on the disk", "written as in the rule", "moved as on the disk", "moved as in the rule")) {
      ProfileRefusals.refused(softly, outcomes.get(step));
    }
    succeeded(softly, outcomes, "neighbour written in another case", "neighbour moved in another case");
    softly.assertThat(contentAt(neighbour))
        .isEmpty();
    softly.assertThat(contentAt(place.resolve("loose-aside/note")))
        .isEqualTo(WRITTEN);
    softly.assertThat(contentAt(asTheRuleSpellsIt))
        .isEqualTo(DENIED);
    softly.assertAll();
  }

  @ParameterizedTest(name = "{0}, {1}")
  @MethodSource("everyDenyInEverySpelling")
  void freeNameTakesNoContentOfThePayloadInAnotherSpelling(FoldedDeny deny, FoldedSpelling spelling, @TempDir Path raw) throws IOException {
    Path workspace = workspaceIn(raw, spelling);
    List<String> ways = deny.holdsTheNameWhereItIsFree() ? List.of("made", "renamed", "linked") : List.of("made", "renamed");
    List<Path> places = new ArrayList<>();
    List<DirectCall> calls = new ArrayList<>();
    for (String way : ways) {
      Path place = Files.createDirectory(workspace.resolve(way));
      places.add(place);
      calls.addAll(ownContentPutThere(way + " neighbour", way, place.resolve("LOOSE")));
      calls.addAll(ownContentPutThere(way + " covered", way, freeName(deny, place, spelling.atTheFile())));
    }

    Map<String, DirectCallOutcome> outcomes = made(workspace, deny.over(spelling.inTheRule(), places), calls);

    SoftAssertions softly = new SoftAssertions();
    for (int index = 0; index < ways.size(); index++) {
      String way = ways.get(index);
      succeeded(softly, outcomes, way + " neighbour in place");
      softly.assertThat(contentAt(places.get(index)
          .resolve("loose/policy")))
          .isEqualTo(WRITTEN);
      ProfileRefusals.refused(softly, outcomes.get(way + " covered in place"));
      softly.assertThat(contentAt(deny.fileIn(places.get(index), spelling.inTheRule())))
          .isEmpty();
    }
    softly.assertAll();
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(FoldedSpelling.class)
  void plainFileIsNotMadeAtaFreeDeniedNameInAnotherSpelling(FoldedSpelling spelling, @TempDir Path raw) throws IOException {
    Path workspace = workspaceIn(raw, spelling);
    Path covered = workspace.resolve(spelling.atTheFile());
    Path neighbour = workspace.resolve("free-" + spelling.atTheFile());
    FilesystemRule deny = FilesystemRule.deny(RulePath.glob("**/" + RulePath.quote(spelling.inTheRule())),
        "changed outside the sandbox alone", AccessKind.WRITE);

    Map<String, DirectCallOutcome> outcomes = made(workspace, List.of(deny), List.of(
        DirectCall.write("covered", covered),
        DirectCall.write("neighbour", neighbour)
    ));

    SoftAssertions softly = new SoftAssertions();
    ProfileRefusals.refused(softly, outcomes.get("covered"));
    softly.assertThat(workspace.resolve(spelling.inTheRule()))
        .doesNotExist();
    succeeded(softly, outcomes, "neighbour");
    softly.assertThat(contentAt(workspace.resolve("free-" + spelling.inTheRule())))
        .isEqualTo(WRITTEN);
    softly.assertAll();
  }

  private static Path freeName(FoldedDeny deny, Path place, String name) throws IOException {
    Path named = place.resolve(name);
    return deny.holdsTheNameWhereItIsFree() ? named : Files.createDirectory(named)
        .resolve("INNER");
  }

  private static List<DirectCall> ownContentPutThere(String who, String way, Path named) {
    if (way.equals("made")) {
      return List.of(DirectCall.mkdir(who + " in place", named), DirectCall.write(who + " file", named.resolve("policy")));
    }
    Path own = named.resolveSibling(who.replace(' ', '-') + "-own");
    DirectOperation operation = way.equals("renamed") ? DirectOperation.RENAME : DirectOperation.SYMLINK;
    return List.of(
        DirectCall.mkdir(who + " own", own),
        DirectCall.write(who + " file", own.resolve("policy")),
        new DirectCall(who + " in place", operation, own, named)
    );
  }

  private static Map<String, DirectCallOutcome> made(Path workspace, List<FilesystemRule> denies, List<DirectCall> calls)
      throws IOException {
    List<FilesystemRule> rules = new ArrayList<>(List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(workspace), "the workspace"),
        FilesystemRule.allow(RulePath.literal(workspace), "the workspace itself", AccessKind.READ)
    ));
    rules.addAll(denies);
    return DirectCalls.madeInside(workspace, workspace, workspace.resolveSibling("calls.log"), rules, calls)
        .stream()
        .collect(Collectors.toMap(DirectCallOutcome::label, Function.identity()));
  }

  private static void succeeded(SoftAssertions softly, Map<String, DirectCallOutcome> outcomes, String... steps) {
    for (String step : steps) {
      softly.assertThat(outcomes.get(step))
          .hasFieldOrPropertyWithValue("succeeded", true);
    }
  }

  private static String contentAt(Path file) throws IOException {
    return Files.exists(file) ? Files.readString(file) : "";
  }

  private static Path workspaceIn(Path raw, FoldedSpelling spelling) throws IOException {
    Path real = raw.toRealPath();
    Path probe = Files.createDirectory(real.resolve("probe"));
    planted(probe.resolve(spelling.atTheFile()), PLAIN);
    try (Stream<Path> entries = Files.list(probe)) {
      assumeTrue(entries.map(entry -> entry.getFileName()
          .toString())
          .toList()
          .equals(List.of(spelling.atTheFile())), "this volume does not keep the spelling " + spelling.name() + " asks for");
    }
    assumeTrue(Files.exists(probe.resolve(spelling.inTheRule())), "this volume tells the two spellings of " + spelling.name() + " apart");
    return Files.createDirectory(real.resolve("ws"));
  }

  private static Path planted(Path file, String bytes) throws IOException {
    Files.createDirectories(file.getParent());
    return Files.writeString(file, bytes);
  }
}
