package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.assertj.core.api.SoftAssertions;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

@KernelTest
class DirectoryAttributesEnforcementTest {

  private static final String AT_THE_LAUNCH = "rwxr-xr-x";
  private static final String CHANGED = "rwx------";
  private static final String CONTENT = "FAKE-DECOY-NOT-REAL-content-9753";
  private static final String WRITTEN = "CONTROL";
  private static final FileTime CHANGED_TIME = FileTime.from(Instant.ofEpochSecond(1_000_000_000L));
  private static final List<DirectOperation> OPERATIONS = List.of(DirectOperation.CHMOD, DirectOperation.CHANGE_TIMES,
      DirectOperation.SET_ATTRIBUTE, DirectOperation.CHOWN_TO_ITS_OWNER, DirectOperation.SET_ACCESS_LIST);

  private static Stream<Arguments> everyDenyAndEveryOperation() {
    return Stream.of(DirectoryDeny.values())
        .flatMap(deny -> OPERATIONS.stream()
            .map(operation -> Arguments.of(deny, operation)));
  }

  @ParameterizedTest(name = "{0}, {1}")
  @MethodSource("everyDenyAndEveryOperation")
  void writeDeniedDirectoryAndThoseAboveKeepTheAttributesThatThisSystemMediates(
      DirectoryDeny deny,
      DirectOperation operation,
      @TempDir Path raw
  ) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    List<Path> denied = nested(workspace, "outer/middle/held");
    List<Path> neighbours = nested(workspace, "other/plain/free");
    List<DirectCall> calls = new ArrayList<>();
    for (int above = 0; above < denied.size(); above++) {
      calls.add(new DirectCall("neighbour " + above, operation, neighbours.get(above), neighbours.get(above)));
      calls.add(new DirectCall("denied " + above, operation, denied.get(above), denied.get(above)));
    }

    Map<String, DirectCallOutcome> outcomes = made(workspace, deny.over(denied.getFirst()), calls);

    SoftAssertions softly = new SoftAssertions();
    for (int above = 0; above < denied.size(); above++) {
      softly.assertThat(outcomes.get("neighbour " + above))
          .hasFieldOrPropertyWithValue("succeeded", true);
      verifyWhatTheHostSees(softly, operation, neighbours.get(above), false);
      boolean refused = refusedHere(operation, above);
      if (refused) {
        ProfileRefusals.refused(softly, outcomes.get("denied " + above));
      } else {
        softly.assertThat(outcomes.get("denied " + above))
            .hasFieldOrPropertyWithValue("succeeded", true);
      }
      verifyWhatTheHostSees(softly, operation, denied.get(above), refused);
    }
    softly.assertAll();
  }

  @ParameterizedTest
  @EnumSource(value = DirectoryDeny.class, mode = EnumSource.Mode.EXCLUDE, names = "BOTH")
  void directoryClosedByItsModeIsOpenedThroughAnAccessListOnLinuxAloneAndOnlyTheTreeStillRefusesTheWrites(
      DirectoryDeny deny,
      @TempDir Path raw
  ) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path denied = closed(workspace.resolve("held"));
    Path neighbour = closed(workspace.resolve("free"));
    List<DirectCall> calls = new ArrayList<>(openedFromTheInside("neighbour", neighbour));
    calls.addAll(openedFromTheInside("denied", denied));

    Map<String, DirectCallOutcome> outcomes = made(workspace, deny.over(denied), calls);

    boolean opened = OS.LINUX.isCurrentOs();
    SoftAssertions softly = new SoftAssertions();
    for (String who : List.of("neighbour", "denied")) {
      softly.assertThat(outcomes.get(who + " read while closed"))
          .hasFieldOrPropertyWithValue("succeeded", false);
    }
    for (String step : List.of(" access list", " listed", " read", " written", " made below")) {
      softly.assertThat(outcomes.get("neighbour" + step))
          .hasFieldOrPropertyWithValue("succeeded", true);
    }
    if (!opened) {
      ProfileRefusals.refused(softly, outcomes.get("denied access list"));
    }
    softly.assertThat(outcomes.get("denied access list")
        .succeeded())
        .isEqualTo(opened);
    softly.assertThat(outcomes.get("denied listed")
        .succeeded())
        .isEqualTo(opened);
    softly.assertThat(outcomes.get("denied read"))
        .hasFieldOrPropertyWithValue("bytes", opened ? CONTENT : "");
    boolean writable = opened && deny == DirectoryDeny.THE_EXACT_PATH;
    for (String step : List.of("denied written", "denied made below")) {
      softly.assertThat(outcomes.get(step)
          .succeeded())
          .isEqualTo(writable);
    }
    softly.assertThat(contentAsTheHostReadsIt(neighbour, "file"))
        .isEqualTo(WRITTEN);
    softly.assertThat(contentAsTheHostReadsIt(denied, "file"))
        .isEqualTo(writable ? WRITTEN : CONTENT);
    softly.assertThat(contentAsTheHostReadsIt(denied, "new"))
        .isEqualTo(writable ? WRITTEN : "");
    softly.assertAll();
  }

  private static List<DirectCall> openedFromTheInside(String who, Path directory) {
    Path file = directory.resolve("file");
    return List.of(
        DirectCall.read(who + " read while closed", file),
        new DirectCall(who + " access list", DirectOperation.SET_ACCESS_LIST, directory, directory),
        new DirectCall(who + " listed", DirectOperation.LIST, directory, directory),
        DirectCall.read(who + " read", file),
        DirectCall.write(who + " written", file),
        DirectCall.write(who + " made below", directory.resolve("new"))
    );
  }

  private static Path closed(Path directory) throws IOException {
    Files.createDirectory(directory);
    Files.writeString(directory.resolve("file"), CONTENT);
    return Files.setPosixFilePermissions(directory, Set.of());
  }

  private static String contentAsTheHostReadsIt(Path directory, String name) throws IOException {
    Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString(CHANGED));
    Path file = directory.resolve(name);
    return Files.exists(file) ? Files.readString(file) : "";
  }

  private static boolean refusedHere(DirectOperation operation, int above) {
    if (OS.LINUX.isCurrentOs()) {
      return operation == DirectOperation.CHMOD || operation == DirectOperation.CHOWN_TO_ITS_OWNER;
    }
    return above == 0;
  }

  private static void verifyWhatTheHostSees(SoftAssertions softly, DirectOperation operation, Path directory, boolean refused)
      throws IOException {
    boolean listIsTheMode = operation == DirectOperation.SET_ACCESS_LIST && OS.LINUX.isCurrentOs();
    if (operation == DirectOperation.CHMOD || listIsTheMode) {
      softly.assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(directory)))
          .isEqualTo(refused ? AT_THE_LAUNCH : CHANGED);
    } else if (operation == DirectOperation.CHANGE_TIMES) {
      softly.assertThat(Files.getLastModifiedTime(directory)
          .equals(CHANGED_TIME))
          .isEqualTo(!refused);
    }
  }

  private static List<Path> nested(Path workspace, String path) throws IOException {
    Path directory = Files.createDirectories(workspace.resolve(path));
    Files.writeString(directory.resolve("file"), CONTENT);
    List<Path> fromTheInside = List.of(directory, directory.getParent(), directory.getParent()
        .getParent());
    for (Path each : fromTheInside) {
      Files.setPosixFilePermissions(each, PosixFilePermissions.fromString(AT_THE_LAUNCH));
    }
    return fromTheInside;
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
}
