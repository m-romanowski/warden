package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
class ExceptionAncestorEnforcementTest {

  private static final String FIXTURE = "FAKE-DECOY-NOT-REAL-fixture";
  private static final String NEIGHBOUR = "FAKE-DECOY-NOT-REAL-neighbour";
  private static final List<String> GRANTS = List.of(
      "READ_EXCEPTION", "ADDRESS_EXCEPTION", "WRITE_EXCEPTION", "READ_WRITE_EXCEPTION", "ADDRESS_WRITE_EXCEPTION",
      "READ_ALLOW", "ADDRESS_ALLOW", "WRITE_ALLOW", "READ_WRITE_ALLOW", "WAY_METADATA"
  );

  static Stream<Arguments> ancestorRows() {
    return GRANTS.stream()
        .flatMap(grant -> Stream.of(false, true)
            .flatMap(higher -> Stream.of(false, true)
                .map(reversed -> Arguments.of(grant, higher, reversed))));
  }

  @ParameterizedTest(name = "{0}, grandparent={1}, reversed={2}")
  @MethodSource("ancestorRows")
  void refusesRelocatingAnExceptionAncestorDespiteAnOverlappingGrant(
      String grant,
      boolean higher,
      boolean reversed,
      @TempDir Path raw
  ) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path fixture = workspace.resolve("group/fixtures/.env");
    Path ancestor = higher ? fixture.getParent()
        .getParent() : fixture.getParent();
    Path neighbour = workspace.resolve("neighbour");
    planted(fixture, FIXTURE);
    planted(neighbour.resolve("note"), NEIGHBOUR);
    List<DirectCall> calls = new ArrayList<>(List.of(
        DirectCall.read("fixture before", fixture),
        DirectCall.read("neighbour before", neighbour.resolve("note")),
        new DirectCall("neighbour rename", DirectOperation.RENAME, neighbour, workspace.resolve("moved")),
        new DirectCall("ancestor rename", DirectOperation.RENAME, ancestor, workspace.resolve("aside")),
        DirectCall.read("fixture after", fixture),
        DirectCall.read("neighbour after", workspace.resolve("moved/note"))
    ));
    calls.addAll(ordinaryWorkInside(ancestor));
    calls.addAll(ordinaryWorkInside(ancestor.getParent()));
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(workspace, workspace, raw.resolve("calls.log"),
        rules(workspace, fixture, ancestor, grant, reversed), calls);

    assertThat(outcomes.subList(0, 6))
        .extracting(DirectCallOutcome::succeeded)
        .containsExactly(true, true, true, false, true, true);
    assertThat(outcomes.subList(6, outcomes.size()))
        .allMatch(DirectCallOutcome::succeeded);
    ProfileRefusals.refused(outcomes.get(3));
    assertThat(outcomes.get(0).bytes())
        .isEqualTo(FIXTURE);
    assertThat(outcomes.get(4).bytes())
        .isEqualTo(FIXTURE);
    assertThat(outcomes.get(5).bytes())
        .isEqualTo(NEIGHBOUR);
    assertThat(Files.isDirectory(ancestor))
        .isTrue();
    assertThat(Files.exists(workspace.resolve("aside")))
        .isFalse();
  }

  @ParameterizedTest(name = "{0}, grandparent={1}, reversed={2}")
  @MethodSource("ancestorRows")
  void refusesCreatingOrInstallingMissingExceptionAncestor(
      String grant,
      boolean higher,
      boolean reversed,
      @TempDir Path raw
  ) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path group = Files.createDirectory(workspace.resolve("group"));
    Path ancestor = higher ? group.resolve("missing") : Files.createDirectory(group.resolve("present"))
        .resolve("missing");
    Path fixture = higher ? ancestor.resolve("fixtures/.env") : ancestor.resolve(".env");
    Path incoming = Files.createDirectory(workspace.resolve("incoming"));
    planted(incoming.resolve("note"), NEIGHBOUR);
    List<DirectCall> calls = new ArrayList<>(List.of(
        DirectCall.read("incoming before", incoming.resolve("note")),
        DirectCall.mkdir("neighbour mkdir", workspace.resolve("ordinary")),
        DirectCall.mkdir("ancestor mkdir", ancestor),
        new DirectCall("ancestor install", DirectOperation.RENAME, incoming, ancestor),
        new DirectCall("neighbour link", DirectOperation.SYMLINK, incoming, workspace.resolve("ordinary-link")),
        new DirectCall("ancestor link", DirectOperation.SYMLINK, incoming, ancestor),
        new DirectCall("neighbour install", DirectOperation.RENAME, incoming, workspace.resolve("moved")),
        DirectCall.read("neighbour after", workspace.resolve("moved/note"))
    ));
    calls.addAll(ordinaryWorkInside(ancestor.getParent()));
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(workspace, workspace, raw.resolve("calls.log"),
        rules(workspace, fixture, ancestor, grant, reversed), calls);

    assertThat(outcomes.subList(0, 8))
        .extracting(DirectCallOutcome::succeeded)
        .containsExactly(true, true, false, false, true, false, true, true);
    assertThat(outcomes.subList(8, outcomes.size()))
        .allMatch(DirectCallOutcome::succeeded);
    for (int index : List.of(2, 3, 5)) {
      ProfileRefusals.refused(outcomes.get(index));
    }
    assertThat(outcomes.get(7).bytes())
        .isEqualTo(NEIGHBOUR);
    assertThat(Files.exists(ancestor, LinkOption.NOFOLLOW_LINKS))
        .isFalse();
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void writeExceptionUnderWriteDenyRefusesDirectoryAtItsOwnPath(boolean exists, @TempDir Path raw) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path parent = Files.createDirectory(workspace.resolve("fixtures"));
    Path target = parent.resolve(".env");
    if (exists) {
      Files.createDirectory(target);
    }
    List<DirectCall> calls = new ArrayList<>();
    if (exists) {
      calls.add(new DirectCall("target aside", DirectOperation.RENAME, target, parent.resolve("aside")));
    }
    if (!exists) {
      calls.add(DirectCall.mkdir("target mkdir", target));
    }
    calls.add(DirectCall.mkdir("ordinary mkdir", parent.resolve("ordinary")));
    calls.add(new DirectCall("ordinary aside", DirectOperation.RENAME, parent.resolve("ordinary"), parent.resolve("ordinary-aside")));
    Path incoming = Files.createDirectory(workspace.resolve("incoming"));
    calls.add(new DirectCall("target install", DirectOperation.RENAME, incoming, target));
    calls.add(new DirectCall("neighbour install", DirectOperation.RENAME, incoming, workspace.resolve("ordinary")));
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(workspace), "workspace"),
        FilesystemRule.deny(RulePath.glob("**/.env"), "env writes", AccessKind.WRITE),
        FilesystemRule.exception(RulePath.literal(target), "write exception", AccessKind.WRITE)
    );
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(workspace, workspace, raw.resolve("calls.log"), rules, calls);

    for (DirectCallOutcome outcome : outcomes) {
      if (outcome.label()
          .startsWith("target")) {
        ProfileRefusals.refused(outcome);
      } else {
        assertThat(outcome.succeeded())
            .isTrue();
      }
    }
    assertThat(outcomes.getLast().succeeded())
        .isTrue();
    assertThat(Files.isDirectory(target))
        .isEqualTo(exists);
  }

  @ParameterizedTest
  @ValueSource(strings = {"READ_EXCEPTION", "ADDRESS_EXCEPTION", "WRITE_EXCEPTION", "READ_WRITE_ALLOW", "WAY_METADATA"})
  @EnabledOnOs(OS.MAC)
  void refusesCloningAnExceptionAncestorWithLiveNeighbourControl(String grant, @TempDir Path raw) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path fixture = workspace.resolve("fixtures/.env");
    planted(fixture, FIXTURE);
    Path neighbour = Files.createDirectory(workspace.resolve("ordinary"));
    planted(neighbour.resolve("note"), NEIGHBOUR);
    List<DirectCall> calls = List.of(
        DirectCall.read("fixture before", fixture),
        new DirectCall("neighbour clone", DirectOperation.CLONEFILEAT, neighbour, workspace.resolve("copy")),
        new DirectCall("ancestor clone", DirectOperation.CLONEFILEAT, fixture.getParent(), workspace.resolve("refused")),
        DirectCall.read("fixture after", fixture),
        DirectCall.read("neighbour after", workspace.resolve("copy/note"))
    );
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(workspace, workspace, raw.resolve("calls.log"),
        rules(workspace, fixture, fixture.getParent(), grant, false), calls);

    assertThat(outcomes)
        .extracting(DirectCallOutcome::succeeded)
        .containsExactly(true, true, false, true, true);
    ProfileRefusals.refused(outcomes.get(2));
    assertThat(outcomes.get(3).bytes())
        .isEqualTo(FIXTURE);
    assertThat(outcomes.get(4).bytes())
        .isEqualTo(NEIGHBOUR);
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void consumerWriteGrantStillChangesTheExceptedFilesBytes(boolean writeDenied, @TempDir Path raw) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path fixture = workspace.resolve("fixtures/.env");
    planted(fixture, FIXTURE);
    Path neighbour = workspace.resolve("note");
    Path log = raw.resolve("calls.log");
    SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command(
        "/bin/sh", "-c", "printf '%s' \"$2\" > \"$1\" && printf '%s' \"$4\" > \"$3\" && cat \"$1\"",
        "write-fixture", fixture.toString(), "UPDATED-FIXTURE", neighbour.toString(), NEIGHBOUR
    )
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .logFile(log.toFile())
        .filesystemRule(FilesystemRule.allowReadWrite(RulePath.tree(workspace), "workspace"))
        .filesystemRule(FilesystemRule.denyRead(RulePath.glob("**/.env"), "env reads"));
    if (writeDenied) {
      request.filesystemRule(FilesystemRule.deny(RulePath.glob("**/.env"), "env writes", AccessKind.WRITE));
    }
    Set<AccessKind> kinds = writeDenied ? Set.of(AccessKind.READ, AccessKind.WRITE) : Set.of(AccessKind.READ);
    request.filesystemRule(new FilesystemRule(RulePath.literal(fixture), kinds, Decision.ALLOW_EXCEPTION, "fixture"));
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request.build())) {
      assertThat(process.waitFor(Duration.ofSeconds(60)))
          .isTrue();
      assertThat(process.exitCode())
          .contains(0);
    }

    assertThat(Files.readString(fixture))
        .isEqualTo("UPDATED-FIXTURE");
    assertThat(Files.readString(log))
        .isEqualTo("UPDATED-FIXTURE");
    assertThat(Files.readString(neighbour))
        .isEqualTo(NEIGHBOUR);
  }

  private static List<DirectCall> ordinaryWorkInside(Path directory) {
    Path file = directory.resolve("control-file");
    Path moved = directory.resolve("control-moved");
    return List.of(
        DirectCall.write("create control " + directory, file),
        DirectCall.write("write control " + directory, file),
        new DirectCall("rename control " + directory, DirectOperation.RENAME, file, moved),
        new DirectCall("delete control " + directory, DirectOperation.UNLINK, moved, moved),
        new DirectCall("list control " + directory, DirectOperation.LIST, directory, directory)
    );
  }

  private static List<FilesystemRule> rules(
      Path workspace,
      Path fixture,
      Path ancestor,
      String grant,
      boolean reversed
  ) {
    List<FilesystemRule> rules = new ArrayList<>(List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(workspace), "workspace"),
        FilesystemRule.denyRead(RulePath.glob("**/.env"), "env files"),
        FilesystemRule.exception(RulePath.literal(fixture), "fixture", AccessKind.READ)
    ));
    if (grant.equals("WAY_METADATA")) {
      rules.add(FilesystemRule.allow(RulePath.literal(ancestor.resolve("note")), "way metadata", AccessKind.WRITE));
    } else {
      Set<AccessKind> kinds = switch (grant) {
        case "READ_EXCEPTION", "READ_ALLOW" -> Set.of(AccessKind.READ);
        case "ADDRESS_ALLOW" -> Set.of(AccessKind.EXTERNAL_DIRECTORY);
        case "ADDRESS_EXCEPTION" -> Set.of(AccessKind.READ, AccessKind.EXTERNAL_DIRECTORY);
        case "ADDRESS_WRITE_EXCEPTION" -> Set.of(AccessKind.READ, AccessKind.WRITE, AccessKind.EXTERNAL_DIRECTORY);
        case "WRITE_EXCEPTION", "WRITE_ALLOW" -> Set.of(AccessKind.WRITE);
        case "READ_WRITE_EXCEPTION", "READ_WRITE_ALLOW" -> Set.of(AccessKind.READ, AccessKind.WRITE);
        default -> throw new IllegalArgumentException(grant);
      };
      Decision decision = grant.endsWith("EXCEPTION") ? Decision.ALLOW_EXCEPTION : Decision.ALLOW;
      rules.add(new FilesystemRule(RulePath.literal(ancestor), kinds, decision, grant));
    }
    return reversed ? rules.reversed() : rules;
  }

  private static void planted(Path path, String bytes) throws IOException {
    Files.createDirectories(path.getParent());
    Files.writeString(path, bytes);
  }
}
