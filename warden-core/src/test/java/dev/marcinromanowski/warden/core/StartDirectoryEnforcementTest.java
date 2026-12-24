package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
@EnabledOnOs(OS.LINUX)
class StartDirectoryEnforcementTest {

  private static final String NOTE = "FAKE-DECOY-NOT-REAL-note-eeee";
  private static final String FIXTURE = "FAKE-DECOY-NOT-REAL-fixture-ffff";
  private static final String READ = "read " + NOTE;
  private static final String NO_ENTRY = "errno 2";
  private static final String ELSEWHERE = "/usr/share";

  @TempDir(factory = UnderTheHome.class)
  private Path home;

  @TempDir
  private Path logs;

  private static Stream<Arguments> spellingsOfTheLinkedRoot() {
    return Stream.of("UNNAMED", "RESOLVED", "SECOND_LINK", "DOTTED")
        .flatMap(directory -> Stream.of("ROOT", "ITS_PARENT")
            .flatMap(place -> Stream.of(false, true)
                .map(excepted -> Arguments.of(directory, place, excepted))));
  }

  @ParameterizedTest(name = "directory {0}, HOME {1}, exception {2}")
  @MethodSource("spellingsOfTheLinkedRoot")
  void linkedRootsResolvedNameLeadsToTheHomeHoweverTheDirectoryIsNamed(String directory, String place, boolean excepted) throws Exception {
    Path base = home.toRealPath();
    Path resolved = workspaceAt(base.resolve("data/ws"));
    Path root = Files.createSymbolicLink(base.resolve("ws"), resolved);
    String named = switch (directory) {
      case "UNNAMED" -> StartDirectoryProbe.NONE;
      case "RESOLVED" -> resolved.toString();
      case "SECOND_LINK" -> Files.createSymbolicLink(base.resolve("second"), resolved)
          .toString();
      default -> base + "/./ws";
    };
    boolean inTheRoot = place.equals("ROOT");
    StartDirectoryScene scene = StartDirectoryScene.of(root, named, inTheRoot ? root : base, inTheRoot ? "note" : "ws/note");

    assertThat(reported(excepted ? scene.excepting(root.resolve("cfg/.env")) : scene, root))
        .isEqualTo(startingIn(inTheRoot ? root : base, READ));
  }

  private static Stream<Arguments> directoriesBelowTheWrittenRoot() {
    return Stream.of("ROOT", "ITS_PARENT")
        .flatMap(link -> Stream.of("", "cfg")
            .flatMap(directory -> Stream.of("ROOT", "ELSEWHERE")
                .flatMap(place -> Stream.of(false, true)
                    .map(excepted -> Arguments.of(link, directory, place, excepted)))));
  }

  @ParameterizedTest(name = "link at {0}, directory \"{1}\", HOME {2}, exception {3}")
  @MethodSource("directoriesBelowTheWrittenRoot")
  void directoryNamedBelowTheLinkedRootLeadsToTheHome(String link, String directory, String place, boolean excepted) throws Exception {
    Path base = home.toRealPath();
    Path resolved = workspaceAt(base.resolve("data/ws"));
    Path linked = Files.createSymbolicLink(base.resolve("linked"), link.equals("ROOT") ? resolved : resolved.getParent());
    Path root = link.equals("ROOT") ? linked : linked.resolve("ws");
    boolean inTheRoot = place.equals("ROOT");
    String start = inTheRoot ? root.toString() : ELSEWHERE;
    StartDirectoryScene scene = StartDirectoryScene.of(root, root.resolve(directory)
        .toString(), start, "note");

    assertThat(reported(excepted ? scene.excepting(root.resolve("cfg/.env")) : scene, root))
        .isEqualTo(startingIn(start, inTheRoot ? READ : NO_ENTRY));
  }

  @ParameterizedTest(name = "directory named {0}, HOME in the root {1}")
  @CsvSource({"false,true", "true,true", "false,false", "true,false"})
  void unboundDirectoryAboveAnExceptionIsNeitherTheStartNorTheHome(boolean named, boolean homeInTheRoot) throws Exception {
    Path base = home.toRealPath();
    Path root = workspaceAt(base.resolve("srv/ws"));
    Path unbound = workspaceAt(base.resolve("home/agent"));
    Path start = homeInTheRoot ? root : Path.of("/");
    StartDirectoryScene scene = StartDirectoryScene.of(root, named ? unbound.toString() : StartDirectoryProbe.NONE,
        homeInTheRoot ? root : unbound, start.relativize(root.resolve("note"))
            .toString())
        .excepting(unbound.resolve("cfg/.env"));

    assertThat(reported(scene, unbound))
        .isEqualTo(startingIn(start, READ));
  }

  @ParameterizedTest(name = "mount below the root {0}, read only {1}, exception {2}")
  @CsvSource({"false,false,false", "false,false,true", "false,true,false", "false,true,true", "true,false,false", "true,false,true"})
  void mountAtTheResolvedNameStaysTheStartDirectory(boolean belowTheRoot, boolean readOnly, boolean excepted) throws Exception {
    Path base = home.toRealPath();
    Path resolved = workspaceAt(base.resolve("data/ws"));
    Path root = Files.createSymbolicLink(base.resolve("ws"), resolved);
    Path mount = belowTheRoot ? resolved.resolve("sub") : resolved;
    StartDirectoryScene scene = StartDirectoryScene.of(root, root.resolve(resolved.relativize(mount))
        .toString(), ELSEWHERE, "note")
        .mounting(mount, readOnly);

    assertThat(reported(excepted ? scene.excepting(mount.resolve("cfg/.env")) : scene, root))
        .isEqualTo(startingIn(mount, READ));
  }

  @ParameterizedTest(name = "link target {0}, caller PWD names the link {1}")
  @CsvSource({"RELATIVE,false", "RELATIVE,true", "ABSOLUTE,false", "ABSOLUTE,true", "OUTSIDE,false", "OUTSIDE,true"})
  void linkBelowTheLinkedRootIsFollowedOnlyThroughTheCallersOwnSpelling(String target, boolean named) throws Exception {
    Path base = home.toRealPath();
    Path resolved = workspaceAt(base.resolve("data/ws"));
    Path root = Files.createSymbolicLink(base.resolve("ws"), resolved);
    Path current = root.resolve("current");
    Files.createSymbolicLink(current, switch (target) {
      case "RELATIVE" -> Path.of("sub");
      case "ABSOLUTE" -> resolved.resolve("sub");
      default -> workspaceAt(base.resolve("elsewhere"));
    });
    StartDirectoryScene scene = StartDirectoryScene.of(root, current.toString(), root, "note")
        .excepting(root.resolve("sub/cfg/.env"));
    boolean reachedInside = named && target.equals("RELATIVE");

    assertThat(reported(named ? scene.withPwd(current) : scene, root))
        .isEqualTo(reachedInside ? List.of(root.resolve("sub")
            .toString(), current.toString(), READ) : startingIn(root, READ));
  }

  @ParameterizedTest(name = "caller PWD names the root {0}")
  @ValueSource(booleans = {false, true})
  void linkedRootInTheScratchLeadsToTheHome(boolean named) throws Exception {
    Path base = Files.createTempDirectory(Path.of("/tmp"), "warden-exception-start-");
    try {
      Path root = Files.createSymbolicLink(base.resolve("ws"), workspaceAt(base.resolve("data/ws")));
      StartDirectoryScene scene = StartDirectoryScene.of(root, root.toString(), root, "note")
          .excepting(root.resolve("cfg/.env"));

      assertThat(reported(named ? scene.withPwd(root) : scene, root))
          .isEqualTo(startingIn(root, READ));
    } finally {
      ClassSessionRoot.deleteTree(base);
    }
  }

  @Test
  void callersPwdThroughTheScratchLeadsToTheHome() throws Exception {
    Path base = home.toRealPath();
    Path resolved = workspaceAt(base.resolve("data/ws"));
    Path root = Files.createSymbolicLink(base.resolve("ws"), resolved);
    Path scratch = Files.createTempDirectory(Path.of("/tmp"), "warden-exception-start-");
    try {
      Path spelled = Files.createSymbolicLink(scratch.resolve("link"), resolved);
      StartDirectoryScene scene = StartDirectoryScene.of(root, root.toString(), root, "note")
          .excepting(root.resolve("cfg/.env"))
          .withPwd(spelled);

      assertThat(reported(scene, root))
          .isEqualTo(startingIn(root, READ));
    } finally {
      ClassSessionRoot.deleteTree(scratch);
    }
  }

  @Test
  void callersPwdThroughLinkTheSandboxLacksLeadsToTheTopWhereNothingBindsTheHome() throws Exception {
    Path base = home.toRealPath();
    Path root = workspaceAt(base.resolve("srv/ws"));
    Path unbound = workspaceAt(base.resolve("home/agent"));
    Path link = Files.createSymbolicLink(base.resolve("link"), root);
    Path top = Path.of("/");
    StartDirectoryScene scene = StartDirectoryScene.of(root, root.toString(), unbound, top.relativize(root.resolve("note"))
        .toString())
        .excepting(unbound.resolve("cfg/.env"))
        .withPwd(link);

    assertThat(reported(scene, root))
        .isEqualTo(startingIn(top, READ));
  }

  @Test
  void homeTheJvmCannotWriteAsPathLeadsToTheTop() throws Exception {
    Path base = home.toRealPath();
    Path root = Files.createSymbolicLink(base.resolve("ws"), workspaceAt(base.resolve("data/ws")));
    Path top = Path.of("/");
    StartDirectoryScene scene = StartDirectoryScene.of(root, StartDirectoryProbe.NONE, StartDirectoryProbe.NONE,
        top.relativize(root.resolve("note"))
            .toString())
        .excepting(root.resolve("cfg/.env"));

    assertThat(reported(scene, root))
        .isEqualTo(startingIn(top, READ));
  }

  @Test
  void homeThatIsLinkLoopLeadsToTheTop() throws Exception {
    Path base = home.toRealPath();
    Path root = Files.createSymbolicLink(base.resolve("ws"), workspaceAt(base.resolve("data/ws")));
    Path loop = Files.createSymbolicLink(root.resolve("loop"), Path.of("loop"));
    Path top = Path.of("/");
    StartDirectoryScene scene = StartDirectoryScene.of(root, root.toString(), loop, top.relativize(root.resolve("note"))
        .toString())
        .excepting(root.resolve("cfg/.env"));

    assertThat(reported(scene, root))
        .isEqualTo(startingIn(top, READ));
  }

  @Test
  void jvmInDeletedDirectoryLeadsToTheTopWhereNothingBindsTheHome() throws Exception {
    Path base = home.toRealPath();
    Path root = workspaceAt(base.resolve("srv/ws"));
    Path unbound = workspaceAt(base.resolve("home/agent"));
    Path top = Path.of("/");
    StartDirectoryScene scene = StartDirectoryScene.of(root, StartDirectoryProbe.DELETED, unbound, top.relativize(root.resolve("note"))
        .toString())
        .excepting(unbound.resolve("cfg/.env"));

    assertThat(reported(scene, Files.createDirectory(base.resolve("deleted"))))
        .isEqualTo(startingIn(top, READ));
  }

  @Test
  void homeThatIsLinkToTheDirectoryAboveTheRootIsEntered() throws Exception {
    Path base = home.toRealPath();
    Path root = Files.createSymbolicLink(base.resolve("ws"), workspaceAt(base.resolve("data/ws")));
    Path link = Files.createSymbolicLink(root.resolve("home"), base);
    StartDirectoryScene scene = StartDirectoryScene.of(root, root.toString(), link, "ws/note")
        .excepting(root.resolve("cfg/.env"));

    assertThat(reported(scene, root))
        .isEqualTo(List.of(base.toString(), link.toString(), READ));
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void directoryDeletedBeforeTheLaunchRefusesIt(boolean linkedRoot) throws IOException {
    Path base = home.toRealPath();
    Path resolved = workspaceAt(base.resolve("data/ws"));
    Path root = linkedRoot ? Files.createSymbolicLink(base.resolve("ws"), resolved) : resolved;
    StartDirectoryScene scene = StartDirectoryScene.of(root, root.resolve("deleted")
        .toString(), root, "note")
        .excepting(root.resolve("cfg/.env"));

    assertThatThrownBy(() -> reported(scene, root))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("Failed to start sandboxed process");
  }

  private List<String> reported(StartDirectoryScene scene, Path jvmDirectory) throws Exception {
    Path log = logs.resolve("payload.log");
    List<String> arguments = StartDirectoryProbe.arguments(scene, log);
    if (List.of(StartDirectoryProbe.NONE, StartDirectoryProbe.DELETED)
        .contains(scene.workingDirectory())) {
      List<String> command = new ArrayList<>();
      if (scene.home()
          .equals(StartDirectoryProbe.NONE)) {
        command.addAll(List.of("/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LC_ALL=POSIX", "/bin/sh", "-c",
            "export HOME=\"$(printf '/home/j\\303\\263zef')\"; exec \"$@\"", "sh"));
      }
      command.addAll(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
          .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
          StartDirectoryProbe.class.getName()));
      command.addAll(arguments);
      Process process = TestProcesses.start(command, jvmDirectory, Map.of());
      String output = new String(process.getInputStream()
          .readAllBytes(), StandardCharsets.UTF_8);
      System.out.println("OBSERVED child exit " + process.waitFor() + "\n" + output);
    } else {
      StartDirectoryProbe.main(arguments.toArray(String[]::new));
    }
    List<String> lines = Files.readAllLines(log);
    System.out.println("OBSERVED " + scene + "\n" + String.join("\n", lines));
    return lines;
  }

  private static List<String> startingIn(Object directory, String read) {
    return List.of(directory.toString(), directory.toString(), read);
  }

  private static Path workspaceAt(Path directory) throws IOException {
    for (Path place : List.of(directory, directory.resolve("cfg"), directory.resolve("sub"))) {
      Files.createDirectories(place);
      Files.writeString(place.resolve("note"), NOTE);
    }
    for (String fixture : List.of("cfg/.env", "sub/cfg/.env")) {
      Files.createDirectories(directory.resolve(fixture)
          .getParent());
      Files.writeString(directory.resolve(fixture), FIXTURE);
    }
    return directory;
  }
}
