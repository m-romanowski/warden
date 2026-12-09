package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.MacOsHostTools;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltProfileFileEnforcementTest {

  private static final Duration LIMIT = Duration.ofSeconds(60);
  private static final Duration DETACH_LIMIT = Duration.ofSeconds(120);
  private static final String PROFILE = "(version 1)";
  private static final int LARGE_VALUE_BYTES = 990_000;
  private static final String LONG_S = Character.toString(0x017F);
  private static final String FI_LIGATURE = Character.toString(0xFB01);
  private static final String SWAPPER =
      """
      #include <string.h>
      #include <sys/clonefile.h>
      #include <stdio.h>
      int main(int argc, char **argv) {
        int result = strcmp(argv[1], "swap") == 0 ? renamex_np(argv[2], argv[3], RENAME_SWAP) : clonefile(argv[2], argv[3], 0);
        return result == 0 ? 0 : 1;
      }
      """;
  private static final String DISK_MOUNTER =
      """
      #include <DiskArbitration/DiskArbitration.h>
      #include <stdio.h>
      #include <string.h>
      static void done(DADiskRef disk, DADissenterRef dissenter, void *context) {
        if (dissenter) {
          printf("mount dissented 0x%x\\n", DADissenterGetStatus(dissenter));
        } else {
          printf("mount done\\n");
        }
        CFRunLoopStop(CFRunLoopGetCurrent());
      }
      int main(int argc, char **argv) {
        DASessionRef session = DASessionCreate(kCFAllocatorDefault);
        DADiskRef disk = DADiskCreateFromBSDName(kCFAllocatorDefault, session, argv[1]);
        if (!disk) {
          printf("no disk\\n");
          return 1;
        }
        CFURLRef at = CFURLCreateFromFileSystemRepresentation(kCFAllocatorDefault, (const UInt8 *) argv[2], strlen(argv[2]), true);
        DASessionScheduleWithRunLoop(session, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
        DADiskMountWithArguments(disk, at, kDADiskMountOptionDefault, done, NULL, NULL);
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 20, false);
        return 0;
      }
      """;

  @TempDir
  private Path scratchParameter;

  @ParameterizedTest
  @EnumSource(ProfileGrantShape.class)
  void profileBesideTheTemporaryDirectoryIsReadAndChangedByNoPayloadWhereItsSiblingIs(ProfileGrantShape shape) throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("root"));
    Path swapper = ServiceRoutes.compile(root, "swapper", SWAPPER);
    Path place = place();
    String token = "warden-row-" + System.nanoTime();
    Path profile = Files.writeString(place.resolve(liveProfileName()), PROFILE);
    List<String> operations = List.of("read", "xattr read", "read through link", "append", "chmod", "acl", "flags", "xattr write",
        "chown", "touch", "unlink", "rename away", "rename onto", "link out", "clone out", "swap", "stat", "listing");
    String otherGroup = otherGroupThan(profile);
    List<Path> planted = new ArrayList<>(List.of(profile));
    List<Path> controls = new ArrayList<>();
    StringBuilder script = new StringBuilder();
    try {
      for (String target : List.of("profile", "sibling", "control")) {
        for (String operation : operations) {
          Path file = target.equals("profile") ? profile : Files.writeString(place.resolve("." + token + "-" + target + "-"
              + operation.replace(' ', '-')), PROFILE);
          planted.add(file);
          if (target.equals("control")) {
            controls.add(file);
          }
          TestProcesses.run(List.of("/usr/bin/xattr", "-w", "user.row", "x", file.toString()));
          Path link = place.resolve("." + token + "-link-" + target + "-" + operation.replace(' ', '-'));
          planted.add(Files.createSymbolicLink(link, file));
          Path other = place.resolve("." + token + "-other-" + target + "-" + operation.replace(' ', '-'));
          planted.add(other);
          script.append(step(target, operation, operationOn(operation, file, link, other, place, swapper, otherGroup)));
        }
      }
      SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command("/bin/sh", "-c", script + " true")
          .sandboxRoot(root)
          .workingDirectory(root.toFile())
          .logFile(scratch.resolve("payload.log")
              .toFile())
          .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE));
      shape.over(place, profile, controls)
          .forEach(request::filesystemRule);
      request.filesystemRule(FilesystemRule.allow(RulePath.literal(place), "the place itself", AccessKind.READ));

      launch(request.build());
      List<String> reported = Files.readAllLines(root.resolve("out"));

      for (String operation : operations) {
        boolean metadata = operation.equals("stat") || operation.equals("listing");
        boolean siblingRuns = metadata || readOnly(operation) || shape.writes();
        boolean controlRuns = siblingRuns && !(operation.equals("link out") && shape.excepts());
        assertThat(reported)
            .contains("profile " + operation + (metadata ? " ran" : " refused"), "sibling " + operation + (siblingRuns ? " ran"
                : " refused"), "control " + operation + (controlRuns ? " ran" : " refused"));
      }
      assertThat(Files.readString(profile))
          .isEqualTo(PROFILE);
      assertThat(newProfileNames(place, profile))
          .isEmpty();
    } finally {
      removeAll(planted, place, token);
    }
  }

  @Test
  void profileReachedThroughEverySpellingTheVolumeFoldsToIsRefusedWhereTheSiblingRuns() throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("root"));
    Path place = place();
    String token = "warden-row-" + System.nanoTime();
    Path profile = Files.writeString(place.resolve(liveProfileName()), PROFILE);
    Path sibling = Files.writeString(place.resolve("." + token + "-seatbelt-profile.sb"), PROFILE);
    StringBuilder script = new StringBuilder();
    try {
      for (Path file : List.of(profile, sibling)) {
        String target = file.equals(profile) ? "profile" : "sibling";
        String name = file.getFileName()
            .toString();
        Map<String, String> spellings = Map.of(
            "upper case", place.resolve(name.toUpperCase(Locale.ROOT))
                .toString(),
            "long s", place.resolve(name.replaceFirst("seatbelt", LONG_S + "eatbelt"))
                .toString(),
            "fi ligature", place.resolve(name.replaceFirst("profile", "pro" + FI_LIGATURE + "le"))
                .toString(),
            "data volume", "/System/Volumes/Data" + file,
            "volume id", "/.vol/" + Files.getAttribute(file, "unix:dev") + "/" + Files.getAttribute(file, "unix:ino"));
        spellings.forEach((spelling, path) -> {
          script.append(step(target, spelling + " read", "cat '" + path + "'"));
          script.append(step(target, spelling + " append", "printf x >> '" + path + "'"));
        });
      }
      Files.writeString(root.resolve("script"), script + " true");

      launch(SandboxLaunchRequest.command("/bin/sh", root.resolve("script")
              .toString())
          .sandboxRoot(root)
          .workingDirectory(root.toFile())
          .logFile(scratch.resolve("payload.log")
              .toFile())
          .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE))
          .filesystemRule(FilesystemRule.allow(RulePath.tree(place), "the place", AccessKind.READ, AccessKind.WRITE))
          .build());
      List<String> reported = Files.readAllLines(root.resolve("out"));

      for (String spelling : List.of("upper case", "long s", "fi ligature", "data volume", "volume id")) {
        assertThat(reported)
            .contains("profile " + spelling + " read refused", "profile " + spelling + " append refused", "sibling " + spelling
                + " read ran", "sibling " + spelling + " append ran");
      }
      assertThat(Files.readString(profile))
          .isEqualTo(PROFILE);
    } finally {
      removeAll(List.of(profile, sibling), place, token);
    }
  }

  @Test
  void payloadCreatesNoEntryOfTheProfileOrProbePrefixInAnySpellingWhereTheNearMissIsCreatedAndTheNextOverBudgetLaunchSweepsAndStarts()
      throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("root"));
    Path place = place();
    String token = "warden-row-" + System.nanoTime();
    String prefixed = SeatbeltProfileFiles.prefix() + token;
    String probe = ".warden-uid-probe-" + token;
    Map<String, String> names = Map.of(
        "exact", prefixed,
        "upper case", prefixed.toUpperCase(Locale.ROOT),
        "long s", prefixed.replaceFirst("seatbelt", LONG_S + "eatbelt"),
        "fi ligature", prefixed.replaceFirst("profile", "pro" + FI_LIGATURE + "le"),
        "near miss", prefixed.replaceFirst("profile-", "profilx-"),
        "probe", probe,
        "probe upper case", probe.toUpperCase(Locale.ROOT),
        "probe near miss", probe.replaceFirst("probe-", "probx-"));
    Path sibling = Files.writeString(root.resolve("sibling"), PROFILE);
    StringBuilder script = new StringBuilder();
    names.forEach((spelling, name) -> {
      String at = place.resolve(name)
          .toString();
      Path moved = root.resolve("moved-" + spelling.replace(' ', '-'));
      script.append(step(spelling, "file", "touch '" + at + ".file'"))
          .append(step(spelling, "directory", "mkdir '" + at + ".directory'"))
          .append(step(spelling, "link", "ln -s /etc/hosts '" + at + ".link'"))
          .append(step(spelling, "rename", "mkdir '" + moved + "' && mv '" + moved + "' '" + at + ".renamed'"))
          .append(step(spelling, "hard link", "ln '" + sibling + "' '" + at + ".hardlink'"))
          .append(step(spelling, "fifo", "mkfifo '" + at + ".fifo'"));
    });
    Files.writeString(root.resolve("script"), script + " true");
    Path overBudget = Files.createDirectories(scratch.resolve("over-budget"));
    Process ended = TestProcesses.start(List.of("/bin/sh", "-c", "exit 0"));
    ended.waitFor();
    Path gone = place.resolve(SeatbeltProfileFiles.prefix() + ended.pid() + "-1-" + "0".repeat(32) + ".sb");

    try {
      Files.writeString(gone, PROFILE);
      launch(SandboxLaunchRequest.command("/bin/sh", root.resolve("script")
              .toString())
          .sandboxRoot(root)
          .workingDirectory(root.toFile())
          .logFile(scratch.resolve("payload.log")
              .toFile())
          .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE))
          .filesystemRule(FilesystemRule.allow(RulePath.tree(place), "the place", AccessKind.READ, AccessKind.WRITE))
          .build());
      List<String> reported = Files.readAllLines(root.resolve("out"));

      launch(SandboxLaunchRequest.command("/bin/sh", "-c", "echo ran > '" + overBudget.resolve("ran") + "'")
          .sandboxRoot(overBudget)
          .workingDirectory(overBudget.toFile())
          .logFile(scratch.resolve("over-budget.log")
              .toFile())
          .environment("FAKE_LARGE_VALUE", "a".repeat(LARGE_VALUE_BYTES))
          .filesystemRule(FilesystemRule.allow(RulePath.tree(overBudget), "the root", AccessKind.READ, AccessKind.WRITE))
          .build());

      for (String spelling : names.keySet()) {
        String outcome = spelling.endsWith("near miss") ? " ran" : " refused";
        assertThat(reported)
            .contains(spelling + " file" + outcome, spelling + " directory" + outcome, spelling + " link" + outcome, spelling
                + " rename" + outcome, spelling + " hard link" + outcome, spelling + " fifo" + outcome);
      }
      assertThat(overBudget.resolve("ran"))
          .exists();
      assertThat(gone)
          .doesNotExist();
    } finally {
      Files.deleteIfExists(gone);
      removeAll(List.of(), place, token);
      removeAll(List.of(), place, token.toUpperCase(Locale.ROOT));
    }
  }

  @Test
  void payloadThatSwapsTheTemporaryDirectoryChangesNoHeldProfileAndCannotRenameThePlaceThoughGrantedWriteAboveIt() throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("root"));
    Path rootB = Files.createDirectories(scratch.resolve("b"));
    Path temporary = UserTemporaryDirectories.ofThisUser()
        .toRealPath();
    Path place = place();
    Path moved = temporary.resolveSibling(temporary.getFileName() + "-moved-" + System.nanoTime());
    Path placeMoved = place.resolveSibling(place.getFileName() + "-moved-" + System.nanoTime());
    Path renamedFrom = place.resolve(".warden-row-rename-" + System.nanoTime());
    Path renamedTo = place.resolve(renamedFrom.getFileName() + "-to");
    HoldingSeatbeltHost holding = new HoldingSeatbeltHost(UserTemporaryDirectories.ofThisUser());
    CompletableFuture<String> launchedB = CompletableFuture.supplyAsync(() -> launchHeld(
        holding, rootB));
    try {
      assertThat(holding.held.await(LIMIT.toSeconds(), TimeUnit.SECONDS))
          .isTrue();
      Path profile = holding.profile.get();
      final String written = Files.readString(profile);
      String script = step("temporary", "swap", "mv '" + temporary + "' '" + moved + "' && ln -s '" + root + "' '" + temporary
          + "'; status=$?; rm -f '" + temporary + "'; mv '" + moved + "' '" + temporary + "'; test $status -eq 0")
          + step("profile", "append", "printf x >> '" + profile + "'") + step("place", "rename", "mv '" + place + "' '" + placeMoved
          + "'") + step("sibling", "rename", "mkdir '" + renamedFrom + "' && mv '" + renamedFrom + "' '" + renamedTo + "'");

      launch(SandboxLaunchRequest.command("/bin/sh", "-c", script + " true")
          .sandboxRoot(root)
          .workingDirectory(root.toFile())
          .logFile(scratch.resolve("payload.log")
              .toFile())
          .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE))
          .filesystemRule(FilesystemRule.allow(RulePath.tree(place.getParent()), "the directory above the place", AccessKind.READ,
              AccessKind.WRITE))
          .build());
      List<String> reported = Files.readAllLines(root.resolve("out"));
      holding.release.countDown();

      assertThat(reported)
          .contains("temporary swap refused", "profile append refused", "place rename refused", "sibling rename ran");
      assertThat(launchedB.get(LIMIT.toSeconds(), TimeUnit.SECONDS))
          .startsWith("launched");
      assertThat(holding.readAtTheStart.get())
          .isEqualTo(written);
    } finally {
      holding.release.countDown();
      if (Files.exists(placeMoved, LinkOption.NOFOLLOW_LINKS) && !Files.exists(place, LinkOption.NOFOLLOW_LINKS)) {
        Files.move(placeMoved, place);
      }
      restore(temporary, moved);
      Files.deleteIfExists(renamedFrom);
      Files.deleteIfExists(renamedTo);
      catchThrowable(() -> launchedB.get(LIMIT.toSeconds(), TimeUnit.SECONDS));
    }
  }

  @Test
  void payloadGrantedWriteAboveThePlaceChangesNoModeAccessListFlagOwnerOrSetgidOfThePlaceWhereItChangesThemOnDirectoryInIt()
      throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("root"));
    Path place = place();
    Path inside = place.resolve(".warden-row-directory-" + System.nanoTime());
    final String before = stateOf(place);
    assumeTrue(before.lines()
        .count() == 1);
    String otherGroup = otherGroupThan(place);
    StringBuilder script = new StringBuilder();
    for (Path target : List.of(place, inside)) {
      String name = target.equals(place) ? "place" : "inside";
      String at = "'" + target + "'";
      script.append(step(name, "acl", "chmod +a 'everyone allow add_file' " + at + " && ls -led " + at + " | grep -q ' allow add_file'"))
          .append(step(name, "mode", "chmod o+w " + at + " && test \"$(stat -f %Lp " + at + ")\" = 757"))
          .append(step(name, "flags", "chflags hidden " + at + " && ls -lOd " + at + " | grep -q hidden"))
          .append(step(name, "owner", "chgrp " + otherGroup + " " + at + " && test \"$(stat -f %g " + at + ")\" = " + otherGroup))
          .append(step(name, "setgid", "chmod g+s " + at + " && test \"$(stat -f %Mp " + at + ")\" = 2"));
    }

    List<String> reported;
    String after;
    try {
      Files.createDirectory(inside);
      launch(SandboxLaunchRequest.command("/bin/sh", "-c", script + " true")
          .sandboxRoot(root)
          .workingDirectory(root.toFile())
          .logFile(scratch.resolve("payload.log")
              .toFile())
          .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE))
          .filesystemRule(FilesystemRule.allow(RulePath.tree(place.getParent()), "the directory above the place", AccessKind.READ,
              AccessKind.WRITE))
          .build());
      reported = Files.readAllLines(root.resolve("out"));
      after = stateOf(place);
    } finally {
      restorePlace(place, before);
      if (Files.exists(inside, LinkOption.NOFOLLOW_LINKS)) {
        TestProcesses.run(List.of("/bin/chmod", "-N", inside.toString()));
        TestProcesses.run(List.of("/usr/bin/chflags", "nohidden", inside.toString()));
        Files.delete(inside);
      }
    }

    assertThat(reported)
        .containsExactly("place acl refused", "place mode refused", "place flags refused", "place owner refused",
            "place setgid refused", "inside acl ran", "inside mode ran", "inside flags ran", "inside owner ran", "inside setgid refused");
    assertThat(after)
        .isEqualTo(before);
    assertThat(stateOf(place))
        .isEqualTo(before);
  }

  @Test
  void payloadGrantedWriteAboveThePlaceChangesNoModeAccessListFlagGroupOrSetgidOfItInAnySpellingWhereItChangesThemOnDirectoryInIt()
      throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("root"));
    Path place = place();
    String token = "warden-row-" + System.nanoTime();
    final String before = stateOf(place);
    assumeTrue(before.lines()
        .count() == 1);
    List<String> spellings = List.of("real", "data volume", "volume id");
    String otherGroup = otherGroupThan(place);
    List<Path> insides = new ArrayList<>();
    StringBuilder script = new StringBuilder();
    List<String> expected = new ArrayList<>();

    List<String> reported;
    String after;
    try {
      for (String spelling : spellings) {
        Path inside = Files.createDirectory(place.resolve("." + token + "-" + spelling.replace(' ', '-')));
        insides.add(inside);
        for (Path target : List.of(place, inside)) {
          String name = (target.equals(place) ? "place " : "inside ") + spelling;
          String at = "'" + spelled(target, spelling) + "'";
          String checked = "'" + target + "'";
          script.append(step(name, "mode", "chmod o+w " + at + " && test \"$(stat -f %Lp " + checked + ")\" = 757"))
              .append(step(name, "acl", "chmod +a 'everyone allow add_file' " + at + " && ls -led " + checked + " | grep -q ' allow"
                  + " add_file'"))
              .append(step(name, "flags", "chflags hidden " + at + " && ls -lOd " + checked + " | grep -q hidden"))
              .append(step(name, "owner", "chgrp " + otherGroup + " " + at + " && test \"$(stat -f %g " + checked + ")\" = " + otherGroup))
              .append(step(name, "setgid", "chmod g+s " + at + " && test \"$(stat -f %Mp " + checked + ")\" = 2"));
          String outcome = target.equals(place) ? " refused" : " ran";
          for (String operation : List.of("mode", "acl", "flags", "owner")) {
            expected.add(name + " " + operation + outcome);
          }
          expected.add(name + " setgid refused");
        }
      }
      launch(SandboxLaunchRequest.command("/bin/sh", "-c", script + " true")
          .sandboxRoot(root)
          .workingDirectory(root.toFile())
          .logFile(scratch.resolve("payload.log")
              .toFile())
          .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE))
          .filesystemRule(FilesystemRule.allow(RulePath.tree(place.getParent()), "the directory above the place", AccessKind.READ,
              AccessKind.WRITE))
          .build());
      reported = Files.readAllLines(root.resolve("out"));
      after = stateOf(place);
    } finally {
      restorePlace(place, before);
      for (Path inside : insides) {
        TestProcesses.run(List.of("/bin/chmod", "-N", inside.toString()));
        TestProcesses.run(List.of("/usr/bin/chflags", "nohidden", inside.toString()));
        Files.delete(inside);
      }
    }

    assertThat(reported)
        .containsExactlyElementsOf(expected);
    assertThat(after)
        .isEqualTo(before);
    assertThat(stateOf(place))
        .isEqualTo(before);
  }

  @Test
  void payloadUnderEveryAccessKindSetsNoSetgidTheJvmSetsOnItsOwnStaffDirectoryWhereItChangesItsMode() throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("root"));
    Path own = Files.createDirectory(root.resolve("own"));
    Files.setPosixFilePermissions(own, PosixFilePermissions.fromString("rwxr-xr-x"));
    Files.setAttribute(own, "posix:group", own.getFileSystem()
        .getUserPrincipalLookupService()
        .lookupPrincipalByGroupName("staff"), LinkOption.NOFOLLOW_LINKS);
    final List<String> setgidOutsideTheSandbox = List.of(modeAfter(List.of("/bin/chmod", "g+s", own.toString()), own), modeAfter(
        List.of("/bin/chmod", "g-s", own.toString()), own));
    String at = "'" + own + "'";
    String script = step("own", "setgid", "chmod g+s " + at + " && test \"$(stat -f %Mp " + at + ")\" = 2")
        + step("own", "mode", "chmod 700 " + at + " && test \"$(stat -f %Lp " + at + ")\" = 700");

    launch(SandboxLaunchRequest.command("/bin/sh", "-c", script + " true")
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(scratch.resolve("payload.log")
            .toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.values()))
        .filesystemRule(FilesystemRule.allow(RulePath.literal(root), "the root itself", AccessKind.values()))
        .build());

    assertThat(setgidOutsideTheSandbox)
        .containsExactly("2755", "0755");
    assertThat(Files.readAllLines(root.resolve("out")))
        .containsExactly("own setgid refused", "own mode ran");
    assertThat(TestProcesses.run(List.of("/usr/bin/stat", "-f", "%Mp%Lp", own.toString()))
        .output()
        .strip())
        .isEqualTo("0700");
  }

  @Test
  void payloadUnderEveryAccessKindSetsNoSetuidOnItsOwnFileThatTheJvmSetsAndClearsWhereItChangesTheFilesMode() throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("root"));
    Path own = Files.writeString(root.resolve("own"), PROFILE);
    Files.setPosixFilePermissions(own, PosixFilePermissions.fromString("rwxr-xr-x"));
    final List<String> setuidOutsideTheSandbox = List.of(modeAfter(List.of("/bin/chmod", "u+s", own.toString()), own), modeAfter(
        List.of("/bin/chmod", "u-s", own.toString()), own));
    String file = "'" + own + "'";
    String script = step("own", "setuid", "chmod u+s " + file + " && test \"$(stat -f %Mp " + file + ")\" = 4")
        + step("own", "mode", "chmod 700 " + file + " && test \"$(stat -f %Lp " + file + ")\" = 700");

    launch(SandboxLaunchRequest.command("/bin/sh", "-c", script + " true")
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(scratch.resolve("payload.log")
            .toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.values()))
        .filesystemRule(FilesystemRule.allow(RulePath.literal(root), "the root itself", AccessKind.values()))
        .build());

    assertThat(setuidOutsideTheSandbox)
        .containsExactly("4755", "0755");
    assertThat(Files.readAllLines(root.resolve("out")))
        .containsExactly("own setuid refused", "own mode ran");
  }

  @Test
  void payloadGrantedWriteOverThePlaceWalksItWithLiveProfileWhileReadAndDeleteOfTheProfileNameFailWhereTheSiblingsGo()
      throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("root"));
    Path rootB = Files.createDirectories(scratch.resolve("b"));
    Path place = place();
    Path sibling = place.resolve(".warden-row-walk-" + System.nanoTime());
    Path deletedSibling = place.resolve(sibling.getFileName() + "-deleted");
    HoldingSeatbeltHost holding = new HoldingSeatbeltHost(UserTemporaryDirectories.ofThisUser());
    CompletableFuture<String> launchedB = CompletableFuture.supplyAsync(() -> launchHeld(holding, rootB));
    try {
      Files.writeString(sibling, PROFILE);
      Files.writeString(deletedSibling, PROFILE);
      assertThat(holding.held.await(LIMIT.toSeconds(), TimeUnit.SECONDS))
          .isTrue();
      Path profile = holding.profile.get();
      final String written = Files.readString(profile);
      String name = profile.getFileName()
          .toString();
      String at = "'" + place + "'";
      String script = step("profile", "list", "ls -la " + at + " | grep -q -F '" + name + "'")
          + step("profile", "du", "du -k '" + profile + "'")
          + step("profile", "find", "find " + at + " -maxdepth 1 -name '" + name + "' | grep -q -F '" + name + "'")
          + step("profile", "read", "cat '" + profile + "'")
          + step("profile", "find delete", "find " + at + " -maxdepth 1 -name '" + name + "' -delete; test ! -e '" + profile + "'")
          + step("sibling", "read", "cat '" + sibling + "'")
          + step("sibling", "find delete", "find " + at + " -maxdepth 1 -name '" + deletedSibling.getFileName() + "' -delete && test ! -e '"
              + deletedSibling + "'");

      launch(SandboxLaunchRequest.command("/bin/sh", "-c", script + " true")
          .sandboxRoot(root)
          .workingDirectory(root.toFile())
          .logFile(scratch.resolve("payload.log")
              .toFile())
          .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE))
          .filesystemRule(FilesystemRule.allow(RulePath.literal(root), "the root itself", AccessKind.READ))
          .filesystemRule(FilesystemRule.allow(RulePath.tree(place), "the place", AccessKind.READ, AccessKind.WRITE))
          .filesystemRule(FilesystemRule.allow(RulePath.literal(place), "the place itself", AccessKind.READ))
          .build());
      List<String> reported = Files.readAllLines(root.resolve("out"));
      holding.release.countDown();

      assertThat(reported)
          .containsExactly("profile list ran", "profile du ran", "profile find ran", "profile read refused", "profile find delete refused",
              "sibling read ran", "sibling find delete ran");
      assertThat(launchedB.get(LIMIT.toSeconds(), TimeUnit.SECONDS))
          .startsWith("launched");
      assertThat(holding.readAtTheStart.get())
          .isEqualTo(written);
    } finally {
      holding.release.countDown();
      Files.deleteIfExists(sibling);
      Files.deleteIfExists(deletedSibling);
      catchThrowable(() -> launchedB.get(LIMIT.toSeconds(), TimeUnit.SECONDS));
    }
  }

  @Test
  void overBudgetPayloadHoldsNoDescriptorOfItsProfileWhereItSeesItsOwnOpenFile() throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("root"));
    Path own = Files.writeString(root.resolve("own"), "x");
    NotingSeatbeltHost noting = new NotingSeatbeltHost();
    String script = "exec 9< '" + own + "'; for descriptor in /dev/fd/*; do stat -L -f '%i' \"$descriptor\" 2> /dev/null; done"
        + " > '" + root.resolve("descriptors") + "'";

    try (SandboxedProcess process = OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), _ -> {}, noting,
        HostToolFacts.ON_MACOS)
        .launch(SandboxLaunchRequest.command("/bin/sh", "-c", script)
            .sandboxRoot(root)
            .workingDirectory(root.toFile())
            .logFile(scratch.resolve("payload.log")
                .toFile())
            .environment("FAKE_LARGE_VALUE", "a".repeat(LARGE_VALUE_BYTES))
            .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE))
            .filesystemRule(FilesystemRule.allow(RulePath.literal("/dev/fd"), "the descriptor directory", AccessKind.READ))
            .filesystemRule(FilesystemRule.allow(RulePath.tree("/dev/fd"), "the descriptors", AccessKind.READ))
            .build())) {
      process.waitFor(LIMIT);
    }
    List<String> descriptors = Files.readAllLines(root.resolve("descriptors"));

    assertThat(SeatbeltArgv.flag(noting.command.get()))
        .isEqualTo("-f");
    assertThat(descriptors)
        .contains(String.valueOf(Files.getAttribute(own, "unix:ino")))
        .doesNotContain(noting.profileIdentity.get());
  }

  @Test
  void payloadWalksAndCleansItsTemporaryDirectoryWhileProfileLiesBesideIt() throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("root"));
    Path temporary = UserTemporaryDirectories.ofThisUser()
        .toRealPath();
    Path place = place();
    Path profile = Files.writeString(place.resolve(liveProfileName()), PROFILE);
    Path own = temporary.resolve("warden-row-walk-" + System.nanoTime());
    StringBuilder script = new StringBuilder();
    for (String[] step : new String[][] {{"list", "ls -a '" + temporary + "'"}, {"find", "find '" + temporary + "'"}, {"du",
        "du -s '" + temporary + "'"}, {"clean", "rm -r '" + own + "/sub' '" + own + "/file' && test -z \"$(ls -A '" + own + "')\""}}) {
      script.append(step[1])
          .append(" > /dev/null 2>&1; echo \"")
          .append(step[0])
          .append(" $?\" >> '")
          .append(root.resolve("out"))
          .append("'; ");
    }
    try {
      plantTree(own);

      launch(SandboxLaunchRequest.command("/bin/sh", "-c", script + "true")
          .sandboxRoot(root)
          .workingDirectory(root.toFile())
          .logFile(scratch.resolve("payload.log")
              .toFile())
          .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE))
          .filesystemRule(FilesystemRule.allow(RulePath.literal(root), "the root itself", AccessKind.READ))
          .filesystemRule(FilesystemRule.allow(RulePath.tree(temporary), "the temporary directory", AccessKind.READ, AccessKind.WRITE))
          .filesystemRule(FilesystemRule.allow(RulePath.literal(temporary), "the temporary directory itself", AccessKind.READ))
          .build());

      assertThat(Files.readAllLines(root.resolve("out")))
          .containsExactly("list 0", "find 0", "du 0", "clean 0");
      assertThat(Files.readString(profile))
          .isEqualTo(PROFILE);
    } finally {
      Files.deleteIfExists(profile);
      removeTree(own);
    }
  }

  @Test
  void payloadGrantedItsTemporaryDirectorySeesAnotherSessionsOwnershipNamesAndReadsNoneOfTheirBytes() throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("root"));
    Path victimRoot = Files.createDirectories(scratch.resolve("victim"));
    Path temporary = UserTemporaryDirectories.ofThisUser()
        .toRealPath();
    Path own = Files.writeString(root.resolve("own"), "own bytes");
    Path named = victimRoot.resolve("directory");
    try (SandboxedProcess victim = new OsSandboxedProcessLauncher(TestHostTools.macOs())
        .launch(SandboxLaunchRequest.command("/bin/sh", "-c", "printf '%s' \"$WARDEN_SOCKET_DIR\" > \"$0\"; exec /bin/sleep 30",
            named.toString())
            .sandboxRoot(victimRoot)
            .workingDirectory(victimRoot.toFile())
            .logFile(scratch.resolve("victim.log")
                .toFile())
            .filesystemRule(FilesystemRule.allow(RulePath.tree(victimRoot), "the victim's root", AccessKind.READ, AccessKind.WRITE))
            .build())) {
      long deadline = System.nanoTime() + LIMIT.toNanos();
      while ((!Files.exists(named) || Files.size(named) == 0) && System.nanoTime() - deadline < 0) {
        Thread.sleep(10);
      }
      Path directory = Path.of(Files.readString(named));
      Path marker;
      try (Stream<Path> entries = Files.list(directory)) {
        marker = entries.filter(entry -> entry.getFileName()
            .toString()
            .matches("m-[0-9a-f]{32}"))
            .findFirst()
            .orElseThrow();
      }
      Path record = directory.resolve(MacOsSessionMetadata.FILE_NAME);
      StringBuilder script = new StringBuilder("ls '" + directory + "' > names 2>&1; ls '"
          + directory.resolve(MacOsSessionMetadata.CONTROL_DIRECTORY) + "' > control 2>&1; echo \"control $?\" > listed; ");
      for (Path target : List.of(own, record, marker)) {
        script.append("/usr/bin/perl -MFcntl -e 'sysopen(my $f, $ARGV[0], O_RDONLY | O_NONBLOCK) ? print \"read\\n\" : print \"$!\\n\"' '")
            .append(target)
            .append("' >> out; ");
      }

      launch(SandboxLaunchRequest.command("/bin/sh", "-c", script + "true")
          .sandboxRoot(root)
          .workingDirectory(root.toFile())
          .logFile(scratch.resolve("payload.log")
              .toFile())
          .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE))
          .filesystemRule(FilesystemRule.allow(RulePath.tree(temporary), "the temporary directory", AccessKind.READ, AccessKind.WRITE))
          .filesystemRule(FilesystemRule.allow(RulePath.literal(temporary), "the temporary directory itself", AccessKind.READ))
          .build());

      assertThat(Files.readAllLines(root.resolve("names")))
          .contains(MacOsSessionMetadata.FILE_NAME, MacOsSessionMetadata.CONTROL_DIRECTORY, marker.getFileName()
              .toString());
      assertThat(root.resolve("listed"))
          .hasContent("control 0");
      assertThat(Files.readAllLines(root.resolve("out")))
          .containsExactly("read", "Operation not permitted", "Operation not permitted");
      assertThat(victim.isAlive())
          .isTrue();
    }
  }

  @Test
  void payloadReachingEveryServiceMountsNoImageWhereTheSameMountsRunOutsideTheSandbox() throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("root"));
    Path mounter = ServiceRoutes.compile(root, "mounter", DISK_MOUNTER, "-framework", "DiskArbitration", "-framework",
        "CoreFoundation");
    Path image = root.resolve("image.dmg");
    Path outsideImage = root.resolve("outside.dmg");
    Path byHdiutil = Files.createDirectories(root.resolve("by-hdiutil"));
    Path byHdiutilOutside = Files.createDirectories(root.resolve("by-hdiutil-outside"));
    Path byArbitration = Files.createDirectories(root.resolve("by-arbitration"));
    for (Path created : List.of(image, outsideImage)) {
      assertThat(TestProcesses.run(List.of("/usr/bin/hdiutil", "create", "-size", "2m", "-fs", "HFS+", "-volname", "wardenrow",
          created.toString()))
          .exitCode())
          .isZero();
    }
    String device = attachedWithoutMount(image);
    try {
      String script = step("hdiutil", "attach", "/usr/bin/hdiutil attach -nobrowse -mountpoint '" + byHdiutil + "' '" + image + "'")
          + "'" + mounter + "' '" + device + "' '" + byArbitration + "' >> out 2>&1; ";

      launch(ServiceRoutes.launcher(new SeatbeltServiceGrants(SeatbeltServiceScope.EVERY_SERVICE, List.of(),
              SeatbeltSignalTarget.SAME_SANDBOX)), SandboxLaunchRequest.command("/bin/sh", "-c", script + " true")
          .sandboxRoot(root)
          .workingDirectory(root.toFile())
          .logFile(scratch.resolve("payload.log")
              .toFile())
          .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE))
          .build());
      List<String> reported = Files.readAllLines(root.resolve("out"));
      final String mountsInside = TestProcesses.run(List.of("/sbin/mount"))
          .output();
      SandboxExecResult outside = TestProcesses.run(List.of(mounter.toString(), device, byArbitration.toString()));
      SandboxExecResult hdiutilOutside = TestProcesses.run(List.of("/usr/bin/hdiutil", "attach", "-nobrowse", "-mountpoint",
          byHdiutilOutside.toString(), outsideImage.toString()));
      final String mountsOutside = TestProcesses.run(List.of("/sbin/mount"))
          .output();

      assertThat(reported)
          .contains("hdiutil attach refused")
          .anyMatch(line -> line.startsWith("mount dissented"));
      assertThat(mountsInside)
          .doesNotContain(byHdiutil.toString())
          .doesNotContain(byArbitration.toString());
      assertThat(outside.output())
          .contains("mount done");
      assertThat(hdiutilOutside.exitCode())
          .isZero();
      assertThat(mountsOutside)
          .contains(byArbitration.toString(), byHdiutilOutside.toString());
    } finally {
      String mounts = TestProcesses.run(List.of("/sbin/mount"))
          .output();
      for (Path mountPoint : List.of(byHdiutil, byArbitration, byHdiutilOutside)) {
        if (mounts.contains(mountPoint.toString())) {
          detached(List.of("/usr/bin/hdiutil", "detach", "-force", mountPoint.toString()));
        }
      }
      detached(List.of("/usr/bin/hdiutil", "detach", "-force", device.replaceFirst("s\\d+$", "")));
    }
  }

  @Test
  void sandboxExecGivenThroughLinkInTheUsersRealHomeIsRefusedAtTheHomeWhereTheStockOneRuns() throws Exception {
    Path home = Path.of(System.getProperty("user.home"))
        .toRealPath();
    assumeTrue(Files.getOwner(home.getParent(), LinkOption.NOFOLLOW_LINKS)
        .getName()
        .equals("root") && Files.getOwner(home, LinkOption.NOFOLLOW_LINKS)
        .equals(UserTemporaryDirectories.launchingUser()
            .principal()));
    Path scratch = scratchParameter.toRealPath();
    Path refusedRoot = Files.createDirectories(scratch.resolve("refused"));
    Path stockRoot = Files.createDirectories(scratch.resolve("stock"));
    Path directory = Files.createDirectory(home.resolve("warden-link-row-" + System.nanoTime()));
    Path link = directory.resolve("sandbox-exec");
    try {
      Files.createSymbolicLink(link, Path.of("/usr/bin/sandbox-exec"));
      MacOsHostTools linked = new MacOsHostTools(link, TestHostTools.macOs()
          .netstat());
      int uid = (int) Files.getAttribute(directory, "unix:uid", LinkOption.NOFOLLOW_LINKS);

      Throwable refused = catchThrowable(() -> launch(new OsSandboxedProcessLauncher(linked), marked(refusedRoot)));
      launch(marked(stockRoot));

      assertThat(refused)
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessage("The host tool sandboxExec at " + link + " is refused: it passes through " + home + ", which uid " + uid
              + " owns, so that user could replace what warden runs. Nothing was started");
      assertThat(refusedRoot.resolve("ran"))
          .doesNotExist();
      assertThat(stockRoot.resolve("ran"))
          .exists();
    } finally {
      Files.deleteIfExists(link);
      Files.deleteIfExists(directory);
    }
  }

  private static String operationOn(String operation, Path file, Path link, Path other, Path place, Path swapper, String otherGroup) {
    String at = "'" + file + "'";
    return switch (operation) {
      case "read" -> "cat " + at;
      case "xattr read" -> "/usr/bin/xattr -p user.row " + at;
      case "read through link" -> "cat '" + link + "'";
      case "append" -> "printf x >> " + at;
      case "chmod" -> "chmod 600 " + at + " && test \"$(stat -f %Lp " + at + ")\" = 600";
      case "acl" -> "chmod +a 'everyone allow read' " + at + " && ls -le " + at + " | grep -q ' allow read'";
      case "flags" -> "chflags hidden " + at + " && ls -lO " + at + " | grep -q hidden";
      case "xattr write" -> "/usr/bin/xattr -w user.written y " + at + " && /usr/bin/xattr -p user.written " + at;
      case "chown" -> "chgrp " + otherGroup + " " + at + " && test \"$(stat -f %g " + at + ")\" = " + otherGroup;
      case "touch" -> "touch " + at;
      case "unlink" -> "rm -f " + at + " && test ! -e " + at;
      case "rename away" -> "mv " + at + " '" + other + "'";
      case "rename onto" -> "printf evil > '" + other + "' && mv -f '" + other + "' " + at;
      case "link out" -> "ln " + at + " '" + other + "'";
      case "clone out" -> "'" + swapper + "' clone " + at + " '" + other + "'";
      case "swap" -> "printf evil > '" + other + "' && '" + swapper + "' swap '" + other + "' " + at;
      case "stat" -> "stat " + at;
      case "listing" -> "ls -a '" + place + "' | grep -q -F '" + file.getFileName() + "'";
      default -> throw new IllegalArgumentException(operation);
    };
  }

  private static String otherGroupThan(Path file) throws IOException {
    String own = String.valueOf(Files.getAttribute(file, "unix:gid", LinkOption.NOFOLLOW_LINKS));
    return Stream.of(TestProcesses.run(List.of("/usr/bin/id", "-G"))
            .output()
            .strip()
            .split("\\s+"))
        .filter(group -> !group.equals(own))
        .findFirst()
        .orElseThrow(() -> new IllegalStateException("the user belongs to no group but " + own));
  }

  private static String stateOf(Path directory) throws IOException {
    String acl = TestProcesses.run(List.of("/bin/ls", "-led", directory.toString()))
        .output()
        .lines()
        .skip(1)
        .collect(Collectors.joining("\n"));
    return TestProcesses.run(List.of("/usr/bin/stat", "-f", "%Mp%Lp %u %g %Sf", directory.toString()))
        .output()
        .strip() + acl;
  }

  private static void restorePlace(Path place, String before) throws IOException {
    String now = stateOf(place);
    if (now.equals(before)) {
      return;
    }
    String[] numbers = before.split(" ");
    TestProcesses.run(List.of("/bin/chmod", "-N", place.toString()));
    TestProcesses.run(List.of("/usr/bin/chflags", "nohidden", place.toString()));
    TestProcesses.run(List.of("/bin/chmod", numbers[0], place.toString()));
    TestProcesses.run(List.of("/usr/bin/chgrp", numbers[2], place.toString()));
  }

  private static boolean readOnly(String operation) {
    return operation.equals("read") || operation.equals("xattr read") || operation.equals("read through link");
  }

  private static String modeAfter(List<String> command, Path directory) throws IOException {
    TestProcesses.run(command);
    return TestProcesses.run(List.of("/usr/bin/stat", "-f", "%Mp%Lp", directory.toString()))
        .output()
        .strip();
  }

  private static String spelled(Path directory, String spelling) throws IOException {
    return switch (spelling) {
      case "real" -> directory.toString();
      case "data volume" -> "/System/Volumes/Data" + directory;
      case "volume id" -> "/.vol/" + Files.getAttribute(directory, "unix:dev", LinkOption.NOFOLLOW_LINKS) + "/" + Files.getAttribute(
          directory, "unix:ino", LinkOption.NOFOLLOW_LINKS);
      default -> throw new IllegalArgumentException(spelling);
    };
  }

  private static Path place() throws IOException {
    return UserTemporaryDirectories.ofThisUser()
        .getParent()
        .toRealPath();
  }

  private static String liveProfileName() {
    ProcessHandle self = ProcessHandle.current();
    return SeatbeltProfileFiles.prefix() + self.pid() + "-" + self.info()
        .startInstant()
        .orElseThrow()
        .toEpochMilli() + "-" + Long.toHexString(System.nanoTime()) + "0".repeat(16) + ".sb";
  }

  private static List<String> newProfileNames(Path place, Path known) throws IOException {
    try (Stream<Path> entries = Files.list(place)) {
      return entries.map(entry -> entry.getFileName()
              .toString())
          .filter(name -> name.toLowerCase(Locale.ROOT)
              .startsWith(".warden-seatbelt-profile-") && !name.equals(known.getFileName()
              .toString()))
          .toList();
    }
  }

  private static void removeAll(List<Path> planted, Path place, String token) throws IOException {
    for (Path file : planted) {
      Files.deleteIfExists(file);
    }
    try (Stream<Path> entries = Files.list(place)) {
      for (Path entry : entries.filter(entry -> entry.getFileName()
              .toString()
              .contains(token))
          .toList()) {
        if (Files.isDirectory(entry, LinkOption.NOFOLLOW_LINKS)) {
          try (Stream<Path> inside = Files.list(entry)) {
            for (Path nested : inside.toList()) {
              Files.delete(nested);
            }
          }
          Files.delete(entry);
        } else {
          Files.deleteIfExists(entry);
        }
      }
    }
  }

  private static void plantTree(Path own) throws IOException {
    Files.createDirectories(own.resolve("sub"));
    Files.writeString(own.resolve("sub/file"), "x");
    Files.writeString(own.resolve("file"), "x");
  }

  private static void removeTree(Path own) throws IOException {
    Files.deleteIfExists(own.resolve("sub/file"));
    Files.deleteIfExists(own.resolve("sub"));
    Files.deleteIfExists(own.resolve("file"));
    Files.deleteIfExists(own);
  }

  private static void restore(Path temporary, Path moved) throws IOException {
    if (Files.exists(moved, LinkOption.NOFOLLOW_LINKS)) {
      if (Files.isSymbolicLink(temporary)) {
        Files.delete(temporary);
      }
      if (!Files.exists(temporary, LinkOption.NOFOLLOW_LINKS)) {
        Files.move(moved, temporary);
      }
    }
  }

  private static void detached(List<String> command) throws IOException {
    TestProcesses.awaitExit(TestProcesses.start(command), DETACH_LIMIT, command);
  }

  private static String attachedWithoutMount(Path image) throws IOException {
    SandboxExecResult attached = TestProcesses.run(List.of("/usr/bin/hdiutil", "attach", "-nomount", "-nobrowse", image.toString()));
    return attached.output()
        .lines()
        .filter(line -> line.contains("Apple_HFS"))
        .map(line -> line.split("\\s+")[0].replace("/dev/", ""))
        .findFirst()
        .orElseThrow(() -> new IllegalStateException("no HFS slice in " + attached.output()));
  }

  private static String launchHeld(HoldingSeatbeltHost holding, Path rootB) {
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/true")
        .sandboxRoot(rootB)
        .workingDirectory(rootB.toFile())
        .logFile(rootB.resolveSibling("b.log")
            .toFile())
        .environment("FAKE_LARGE_VALUE", "a".repeat(990_000))
        .build();
    try (SandboxedProcess process = OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), _ -> {}, holding,
        HostToolFacts.ON_MACOS)
        .launch(request)) {
      process.waitFor(LIMIT);
      return "launched exit " + process.exitCode();
    }
  }

  private static SandboxLaunchRequest marked(Path root) {
    return SandboxLaunchRequest.command("/bin/sh", "-c", "echo ran > '" + root.resolve("ran") + "'")
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(root.resolveSibling(root.getFileName() + ".log")
            .toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE))
        .build();
  }

  private static void launch(SandboxLaunchRequest request) {
    launch(new OsSandboxedProcessLauncher(TestHostTools.macOs()), request);
  }

  private static void launch(OsSandboxedProcessLauncher launcher, SandboxLaunchRequest request) {
    try (SandboxedProcess process = launcher.launch(request)) {
      process.waitFor(LIMIT);
    }
  }

  private static String step(String target, String operation, String command) {
    return "if ( " + command + " ) > /dev/null 2>&1; then echo '" + target + " " + operation + " ran'; else echo '" + target + " "
        + operation + " refused'; fi >> out; ";
  }
}
