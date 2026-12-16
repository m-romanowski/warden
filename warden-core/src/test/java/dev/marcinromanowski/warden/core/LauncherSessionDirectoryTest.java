package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class LauncherSessionDirectoryTest {

  private static final String NATIVE_ACCESS_REFUSAL = "warden reads the launching process's uid through the foreign function"
      + " API, to check who owns its session directory, and needs native access, which this JVM does not grant it. Start the JVM"
      + " with --enable-native-access=ALL-UNNAMED. It is needed under --illegal-native-access=allow too, which grants no access"
      + " warden can see. An executable jar may declare Enable-Native-Access: ALL-UNNAMED in its manifest instead, and a module"
      + " layer you create can grant it with ModuleLayer.Controller.enableNativeAccess.";

  @TempDir
  private Path temporary;

  @ParameterizedTest(name = "{0}")
  @CsvSource({"-Dsession.directory=plain,false", "--illegal-native-access=allow,false", "--enable-native-access=ALL-UNNAMED,true"})
  void theSessionDirectoryRefusesWithoutNativeAccessBeforeItsFirstRestrictedCall(String started, boolean granted)
      throws IOException {
    Path root = temporary.toRealPath();
    var result = TestProcesses.run(List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), started, "-cp", System.getProperty("java.class.path"), SessionDirectoryNativeAccessMain.class.getName(),
        root.toString()));

    assertThat("exit " + result.exitCode() + "\n" + result.output())
        .isEqualTo(String.join("\n", "exit 0", "native access before " + granted, granted ? "made" : "refused " + NATIVE_ACCESS_REFUSAL,
            "swept " + granted, "native access after " + granted, "sessions 0") + "\n");
  }

  @Test
  void unsignedOwnerUidsUseTheFullThirtyTwoBitRange() {
    for (long uid : List.of(0L, 501L, 2_147_483_648L, 4_294_967_294L, 4_294_967_295L)) {
      assertThat(LauncherSessionDirectory.uidMatchesProcess((int) uid, uid))
          .isTrue();
    }
    assertThat(LauncherSessionDirectory.uidMatchesProcess(-2, 501L))
        .isFalse();
  }

  @Test
  void concurrentFirstLaunchesAgreeOnTheSameProtectedDirectory() throws Exception {
    Path root = temporary.toRealPath();
    CountDownLatch start = new CountDownLatch(1);
    try (var pool = Executors.newFixedThreadPool(16)) {
      List<Future<Path>> results = new ArrayList<>();
      for (int index = 0; index < 16; index++) {
        results.add(pool.submit(() -> {
          start.await();
          return LauncherSessionDirectory.prepare(root, new StubDirectoryAcl());
        }));
      }
      start.countDown();
      Set<Path> distinct = new HashSet<>();
      for (Future<Path> result : results) {
        distinct.add(result.get());
      }
      assertThat(distinct)
          .containsExactly(root.resolve(LauncherSessionDirectory.NAME));
    }
  }

  @Test
  void theProcessUidOwnsTheDirectoryRegardlessOfTheUserNameProperty() throws IOException {
    Path root = temporary.toRealPath();
    String previous = System.getProperty("user.name");
    try {
      System.setProperty("user.name", "warden-user-name-is-not-a-principal");
      try (ClosingDirectory directory = new ClosingDirectory(LauncherSessionDirectory.create(
          root, new StubDirectoryAcl()))) {
        assertThat(Files.getAttribute(directory.path(), "unix:uid"))
            .isEqualTo(Files.getAttribute(root, "unix:uid"));
      }
      try (var entries = Files.list(root.resolve(LauncherSessionDirectory.NAME))) {
        assertThat(entries.toList())
            .isEmpty();
      }
    } finally {
      System.setProperty("user.name", previous);
    }
  }

  @Test
  void theParentReplacedAfterVerificationRefusesAndRemovesTheDirectoryCreatedInItsTarget() throws IOException {
    Path root = temporary.toRealPath();
    Path target = Files.createDirectory(root.resolve("elsewhere"));
    Path parent = root.resolve(LauncherSessionDirectory.NAME);
    HookedDirectoryAcl acl = new HookedDirectoryAcl(new StubDirectoryAcl());
    AtomicBoolean replaced = new AtomicBoolean();
    acl.afterRead = path -> {
      if (path.equals(parent) && replaced.compareAndSet(false, true)) {
        try {
          Files.delete(path);
          Files.createSymbolicLink(path, target);
        } catch (IOException failure) {
          throw new UncheckedIOException(failure);
        }
      }
    };

    assertThatThrownBy(() -> LauncherSessionDirectory.create(root, acl))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("no longer has its verified parent");
    try (var entries = Files.list(target)) {
      assertThat(entries.toList())
          .isEmpty();
    }
  }

  @Test
  void theRealParentMustMatchEvenIfTheReplacementWouldBeRepairedDuringFinalVerification() throws IOException {
    Path root = temporary.toRealPath();
    Path target = Files.createDirectory(root.resolve("elsewhere"));
    Path parent = LauncherSessionDirectory.prepare(root, new StubDirectoryAcl());
    Files.delete(parent);
    Files.createSymbolicLink(parent, target);

    assertThatThrownBy(() -> SessionSocketDirectory.create(parent, _ -> {
      try {
        Files.delete(parent);
        Files.createDirectory(parent, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        LauncherSessionDirectory.verify(parent, new StubDirectoryAcl());
      } catch (IOException failure) {
        throw new UncheckedIOException(failure);
      }
    }))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("no longer has its verified parent");
    try (var entries = Files.list(target)) {
      assertThat(entries.toList())
          .isEmpty();
    }
  }

  @Test
  void theParentIsVerifiedAgainAfterTheSessionDirectoryIsCreated() throws IOException {
    Path root = temporary.toRealPath();
    Path parent = root.resolve(LauncherSessionDirectory.NAME);
    List<Path> created = new ArrayList<>();
    HookedDirectoryAcl acl = new HookedDirectoryAcl(new StubDirectoryAcl());
    acl.beforeClear = directory -> {
      created.add(directory);
      try {
        Files.setPosixFilePermissions(parent, PosixFilePermissions.fromString("rwxr-xr-x"));
      } catch (IOException failure) {
        throw new UncheckedIOException(failure);
      }
    };

    assertThatThrownBy(() -> LauncherSessionDirectory.create(root, acl))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("mode 0700");
    assertThat(created)
        .singleElement()
        .satisfies(path -> assertThat(path)
        .doesNotExist());
  }

  @Test
  void aclEntriesAreRefusedEvenWhenTheModeIsOwnerOnly() throws IOException {
    Path root = temporary.toRealPath();
    Path parent = Files.createDirectory(root.resolve(LauncherSessionDirectory.NAME),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
    StubDirectoryAcl acl = new StubDirectoryAcl();
    acl.entries.add(parent);

    assertThatThrownBy(() -> LauncherSessionDirectory.prepare(root, acl))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("no ACL entries");
    try (var entries = Files.list(parent)) {
      assertThat(entries.toList())
          .isEmpty();
    }
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void parentReplacedBeforeTheCheckLeavesNoProfilePathToRedirectSinceTheProfileTravelsAsText() throws IOException {
    Path root = Files.createDirectory(temporary.resolve("launcher"))
        .toRealPath();
    Path elsewhere = Files.createDirectory(temporary.resolve("elsewhere"),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwxrwxrwx")))
        .toRealPath();
    Path parent = root.resolve(LauncherSessionDirectory.NAME);
    Path moved = root.resolve("moved-away");
    AtomicReference<SeatbeltCommand> checked = new AtomicReference<>();
    OsSandboxedProcessLauncher launcher = MacOsLaunchers.of(_ -> {}, root, profile -> {
      try {
        Files.move(parent, moved);
        Files.createSymbolicLink(parent, elsewhere);
      } catch (IOException failure) {
        throw new UncheckedIOException(failure);
      }
      return profile;
    }, (profile, directory, timeout) -> {
      checked.set(profile);
      throw new SandboxEstablishmentException("review stops before the start");
    }, (_, _, _, _, enroll) -> new StubProcess(), new StubDirectoryAcl());

    assertThatThrownBy(() -> launcher.launch(SandboxLaunchRequest.command("/usr/bin/true")
        .sandboxRoot(temporary)
        .workingDirectory(temporary.toFile())
        .logFile(temporary.resolve("launch.log")
            .toFile())
        .build()))
        .hasMessageContaining("review stops before the start");
    assertThat(checked.get()
        .flag())
        .isEqualTo(SeatbeltCommand.PROFILE_TEXT);
    assertThat(checked.get()
        .profile())
        .startsWith("(version 1)");
    try (var listed = Files.list(elsewhere)) {
      assertThat(listed)
          .isEmpty();
    }
  }
}
