package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

@KernelTest
@EnabledOnOs(OS.MAC)
class SessionSocketDirectoryVerificationEnforcementTest {

  private static final String INHERIT =
      "everyone allow list,search,add_file,add_subdirectory,delete_child,file_inherit,directory_inherit";

  private Path root;

  @BeforeEach
  void prepare() throws IOException {
    root = Files.createTempDirectory(Path.of("/private/tmp"), "wav")
        .toRealPath();
  }

  @AfterEach
  void removeOnlyTheAclAndFilesThisTestCreated() throws IOException {
    assertThat(TestProcesses.run(List.of("/bin/chmod", "-R", "-N", root.toString()))
        .exitCode())
        .isZero();
    try (var paths = Files.walk(root)) {
      for (Path path : paths.sorted(Comparator.reverseOrder())
          .toList()) {
        Files.deleteIfExists(path);
      }
    }
  }

  @Test
  void inheritedAclEntriesRefuseTheProtectedParentDespiteItsOwnerOnlyMode() throws IOException {
    assertThat(TestProcesses.run(List.of("/bin/chmod", "+a", INHERIT, root.toString()))
        .exitCode())
        .isZero();
    Path parent = root.resolve(LauncherSessionDirectory.NAME);

    assertThatThrownBy(() -> LauncherSessionDirectory.create(root, new MacOsDirectoryAcl()))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("no ACL entries");
    assertThat(Files.getPosixFilePermissions(parent))
        .isEqualTo(PosixFilePermissions.fromString("rwx------"));
    assertThat(Files.getFileAttributeView(parent, AclFileAttributeView.class))
        .isNull();
    assertThat(Files.getFileAttributeView(parent, java.nio.file.attribute.UserDefinedFileAttributeView.class)
        .list())
        .isEmpty();
    assertThat(TestProcesses.run(List.of("/bin/ls", "-ldneB", parent.toString()))
        .output())
        .contains("inherited allow");
    try (var entries = Files.list(parent)) {
      assertThat(entries.toList())
          .isEmpty();
    }
  }

  @Test
  void aclEntriesRemainVisibleToVerificationWhenExtendedAttributesHideThePlusMarker() throws IOException {
    Path parent = LauncherSessionDirectory.prepare(root, new MacOsDirectoryAcl());
    assertThat(TestProcesses.run(List.of("/bin/chmod", "+a", INHERIT, parent.toString()))
        .exitCode())
        .isZero();
    assertThat(TestProcesses.run(List.of("/usr/bin/xattr", "-w", "dev.warden.acl-test", "1", parent.toString()))
        .exitCode())
        .isZero();

    String listing = TestProcesses.run(List.of("/bin/ls", "-ldneB", parent.toString()))
        .output();
    assertThat(listing)
        .contains("drwx------@", "allow");
    assertThatThrownBy(() -> LauncherSessionDirectory.prepare(root, new MacOsDirectoryAcl()))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("no ACL entries");
  }

  @Test
  void anAclAddedAfterTheFirstCheckIsRemovedFromTheChildAndRefusesTheLaunch() {
    Path parent = root.resolve(LauncherSessionDirectory.NAME);
    MacOsDirectoryAcl nativeAcl = new MacOsDirectoryAcl();
    HookedDirectoryAcl acl = new HookedDirectoryAcl(nativeAcl);
    AtomicBoolean added = new AtomicBoolean();
    List<Path> children = new ArrayList<>();
    acl.afterRead = directory -> {
      if (directory.equals(parent) && added.compareAndSet(false, true)) {
        try {
          assertThat(TestProcesses.run(List.of("/bin/chmod", "+a", INHERIT, parent.toString()))
              .exitCode())
              .isZero();
        } catch (IOException failure) {
          throw new UncheckedIOException(failure);
        }
      }
    };
    acl.beforeClear = child -> {
      assertThat(nativeAcl.hasEntries(child))
          .isTrue();
      children.add(child);
    };

    assertThatThrownBy(() -> LauncherSessionDirectory.create(root, acl))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("no ACL entries");
    assertThat(children)
        .singleElement()
        .satisfies(child -> assertThat(child)
        .doesNotExist());
  }

  @Test
  void thePublishedDirectoryHasNoAclAndItsShortNameLeavesRoomForSocketAddresses() {
    Path operatingSystem = MacOsUserTemporaryDirectory.path();
    Path parent = operatingSystem.resolve(LauncherSessionDirectory.NAME);
    boolean existed = Files.exists(parent);
    try {
      try (ClosingDirectory directory = new ClosingDirectory(LauncherSessionDirectory.create(
          operatingSystem, new MacOsDirectoryAcl()))) {
        assertThat(new MacOsDirectoryAcl()
            .hasEntries(directory.path()))
            .isFalse();
        assertThat(Files.getPosixFilePermissions(directory.path()))
            .isEqualTo(PosixFilePermissions.fromString("rwx------"));
        assertThat(directory.path()
            .getFileName()
            .toString()
            .length())
            .isEqualTo(16);
        assertThat(directory.path()
            .toString()
            .getBytes(java.nio.charset.StandardCharsets.UTF_8)
            .length + 1 + 13)
            .isLessThanOrEqualTo(103);
      }
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    } finally {
      if (!existed) {
        try {
          Files.delete(parent);
        } catch (IOException failure) {
          throw new UncheckedIOException(failure);
        }
      }
    }
  }
}
