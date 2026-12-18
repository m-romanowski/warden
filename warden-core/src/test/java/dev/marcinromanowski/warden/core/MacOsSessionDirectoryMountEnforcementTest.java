package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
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
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsSessionDirectoryMountEnforcementTest {

  private static final Duration LIMIT = Duration.ofSeconds(60);
  private static final Duration DETACH_LIMIT = Duration.ofSeconds(120);
  private static final long POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(10);
  private static final List<String> MOUNT_TABLE = List.of("/sbin/mount");
  private static final List<String> IMAGE_INFO = List.of("/usr/bin/hdiutil", "info");
  private static final Pattern DEVICE = Pattern.compile("^(/dev/disk\\d+)\\b", Pattern.MULTILINE);
  private static final String MOUNT_CALL =
      """
      my ($type, $directory) = @ARGV;
      my $result = syscall(167, $type, $directory, 0x18, 0);
      print "mount(2) $type " . ($result == 0 ? '0' : 'errno ' . ($! + 0)) . "\\n";
      """;
  private static final String ATTEMPTS =
      """
      D="$WARDEN_SOCKET_DIR"
      printf '%s' "$D" > directory
      echo "st_dev before $(/usr/bin/stat -f %d "$D")" >> out
      /usr/bin/hdiutil attach -nobrowse -mountpoint "$D" session.dmg > attach.log 2>&1
      echo "attach $?" >> out
      /usr/bin/perl mount.pl tmpfs "$D" >> out 2>&1
      /usr/bin/perl mount.pl devfs "$D" >> out 2>&1
      /sbin/mount_tmpfs "$D" > mount_tmpfs.log 2>&1
      echo "mount_tmpfs exec $?" >> out
      echo "st_dev after $(/usr/bin/stat -f %d "$D")" >> out
      echo done >> out
      exec /bin/sleep 60
      """;

  @TempDir
  private Path temporary;

  @Test
  void payloadCannotMountOverItsOwnSessionDirectory() throws Exception {
    Path workspace = temporary.toRealPath();
    Path root = Files.createDirectory(workspace.resolve("root"));
    Path out = root.resolve("out");
    Path mountCall = Files.writeString(root.resolve("mount.pl"), MOUNT_CALL);
    Path calibration = Files.createDirectory(workspace.resolve("calibration"), PosixFilePermissions.asFileAttribute(
        PosixFilePermissions.fromString("rwx------")));
    String noSuchType = TestProcesses.run(List.of("/usr/bin/perl", mountCall.toString(), "nosuchfs", calibration.toString()))
        .output()
        .strip();
    String missingPath = TestProcesses.run(List.of("/usr/bin/perl", mountCall.toString(), "devfs", calibration.resolve("missing")
        .toString()))
        .output()
        .strip();
    boolean mountTmpfsExecutable = Files.isExecutable(Path.of("/sbin/mount_tmpfs"));
    System.out.println("G7-D calibration [" + noSuchType + ", " + missingPath + "], /sbin/mount_tmpfs executable unsandboxed "
        + mountTmpfsExecutable);
    assertThat(noSuchType)
        .isEqualTo("mount(2) nosuchfs errno 19");
    assertThat(missingPath)
        .isEqualTo("mount(2) devfs errno 2");
    Path image = root.resolve("session.dmg");
    Path controlImage = workspace.resolve("control.dmg");
    Path controlMountPoint = Files.createDirectory(workspace.resolve("control-mount"), PosixFilePermissions.asFileAttribute(
        PosixFilePermissions.fromString("rwx------")));
    for (Path created : List.of(image, controlImage)) {
      assertThat(slowly(List.of("/usr/bin/hdiutil", "create", "-size", "2m", "-fs", "HFS+", "-volname", "wardend",
          created.toString()))
          .exitCode())
          .isZero();
    }
    Files.writeString(controlMountPoint.resolve("present"), "present");
    Files.createDirectory(controlMountPoint.resolve("inside"), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(
        "rwx------")));
    List<Path> mountPoints = new ArrayList<>(List.of(controlMountPoint));
    List<Path> images = List.of(image, controlImage);
    List<String> detaches = new ArrayList<>();
    List<String> left = new ArrayList<>();
    SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.macOs())
        .launch(SandboxLaunchRequest.command("/bin/sh", "-c", ATTEMPTS)
            .sandboxRoot(root)
            .workingDirectory(root.toFile())
            .logFile(workspace.resolve("payload.log")
                .toFile())
            .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE))
            .build());
    long pid = process.pid();
    try {
      assertThat(pid)
          .isGreaterThan(1);
      List<String> reported = awaitDone(out);
      Path directory = Path.of(Files.readString(root.resolve("directory")))
          .toRealPath();
      mountPoints.addFirst(directory);
      System.out.println("G7-D payload " + reported + ", attach.log " + logOf(root.resolve("attach.log")) + ", mount_tmpfs.log "
          + logOf(root.resolve("mount_tmpfs.log")));
      final String imagesAfterThePayload = TestProcesses.run(List.of("/usr/bin/hdiutil", "info"))
          .output();
      Object directoryDevice = Files.getAttribute(directory, "unix:dev", LinkOption.NOFOLLOW_LINKS);
      Object parentDevice = Files.getAttribute(directory.getParent(), "unix:dev", LinkOption.NOFOLLOW_LINKS);
      final String mountsAfterThePayload = TestProcesses.run(List.of("/sbin/mount"))
          .output();
      SandboxExecResult attached = slowly(List.of("/usr/bin/hdiutil", "attach", "-nobrowse", "-mountpoint",
          controlMountPoint.toString(), controlImage.toString()));
      final String mountsAfterTheControl = TestProcesses.run(List.of("/sbin/mount"))
          .output();
      Object controlDevice = Files.getAttribute(controlMountPoint, "unix:dev", LinkOption.NOFOLLOW_LINKS);
      Object workspaceDevice = Files.getAttribute(workspace, "unix:dev", LinkOption.NOFOLLOW_LINKS);
      System.out.println("G7-D D " + directory + " st_dev " + directoryDevice + " parent " + parentDevice
          + ", control attach exit " + attached.exitCode() + " st_dev " + controlDevice + " parent " + workspaceDevice);

      assertThat(reported)
          .anyMatch(line -> line.matches("attach [1-9][0-9]*"))
          .anyMatch(line -> line.equals("mount(2) tmpfs errno 1") || line.equals("mount(2) tmpfs errno 19"))
          .contains("mount(2) devfs errno 1")
          .anyMatch(line -> line.matches("mount_tmpfs exec [1-9][0-9]*"))
          .noneMatch(line -> line.matches("(?:attach|mount\\S*(?: \\S+)?) 0"))
          .contains("st_dev before " + parentDevice, "st_dev after " + parentDevice);
      assertThat(imagesAfterThePayload)
          .doesNotContain(image.toString());
      assertThat(directoryDevice)
          .isEqualTo(parentDevice);
      assertThat(mountsAfterThePayload)
          .doesNotContain(" on " + directory + " (");
      assertThat(attached.exitCode())
          .isZero();
      assertThat(mountsAfterTheControl)
          .contains(" on " + controlMountPoint + " (");
      assertThat(controlDevice)
          .isNotEqualTo(workspaceDevice);
    } finally {
      try {
        try {
          detachAll(mountPoints, images, detaches);
        } finally {
          left.addAll(leftOver(mountPoints, images));
          System.out.println("G7-D detaches " + detaches + ", left " + left);
        }
      } finally {
        process.close();
        if (pid > 1 && process.isAlive()) {
          ProcessHandle.of(pid)
              .ifPresent(ProcessHandle::destroyForcibly);
        }
      }
    }
    assertThat(detaches)
        .allMatch(detach -> detach.endsWith(" exit 0"));
    assertThat(left)
        .isEmpty();
  }

  private static SandboxExecResult slowly(List<String> command) throws IOException {
    return TestProcesses.completed(TestProcesses.start(command), DETACH_LIMIT, command);
  }

  private static String logOf(Path log) throws IOException {
    return Files.exists(log) ? "[" + Files.readString(log)
        .strip() + "]" : "absent";
  }

  private static List<String> leftOver(List<Path> mountPoints, List<Path> images) {
    List<String> lines = new ArrayList<>();
    String mounts = scan(MOUNT_TABLE, lines)
        .orElse("");
    String info = scan(IMAGE_INFO, lines)
        .orElse("");
    mounts.lines()
        .filter(line -> mountPoints.stream()
            .anyMatch(mountPoint -> line.contains(" on " + mountPoint + " (")))
        .forEach(lines::add);
    info.lines()
        .filter(line -> images.stream()
            .anyMatch(image -> line.contains(image.toString())))
        .forEach(lines::add);
    return lines;
  }

  private static Optional<String> scan(List<String> command, List<String> failures) {
    try {
      return Optional.of(TestProcesses.run(command)
          .output());
    } catch (IOException | RuntimeException | AssertionError failure) {
      failures.add(String.join(" ", command) + " failed " + failure.getMessage());
      return Optional.empty();
    }
  }

  private static void detach(List<String> command, List<String> detaches) {
    try {
      detaches.add(String.join(" ", command) + " exit " + TestProcesses.awaitExit(TestProcesses.start(command), DETACH_LIMIT,
          command));
    } catch (IOException | RuntimeException | AssertionError failure) {
      detaches.add(String.join(" ", command) + " failed " + failure.getMessage());
    }
  }

  private static void detachAll(List<Path> mountPoints, List<Path> images, List<String> detaches) {
    String mounts = scan(MOUNT_TABLE, detaches)
        .orElse("");
    for (Path mountPoint : mountPoints) {
      Optional<String> line = mounts.lines()
          .filter(mount -> mount.contains(" on " + mountPoint + " ("))
          .findFirst();
      if (line.isPresent()) {
        List<String> command = line.get()
            .startsWith("/dev/disk") ? List.of("/usr/bin/hdiutil", "detach", "-force", mountPoint.toString())
            : List.of("/sbin/umount", "-f", mountPoint.toString());
        detach(command, detaches);
      }
    }
    String info = scan(IMAGE_INFO, detaches)
        .orElse("");
    for (String block : info.split("={8,}")) {
      boolean ours = images.stream()
          .anyMatch(image -> block.contains(image.toString()));
      Matcher device = DEVICE.matcher(block);
      if (ours && device.find()) {
        detach(List.of("/usr/bin/hdiutil", "detach", "-force", device.group(1)), detaches);
      }
    }
  }

  private static List<String> awaitDone(Path out) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(LIMIT);
    while (deadline.ahead()) {
      if (Files.exists(out)) {
        List<String> lines = Files.readAllLines(out);
        if (lines.contains("done")) {
          return lines;
        }
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
    return Files.exists(out) ? Files.readAllLines(out) : List.of();
  }
}
