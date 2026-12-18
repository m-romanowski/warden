package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.Arrays;
import java.util.OptionalInt;
import java.util.concurrent.locks.LockSupport;

final class MacOsSessionRecordRewriteMain {

  static final String KILLED = "killed";
  static final String HALTED = "halted";
  static final String KILLED_UNFORCED = "killed-unforced";
  static final String HALTED_UNFORCED = "halted-unforced";
  static final String HALVES = "halves";
  static final String WRITING = "writing ";
  static final String PENDING_IMAGE = ".pending";
  static final String BOUND_IMAGE = ".bound";
  static final int HALT_STATUS = 86;

  private MacOsSessionRecordRewriteMain() {}

  public static void main(String[] args) throws Exception {
    Path protocol = Path.of(args[1]);
    final String mode = args[2];
    final long haltMicros = Long.parseLong(args[3]);
    DirectoryAcl acl = new MacOsDirectoryAcl();
    Path directory = TestSessionRoots.newSession(Path.of(args[0]), acl)
        .path();
    Path control = Files.createDirectory(directory.resolve(MacOsSessionMetadata.CONTROL_DIRECTORY),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
    acl.removeInherited(control);
    MacOsSessionFile.create(directory.resolve(MacOsSessionMetadata.FILE_NAME));
    MacOsSessionLease lease = TestLeases.acquired(directory);
    MacOsSessionMetadata pending = MacOsSessionMetadata.create(directory, directory.resolve(MacOsSessionMetadata.FILE_NAME), acl,
        MacOsSessionBounds.of(SandboxTimeouts.defaults()));
    MacOsSessionMetadata bound = pending.withPorts(new MacOsSessionPorts(Integer.parseInt(args[4]),
        OptionalInt.of(Integer.parseInt(args[5]))));
    Files.write(imageOf(protocol, PENDING_IMAGE), pending.image(), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    Files.write(imageOf(protocol, BOUND_IMAGE), bound.image(), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    pending.write(lease);
    if (mode.equals(HALVES)) {
      writeTheFirstHalfAndPark(lease, pending.image(), bound.image(), protocol, directory);
    }
    say(protocol, WRITING + directory);
    if (mode.equals(HALTED) || mode.equals(HALTED_UNFORCED)) {
      Thread.ofPlatform()
          .daemon()
          .start(() -> haltAfter(Duration.ofNanos(haltMicros * 1000)));
    }
    if (mode.equals(KILLED_UNFORCED) || mode.equals(HALTED_UNFORCED)) {
      rewriteWithoutaForce(lease, pending.image(), bound.image());
    }
    long write = 0;
    while (lease.held()) {
      MacOsSessionMetadata next = write++ % 2 == 0 ? bound : pending;
      next.write(lease);
    }
  }

  private static void rewriteWithoutaForce(MacOsSessionLease lease, byte[] pending, byte[] bound) throws IOException {
    long write = 0;
    while (lease.held()) {
      lease.writeFully(write++ % 2 == 0 ? bound : pending, 0);
    }
  }

  static Path imageOf(Path protocol, String suffix) {
    return Path.of(protocol + suffix);
  }

  private static void writeTheFirstHalfAndPark(MacOsSessionLease lease, byte[] pending, byte[] bound, Path protocol,
      Path directory) throws IOException {
    int text = 0;
    while (bound[text] != 0) {
      text++;
    }
    int split = text / 2;
    int differs = Arrays.mismatch(pending, bound);
    if (differs < 0 || differs >= split) {
      throw new IllegalStateException("the two images first differ at " + differs + ", not before the split at " + split);
    }
    lease.writeFully(Arrays.copyOf(bound, split), 0);
    lease.force();
    say(protocol, WRITING + directory);
    while (true) {
      LockSupport.park();
    }
  }

  private static void haltAfter(Duration delay) {
    pause(delay);
    Runtime.getRuntime()
        .halt(HALT_STATUS);
  }

  private static void pause(Duration delay) {
    MonotonicDeadline deadline = MonotonicDeadline.after(delay);
    while (deadline.ahead()) {
      LockSupport.parkNanos(deadline.remaining()
          .toNanos());
    }
  }

  private static void say(Path protocol, String line) throws IOException {
    Files.writeString(protocol, line + "\n", StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
  }
}
