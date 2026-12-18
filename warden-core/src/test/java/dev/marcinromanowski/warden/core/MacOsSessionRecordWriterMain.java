package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.OptionalInt;

final class MacOsSessionRecordWriterMain {

  private MacOsSessionRecordWriterMain() {}

  public static void main(String[] args) throws Exception {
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
    final MacOsSessionMetadata bound = pending.withPorts(new MacOsSessionPorts(Integer.parseInt(args[1]), OptionalInt.empty()));
    pending.write(lease);
    Files.writeString(Path.of(args[2]), "writing " + directory + "\n", StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    long write = 0;
    while (lease.held()) {
      MacOsSessionMetadata next = write++ % 2 == 0 ? bound : pending;
      next.write(lease);
    }
  }
}
