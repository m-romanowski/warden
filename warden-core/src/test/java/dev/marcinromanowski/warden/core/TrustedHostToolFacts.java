package dev.marcinromanowski.warden.core;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.Set;

final class TrustedHostToolFacts implements HostToolFacts {

  private static final int ROOT_EXECUTABLE = 0b100_111_101_101;
  private static final int ROOT_DIRECTORY = 0b111_101_101;
  private static final Set<Path> DIRECTORIES = Set.of(Path.of("/"), Path.of("/usr"), Path.of("/usr/bin"), Path.of("/usr/sbin"),
      Path.of("/bin"), Path.of("/sbin"), Path.of("/usr/local"), Path.of("/usr/local/sbin"));
  private static final Set<Path> MACH_O = Set.of(Path.of("/usr/bin/sandbox-exec"), Path.of("/usr/sbin/netstat"),
      DarwinUserTemporaryDirectory.GETCONF, Path.of("/usr/bin/env"), Path.of("/usr/bin/perl"), Path.of("/usr/bin/true"), Path.of("/bin/ls"),
      Path.of("/bin/chmod"));

  @Override
  public Optional<HostToolEntry> entry(Path path) {
    boolean directory = DIRECTORIES.contains(path) || Files.isDirectory(path);
    return Optional.of(new HostToolEntry(directory ? HostToolKind.DIRECTORY : HostToolKind.FILE, 0,
        directory ? ROOT_DIRECTORY : ROOT_EXECUTABLE,
        Optional.empty()));
  }

  @Override
  public StatfsMagic fileSystem(Path path) {
    return new StatfsMagic(ScriptedHostToolFacts.EXT4);
  }

  @Override
  public boolean onTheReadOnlyRootStore(Path path) {
    return true;
  }

  @Override
  public byte[] head(Path path, int bytes) {
    if (path.equals(AppArmorSessionPolicy.POLICY_HELPER)) {
      return "#!/bin/sh\n".getBytes(StandardCharsets.US_ASCII);
    }
    if (MACH_O.contains(path)) {
      return new byte[] {(byte) 0xCF, (byte) 0xFA, (byte) 0xED, (byte) 0xFE};
    }
    return new byte[] {0x7F, 'E', 'L', 'F'};
  }
}
