package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Optional;
import java.util.Set;

final class SessionLockProbe {

  private SessionLockProbe() {
  }

  static void main(String[] arguments) throws IOException {
    Path root = Path.of(arguments[0]);
    Path lockFile = Path.of(arguments[0] + ".lock");
    try (FileChannel channel = FileChannel.open(lockFile, Set.of(StandardOpenOption.CREATE, StandardOpenOption.WRITE));
        FileLock raw = channel.tryLock()) {
      System.out.println("posixLockFree=" + (raw != null));
    }
    Optional<BwrapSessionLock> acquired = BwrapSessionLock.tryAcquire(root);
    System.out.println("acquired=" + acquired.isPresent());
    acquired.ifPresent(BwrapSessionLock::close);
  }
}
