package dev.marcinromanowski.warden.core;

import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

final class FcntlLockProbeMain {

  private FcntlLockProbeMain() {}

  public static void main(String[] args) throws Exception {
    try (FileChannel channel = FileChannel.open(Path.of(args[0]), StandardOpenOption.WRITE);
        FileLock lock = channel.tryLock()) {
      Files.writeString(Path.of(args[1]), (lock == null ? "held" : "free") + "\n", StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    }
  }
}
