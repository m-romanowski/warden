package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.time.Duration;

final class MacOsSessionRootLockMain {

  private MacOsSessionRootLockMain() {
  }

  public static void main(String[] args) {
    MacOsSessionRootLock.take(Path.of(args[0]), new StubDirectoryAcl(), Duration.ofSeconds(5), () -> {})
        .release();
    System.out.println("released");
  }
}
