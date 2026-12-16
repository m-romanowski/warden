package dev.marcinromanowski.warden.core;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;

final class MacOsShutdownHookExitMain {

  static final String ENTERED = "entered";
  static final String EXITING = "exiting ";

  private MacOsShutdownHookExitMain() {}

  public static void main(String[] args) throws Exception {
    Path protocol = Path.of(args[0]);
    Duration shutdownWait = Duration.ofMillis(Long.parseLong(args[1]));
    Path closing = Path.of(args[2]);
    MacOsSessionRegistry.ofThisLoader()
        .enterTheHostStart(new StuckShutdownEntry(shutdownWait, closing));
    Files.writeString(protocol, EXITING + System.nanoTime() + "\n", StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    System.exit(0);
  }
}
