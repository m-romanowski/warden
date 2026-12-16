package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.concurrent.locks.LockSupport;

record StuckShutdownEntry(Duration shutdownWait, Path closing) implements MacOsShutdownEntry {

  @Override
  public void closeAtShutdown() {
    Thread worker = Thread.currentThread();
    try {
      Files.writeString(closing, MacOsShutdownHookExitMain.ENTERED + " " + worker.getName() + " " + worker.isDaemon() + "\n",
          StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    } catch (IOException unwritten) {
      throw new UncheckedIOException(unwritten);
    }
    while (true) {
      LockSupport.park();
    }
  }
}
