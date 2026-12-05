package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

record ControlNamespace(Process bwrap, long member, Path releaseFile, Path log, Duration endLimit) {

  String released() throws IOException, InterruptedException {
    Files.writeString(releaseFile, "go");
    bwrap.waitFor(endLimit.toSeconds(), TimeUnit.SECONDS);
    return Files.readString(log)
        .strip()
        .replace('\n', '|');
  }

  void stop() throws InterruptedException {
    bwrap.descendants()
        .forEach(ProcessHandle::destroyForcibly);
    bwrap.destroyForcibly();
    bwrap.waitFor(endLimit.toSeconds(), TimeUnit.SECONDS);
  }
}
