package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicBoolean;

final class SessionDirectoryNativeAccessMain {

  private SessionDirectoryNativeAccessMain() {}

  public static void main(String[] args) throws IOException {
    Module core = LauncherSessionDirectory.class.getModule();
    System.out.println("native access before " + core.isNativeAccessEnabled());
    Path root = Path.of(args[0])
        .toRealPath();
    AtomicBoolean swept = new AtomicBoolean();
    try {
      Path parent = LauncherSessionDirectory.prepare(root, new StubDirectoryAcl());
      swept.set(true);
      SessionSocketDirectory made = LauncherSessionDirectory.createIn(parent, new StubDirectoryAcl());
      System.out.println("made");
      Files.delete(made.path());
    } catch (SandboxEstablishmentException refused) {
      System.out.println("refused " + refused.getMessage());
    }
    System.out.println("swept " + swept.get());
    System.out.println("native access after " + core.isNativeAccessEnabled());
    Path sessions = root.resolve(LauncherSessionDirectory.NAME);
    if (Files.exists(sessions)) {
      try (var entries = Files.list(sessions)) {
        System.out.println("sessions " + entries.count());
      }
    } else {
      System.out.println("sessions absent");
    }
  }
}
