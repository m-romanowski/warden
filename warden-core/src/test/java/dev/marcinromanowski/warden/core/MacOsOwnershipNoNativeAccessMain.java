package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.UnaryOperator;

final class MacOsOwnershipNoNativeAccessMain {

  private MacOsOwnershipNoNativeAccessMain() {}

  public static void main(String[] args) throws Exception {
    MacOsOwnershipFixtures.require(!MacOsOwnershipNoNativeAccessMain.class.getModule()
        .isNativeAccessEnabled(),
        "Negative control unexpectedly has native access");
    Path root = Path.of(args[0]);
    Path ownTemporary = Files.createDirectory(root.resolve("own-temporary"));
    Path executed = root.resolve("payload-executed");
    var request = SandboxLaunchRequest.command("/usr/bin/touch", executed.toString())
        .sandboxRoot(root)
        .logFile(root.resolve("payload.log")
            .toFile())
        .build();
    try (var ignored = MacOsLaunchers.of(_ -> {}, ownTemporary, UnaryOperator.identity())
        .launch(request)) {
      throw new IllegalStateException("Launch succeeded without native process identity access");
    } catch (SandboxEstablishmentException expected) {
      MacOsOwnershipFixtures.require(expected.toString()
          .contains("native access"), expected.toString());
    }
    MacOsOwnershipFixtures.require(!Files.exists(executed), "Payload executed before native capability validation");
    Path sessionsParent = ownTemporary.resolve(LauncherSessionDirectory.NAME);
    if (Files.exists(sessionsParent)) {
      try (var sessions = Files.list(sessionsParent)) {
        MacOsOwnershipFixtures.require(sessions.findAny()
            .isEmpty(), "Refused launch retained ownership resources");
      }
    }
    System.out.println("NATIVE_ACCESS_REFUSED_BEFORE_EXEC");
  }

}
