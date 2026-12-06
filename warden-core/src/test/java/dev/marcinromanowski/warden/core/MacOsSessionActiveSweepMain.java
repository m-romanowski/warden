package dev.marcinromanowski.warden.core;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

final class MacOsSessionActiveSweepMain {

  private MacOsSessionActiveSweepMain() {}

  public static void main(String[] args) throws Exception {
    Path root = Path.of(args[0]);
    Path directory = Path.of(args[4]);
    int pid = Integer.parseInt(args[2]);
    long unique = Long.parseLong(args[3]);
    MacOsProcessAccess kernel = MacOsNativeProcessAccess.open();
    MacOsProcessSnapshot before = kernel.identity(pid);
    MacOsOwnershipFixtures.require(before != null && before.uniqueId() == unique && kernel.sandboxed(pid) == 1,
        "Original session is not ready");
    Path secondRoot = Files.createDirectory(root.resolve("active-sweep-session"));
    try (var second = MacOsOwnershipFixtures.launch(root, secondRoot, Path.of(args[1]), "NONE", "hold")) {
      MacOsOwnershipFixtures.require(before.sameProcess(kernel.identity(pid))
          && Files.isRegularFile(directory.resolve(MacOsSessionMetadata.FILE_NAME)), "Active session was reclaimed");
      MacOsOwnershipFixtures.require(second.isAlive(), "Second session did not start");
      MacOsOwnershipFixtures.report(root.resolve("active-sweep-result"), Map.of("observer_pid", ProcessHandle.current()
          .pid(),
          "original", pid, "unique_id", unique, "active_survived", true));
    }
  }

}
