package dev.marcinromanowski.warden.core;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

final class MacOsSessionSweepMain {

  private MacOsSessionSweepMain() {}

  public static void main(String[] args) throws Exception {
    Path root = Path.of(args[0]);
    var state = Files.readAllLines(root.resolve("sweep-state"));
    Path directory = Path.of(state.get(0));
    int leaf = Integer.parseInt(state.get(1));
    MacOsProcessAccess kernel = MacOsNativeProcessAccess.open();
    MacOsProcessSnapshot before;
    MacOsSessionLease lease = MacOsSessionLease.acquire(directory)
        .orElseThrow();
    try {
      MacOsSessionMetadata metadata = MacOsSessionMetadata.read(directory, lease, new MacOsDirectoryAcl());
      var observed = new MacOsSessionMembership(kernel, metadata.root()
          .orElseThrow(), metadata.signature())
          .observe(leaf);
      MacOsOwnershipFixtures.require(observed.match() == MacOsSessionMatch.DESCENDANT, "Abandoned leaf does not match");
      before = observed.identity();
    } finally {
      lease.release();
    }
    MacOsOwnershipFixtures.require(before.uniqueId() == Long.parseLong(state.get(2)), "Sweep leaf identity changed");
    Path secondRoot = Files.createDirectory(root.resolve("recovery-session"));
    List<Boolean> leafGoneAtProxyStart = new CopyOnWriteArrayList<>();
    Consumer<String> diagnostics = line -> {
      if (line.startsWith("proxy started ")) {
        leafGoneAtProxyStart.add(MacOsSessionCloseMain.gone(kernel, before));
      }
    };
    try (var second = MacOsOwnershipFixtures.launch(root, secondRoot, root.resolve("payload"), "NONE", "hold", diagnostics)) {
      MacOsOwnershipFixtures.require(leafGoneAtProxyStart.equals(List.of(true)),
          "Recovery session's proxy started while the abandoned leaf was alive: " + leafGoneAtProxyStart);
      MacOsOwnershipFixtures.await(() -> MacOsSessionCloseMain.gone(kernel, before), "Automatic sweep left the leaf alive");
      MacOsOwnershipFixtures.require(!Files.exists(directory), "Automatic sweep retained resources");
      MacOsOwnershipFixtures.require(second.isAlive(), "Recovery session did not start");
      MacOsOwnershipFixtures.require(Files.readString(root.resolve("ancestry-before-cleanup.json"))
          .contains("\"root_reaped\":true"), "Root was not reaped before native sweep cleanup");
    }
    Files.writeString(root.resolve("closed"), "done");
    MacOsOwnershipFixtures.report(root.resolve("sweep-result.json"), Map.of("sweep_observer_pid", ProcessHandle.current()
        .pid(),
        "stage3_passed", true, "automatic_public_launch_sweep", true, "leaf_unique_id", before.uniqueId(),
        "leaf_gone_before_proxy", true));
  }

}
