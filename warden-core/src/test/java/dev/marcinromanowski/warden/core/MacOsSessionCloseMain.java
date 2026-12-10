package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

final class MacOsSessionCloseMain {

  private MacOsSessionCloseMain() {}

  public static void main(String[] args) throws Exception {
    Path root = Path.of(args[0])
        .toRealPath();
    Path binary = Path.of(args[1]);
    String mode = args[2];
    String operation = args[4];
    MacOsProcessAccess kernel = MacOsNativeProcessAccess.open();
    Map<String, Object> report = new LinkedHashMap<>();
    report.put("mode", mode);
    report.put("operation", operation);
    report.put("observer_pid", ProcessHandle.current()
        .pid());
    SandboxedProcess first = null;
    MacOsProcessSnapshot leafIdentity = null;
    try {
      first = MacOsOwnershipFixtures.launch(root, root, binary, mode, "root");
      long rootPid = first.pid();
      MacOsOwnershipFixtures.await(() -> Files.exists(root.resolve("root.json")), "No root metadata");
      MacOsOwnershipFixtures.require(MacOsOwnershipFixtures.number(root.resolve("root.json"), "pid") == rootPid, "Public PID changed");
      MacOsOwnershipFixtures.require(MacOsOwnershipFixtures.number(root.resolve("root.json"), "sid")
          == (mode.equals("INHERIT") ? ProcessHandle.current()
              .pid() : rootPid), "Public session changed");
      String metadata = Files.readString(root.resolve("root.json"));
      MacOsOwnershipFixtures.require(metadata.contains(mode.equals("NONE")
          ? "\"stdio\":[false,false,false]" : "\"stdio\":[true,true,true]"), "Terminal attachment changed");
      MacOsOwnershipFixtures.require(Files.readString(root.resolve("marker-write.json"))
          .contains("\"count\":64,\"denied\":64"),
          "Signature marker write results: " + Files.readString(root.resolve("marker-write.json")));
      MacOsOwnershipFixtures.require(Files.readString(root.resolve("control-protection.json"))
          .contains("\"count\":4,\"denied\":4,\"listed\":1"),
          "Payload can access ownership metadata or control endpoints, or cannot list their names");
      long floor = MacOsOwnershipFixtures.number(root.resolve("root.json"), "unique_id");
      Path directory = Path.of(Files.readString(root.resolve("session-directory")));
      final MacOsSessionSignature signature = MacOsOwnershipFixtures.signature(root.resolve(MacOsOwnershipFixtures.PROFILE),
          directory);
      var active = new ArrayList<>(MacOsOwnershipFixtures.java(MacOsSessionActiveSweepMain.class));
      active.addAll(java.util.List.of(root.toString(), binary.toString(), Long.toString(rootPid), Long.toString(floor),
          directory.toString()));
      var result = TestProcesses.run(active);
      MacOsOwnershipFixtures.require(result.exitCode() == 0, "Active sweep failed: " + result.output());
      MacOsOwnershipFixtures.publish(root.resolve("pause-request"), Long.toString(ProcessHandle.current()
          .pid()));
      MacOsOwnershipFixtures.await(() -> Files.exists(root.resolve("leaf.json")),
          () -> "No detached leaf, the payload last wrote: " + lastStep(root));
      int leaf = Math.toIntExact(MacOsOwnershipFixtures.number(root.resolve("leaf.json"), "pid"));
      leafIdentity = kernel.identity(leaf);
      MacOsOwnershipFixtures.require(leafIdentity != null
          && leafIdentity.uniqueId() == MacOsOwnershipFixtures.number(root.resolve("leaf.json"), "unique_id"), "Leaf identity changed");
      MacOsOwnershipFixtures.require(MacOsOwnershipFixtures.number(root.resolve("leaf.json"), "sid") == leaf
          && MacOsOwnershipFixtures.number(root.resolve("leaf.json"), "parent") == 1, "Leaf is not detached");
      if (Files.exists(root.resolve("repeat-exec"))) {
        MacOsOwnershipFixtures.await(() -> execCount(root) >= 10, "Detached leaf did not repeat exec");
        report.put("exec_cycles_before_close", execCount(root));
      }
      long middleUnique = MacOsOwnershipFixtures.number(root.resolve("middle.json"), "unique_id");
      MacOsOwnershipFixtures.require(Long.compareUnsigned(middleUnique, floor) > 0
          && Long.compareUnsigned(leafIdentity.uniqueId(), middleUnique) > 0, "Unique IDs did not increase");
      int middle = Integer.parseInt(Files.readString(root.resolve("middle-reaped")));
      MacOsOwnershipFixtures.require(kernel.identity(middle) == null, "Intermediate was not reaped");
      MacOsOwnershipFixtures.require(first.waitFor(Duration.ofSeconds(3)) && first.exitCode()
          .equals(Optional.of(0)), "Root exit status");
      MacOsProcessSnapshot retainedRoot = kernel.identity(Math.toIntExact(rootPid));
      MacOsOwnershipFixtures.require(retainedRoot == null || retainedRoot.zombie(), "Root is still running");
      report.put("root_retained_as_zombie_before_close", retainedRoot != null);
      var ownerRoot = new MacOsSessionRoot(Math.toIntExact(rootPid), leafIdentity.uid(), floor, kernel.bootSession());
      var before = new MacOsSessionMembership(kernel, ownerRoot, signature)
          .observe(leaf);
      MacOsOwnershipFixtures.require(before.match() == MacOsSessionMatch.DESCENDANT, "Missing ancestry leaf not recognized");
      report.put("middle_reaped", true);
      report.put("root_unique_id", floor);
      report.put("middle_unique_id", middleUnique);
      report.put("leaf_unique_id", leafIdentity.uniqueId());
      report.put("controlled_payload_processes", 3);
      report.put("matched_bits", 64);
      report.put("directory", directory.toString());
      if (operation.equals("sweep")) {
        Files.writeString(root.resolve("sweep-state"), String.join("\n", directory.toString(),
            Integer.toString(leaf), Long.toString(leafIdentity.uniqueId())) + "\n");
        report.put("ready_for_launcher_death", true);
        MacOsOwnershipFixtures.report(root.resolve("result.json"), report);
        MacOsOwnershipFixtures.publish(root.resolve("kill-request"), Long.toString(ProcessHandle.current()
            .pid()));
        Thread.sleep(15_000);
        throw new IllegalStateException("Driver did not terminate its own JVM");
      }
      first.close();
      first = null;
      MacOsOwnershipFixtures.require(Files.readString(root.resolve("ancestry-before-cleanup.json"))
          .contains("\"root_reaped\":true"), "Root was not reaped before native candidate cleanup");
      report.put("root_reaped_before_native_cleanup", true);
      MacOsProcessSnapshot original = leafIdentity;
      MacOsOwnershipFixtures.await(() -> gone(kernel, original), "Public close left the detached leaf alive");
      MacOsOwnershipFixtures.require(!Files.exists(directory), "Public close retained resources");
      report.put("stage3_passed", true);
    } catch (Throwable failure) {
      report.put("stage3_passed", false);
      report.put("failure", failure.toString());
      throw failure;
    } finally {
      MacOsOwnershipFixtures.report(root.resolve("result.json"), report);
      if (first != null) {
        first.close();
      }
      if (leafIdentity != null && !gone(kernel, leafIdentity)) {
        kernel.signal(leafIdentity, 9);
      }
      Files.writeString(root.resolve("finish-leaf"), "done");
      Files.writeString(root.resolve("closed"), "done");
    }
  }

  private static String lastStep(Path root) {
    Path steps = root.resolve("payload-steps");
    try {
      List<String> lines = Files.exists(steps) ? Files.readAllLines(steps) : List.of();
      return lines.isEmpty() ? "nothing" : lines.getLast();
    } catch (java.io.IOException failure) {
      return "an unreadable record, " + failure;
    }
  }

  private static int execCount(Path root) {
    try {
      return Integer.parseInt(Files.readString(root.resolve("leaf-heartbeat")));
    } catch (java.io.IOException failure) {
      throw new java.io.UncheckedIOException(failure);
    }
  }

  static boolean gone(MacOsProcessAccess kernel, MacOsProcessSnapshot original) {
    MacOsProcessSnapshot now = kernel.identity(original.pid());
    return !original.sameProcess(now) || now.zombie();
  }

}
