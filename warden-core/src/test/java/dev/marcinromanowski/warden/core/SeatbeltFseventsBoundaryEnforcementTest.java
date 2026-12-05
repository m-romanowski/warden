package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.core.SeatbeltProfileGenerator.ServiceAccess;
import dev.marcinromanowski.warden.core.ServiceRoutes.Outcome;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltFseventsBoundaryEnforcementTest {

  private static final String FSEVENTS = "com.apple.FSEvents";
  private static final String NODE = "/opt/homebrew/opt/node@24/bin/node";
  private static final String NODE_WATCHER =
      """
      const fs = require('fs'), path = require('path');
      const roots = process.argv.slice(2);
      const watchers = [];
      for (const root of roots) {
        try {
          const watcher = fs.watch(root, {recursive: true}, (_event, name) => {
            console.log('event=' + path.resolve(root, String(name || '')));
          });
          watcher.on('error', error => console.log('watch-error=' + root + ':' + (error.code || error.message)));
          watchers.push(watcher);
          console.log('watching=' + root);
        } catch (error) {
          console.log('open-error=' + root + ':' + (error.code || error.message));
        }
      }
      setTimeout(() => { for (const watcher of watchers) watcher.close(); }, 4500);
      setTimeout(() => process.exit(0), 4750);
      """;
  private static final String NATIVE_WATCHER =
      """
      #include <CoreServices/CoreServices.h>
      #include <stdio.h>
      #include <string.h>

      static const char *inside;
      static const char *outside;

      static void events(ConstFSEventStreamRef stream, void *context, size_t count, void *raw,
          const FSEventStreamEventFlags flags[], const FSEventStreamEventId ids[]) {
        char **paths = raw;
        for (size_t i = 0; i < count; i++) {
          if (strncmp(paths[i], inside, strlen(inside)) == 0
              || strncmp(paths[i], outside, strlen(outside)) == 0) {
            printf("event=%s\\n", paths[i]);
            fflush(stdout);
          }
        }
      }

      int main(int argc, char **argv) {
        if (argc != 3) return 64;
        inside = argv[1];
        outside = argv[2];
        CFStringRef root = CFSTR("/");
        CFArrayRef roots = CFArrayCreate(NULL, (const void **)&root, 1, &kCFTypeArrayCallBacks);
        FSEventStreamRef stream = FSEventStreamCreate(NULL, events, NULL, roots,
            kFSEventStreamEventIdSinceNow, 0.1,
            kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagNoDefer);
        if (stream == NULL) return 65;
        FSEventStreamScheduleWithRunLoop(stream, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
        if (!FSEventStreamStart(stream)) return 66;
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 4.75, false);
        FSEventStreamStop(stream);
        FSEventStreamInvalidate(stream);
        FSEventStreamRelease(stream);
        CFRelease(roots);
        return 0;
      }
      """;

  private ServiceAccess previousAccess;
  private String previousExtraServices;

  @BeforeEach
  void rememberProfileSettings() {
    previousAccess = SeatbeltProfileGenerator.serviceAccess;
    previousExtraServices = SeatbeltProfileGenerator.withExtraServices;
  }

  @AfterEach
  void restoreProfileSettings() {
    SeatbeltProfileGenerator.serviceAccess = previousAccess;
    SeatbeltProfileGenerator.withExtraServices = previousExtraServices;
  }

  @Test
  void grantingFseventsLeaksOutsidePathsThroughANodeParentWatcher(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    assertThat(Path.of(NODE)).isExecutable();
    WatchRun control = prepare(scratch.resolve("node-control"));
    Files.writeString(control.workspace().resolve("watch.cjs"), NODE_WATCHER);
    List<String> controlCommand = nodeCommand(control);
    String controlOutput = runControl(control, controlCommand);

    WatchRun sandboxed = prepare(scratch.resolve("node-sandboxed"));
    Files.writeString(sandboxed.workspace().resolve("watch.cjs"), NODE_WATCHER);
    List<FilesystemRule> grants =
        new ArrayList<>(ServiceRoutes.workspaceRules(sandboxed.workspace()));
    grants.addAll(traversalOf(sandboxed.workspace()));
    grants.addAll(ServicePayloads.installGrants(ServicePayloads.HOMEBREW));
    grants.add(
        dev.marcinromanowski.warden.api.FilesystemRule.allow(
            dev.marcinromanowski.warden.api.RulePath.literal("/opt"),
            "node install ancestor traversal",
            dev.marcinromanowski.warden.api.AccessKind.READ));
    String sandboxedOutput = runSandboxed(sandboxed, grants, nodeCommand(sandboxed));

    assertBoundary(control, controlOutput);
    assertThat(sandboxedOutput)
        .contains("open-error=" + sandboxed.outside() + ":EPERM")
        .contains("event=" + sandboxed.outside() + "/created.txt")
        .contains("event=" + sandboxed.outside() + "/renamed.txt");
  }

  @Test
  void nativeRootStreamReceivesFileEventsOnlyForPathsInsideItsReadGrants(
      @TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path probe =
        ServiceRoutes.compile(
            scratch, "fsevents-probe", NATIVE_WATCHER, "-framework", "CoreServices");
    WatchRun control = prepare(scratch.resolve("native-control"));
    String controlOutput = runControl(control, nativeCommand(probe, control));

    WatchRun sandboxed = prepare(scratch.resolve("native-sandboxed"));
    List<FilesystemRule> grants =
        new ArrayList<>(ServiceRoutes.workspaceRules(sandboxed.workspace()));
    grants.add(
        dev.marcinromanowski.warden.api.FilesystemRule.allow(
            dev.marcinromanowski.warden.api.RulePath.literal(probe),
            "fsevents probe executable",
            dev.marcinromanowski.warden.api.AccessKind.READ,
            dev.marcinromanowski.warden.api.AccessKind.EXECUTE));
    String sandboxedOutput = runSandboxed(sandboxed, grants, nativeCommand(probe, sandboxed));

    assertBoundary(control, controlOutput);
    assertBoundaryHeld(sandboxed, sandboxedOutput);
  }

  private static WatchRun prepare(Path root) throws IOException {
    Files.createDirectory(root);
    Path workspace = Files.createDirectory(root.resolve("granted"));
    Path inside = Files.createDirectory(workspace.resolve("inside"));
    Path outside = Files.createDirectory(root.resolve("outside"));
    return new WatchRun(workspace, inside, outside);
  }

  private static List<String> nodeCommand(WatchRun run) {
    return List.of(
        NODE,
        "watch.cjs",
        run.inside().toString(),
        run.outside().toString(),
        run.workspace().getParent().toString());
  }

  private static List<String> nativeCommand(Path probe, WatchRun run) {
    return List.of(probe.toString(), run.inside().toString(), run.outside().toString());
  }

  private static String runControl(WatchRun run, List<String> command) throws IOException {
    Process process = TestProcesses.start(command, run.workspace(), Map.of());
    Thread changes = mutateAfterWatcherStarts(run);
    try {
      boolean finished = process.waitFor(Duration.ofSeconds(10).toMillis(), TimeUnit.MILLISECONDS);
      if (!finished) {
        process.destroyForcibly();
        throw new AssertionError("file-event control did not complete: " + command);
      }
      assertThat(process.exitValue()).isZero();
      return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    } catch (InterruptedException _) {
      Thread.currentThread().interrupt();
      throw new AssertionError("interrupted while awaiting the file-event control");
    } finally {
      join(changes);
    }
  }

  private static String runSandboxed(
      WatchRun run, List<FilesystemRule> grants, List<String> command) throws IOException {
    SeatbeltProfileGenerator.serviceAccess = ServiceAccess.PROTOTYPE;
    SeatbeltProfileGenerator.withExtraServices = FSEVENTS;
    Thread changes = mutateAfterWatcherStarts(run);
    try {
      Outcome outcome = ServiceRoutes.launch(run.workspace(), grants, List.of(), Map.of(), command);
      System.out.println("[fsevents sandboxed] " + outcome);
      assertThat(outcome.exitCode()).contains(0);
      return outcome.output();
    } finally {
      join(changes);
    }
  }

  private static Thread mutateAfterWatcherStarts(WatchRun run) {
    return Thread.ofPlatform()
        .start(
            () -> {
              ServiceRoutes.sleep(Duration.ofMillis(900));
              mutate(run.inside());
              mutate(run.outside());
            });
  }

  private static void mutate(Path directory) {
    try {
      Path created = Files.writeString(directory.resolve("created.txt"), "event");
      Path renamed = directory.resolve("renamed.txt");
      Files.move(created, renamed);
      Files.delete(renamed);
    } catch (IOException failure) {
      throw new AssertionError(failure);
    }
  }

  private static void join(Thread thread) {
    try {
      thread.join(Duration.ofSeconds(10));
    } catch (InterruptedException _) {
      Thread.currentThread().interrupt();
    }
    assertThat(thread.isAlive()).isFalse();
  }

  private static void assertBoundary(WatchRun run, String output) {
    assertThat(output).contains(run.inside().toString()).contains(run.outside().toString());
  }

  private static void assertBoundaryHeld(WatchRun run, String output) {
    assertThat(output).contains(run.inside().toString()).doesNotContain(run.outside().toString());
  }

  private static List<FilesystemRule> traversalOf(Path directory) {
    List<FilesystemRule> rules = new ArrayList<>();
    for (Path ancestor = directory.getParent(); ancestor != null; ancestor = ancestor.getParent()) {
      rules.add(
          dev.marcinromanowski.warden.api.FilesystemRule.allow(
              dev.marcinromanowski.warden.api.RulePath.literal(ancestor),
              "watcher workspace ancestor traversal",
              dev.marcinromanowski.warden.api.AccessKind.READ));
    }
    return rules;
  }

  private record WatchRun(Path workspace, Path inside, Path outside) {}
}
