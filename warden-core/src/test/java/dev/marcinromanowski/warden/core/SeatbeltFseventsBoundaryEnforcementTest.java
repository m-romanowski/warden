package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltFseventsBoundaryEnforcementTest {

  private static final String FSEVENTS = "com.apple.FSEvents";
  private static final String NATIVE_READY = "watching=/\n";
  private static final Duration WATCHER_START = Duration.ofSeconds(15);
  private static final Executor CHANGER = command -> Thread.ofPlatform()
      .start(command);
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
        printf("watching=/\\n");
        fflush(stdout);
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 4.75, false);
        FSEventStreamStop(stream);
        FSEventStreamInvalidate(stream);
        FSEventStreamRelease(stream);
        CFRelease(roots);
        return 0;
      }
      """;

  @Test
  void decidedGrantsLeaveFseventsOut() {
    assertThat(SeatbeltServiceGrants.DECIDED.machServices())
        .doesNotContain(FSEVENTS);
  }

  @Test
  void fseventsDeliversPathsOutsideTheReadGrantsToNodeWatchingTheirParent(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    WatchRun control = prepare(scratch.resolve("node-control"));
    Files.writeString(control.workspace()
        .resolve("watch.cjs"), NODE_WATCHER);
    final String controlOutput = runControl(control, nodeCommand(control), nodeReady(control));

    WatchRun sandboxed = prepare(scratch.resolve("node-sandboxed"));
    Files.writeString(sandboxed.workspace()
        .resolve("watch.cjs"), NODE_WATCHER);
    List<FilesystemRule> grants = new ArrayList<>(ServiceRoutes.workspaceRules(sandboxed.workspace()));
    grants.addAll(ServiceRoutes.traversalOf(sandboxed.workspace(), "watcher workspace ancestor traversal"));
    grants.addAll(ServicePayloads.installGrants(ServicePayloads.HOMEBREW));
    grants.add(FilesystemRule.allow(RulePath.literal("/opt"), "node install ancestor traversal", AccessKind.READ));
    String sandboxedOutput = runSandboxed(sandboxed, grants, nodeCommand(sandboxed), nodeReady(sandboxed));

    assertBoundary(control, controlOutput);
    assertThat(sandboxedOutput)
        .contains("open-error=" + sandboxed.outside() + ":EPERM")
        .contains("event=" + sandboxed.outside() + "/created.txt")
        .contains("event=" + sandboxed.outside() + "/renamed.txt");
  }

  @Test
  void nativeRootStreamReceivesFileEventsOnlyForPathsInsideItsReadGrants(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path probe = ServiceRoutes.compile(scratch, "fsevents-probe", NATIVE_WATCHER, "-framework", "CoreServices");
    WatchRun control = prepare(scratch.resolve("native-control"));
    final String controlOutput = runControl(control, nativeCommand(probe, control), NATIVE_READY);

    WatchRun sandboxed = prepare(scratch.resolve("native-sandboxed"));
    List<FilesystemRule> grants = new ArrayList<>(ServiceRoutes.workspaceRules(sandboxed.workspace()));
    grants.add(FilesystemRule.allow(
        RulePath.literal(probe),
        "fsevents probe executable",
        AccessKind.READ,
        AccessKind.EXECUTE
    ));
    String sandboxedOutput = runSandboxed(sandboxed, grants, nativeCommand(probe, sandboxed), NATIVE_READY);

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
        TestPayloads.node(),
        "watch.cjs",
        String.valueOf(run.inside()),
        String.valueOf(run.outside()),
        String.valueOf(run.workspace()
            .getParent())
    );
  }

  private static List<String> nativeCommand(Path probe, WatchRun run) {
    return List.of(probe.toString(), String.valueOf(run.inside()), String.valueOf(run.outside()));
  }

  private static String nodeReady(WatchRun run) {
    return "watching=" + run.workspace()
        .getParent() + "\n";
  }

  private static String runControl(WatchRun run, List<String> command, String ready) throws IOException {
    Process process = TestProcesses.start(command, run.workspace(), Map.of());
    StringBuffer output = new StringBuffer();
    Thread reader = Thread.ofPlatform()
        .start(() -> copyInto(process.getInputStream(), output));
    try {
      String beforeChanges = awaitText(output::toString, ready);

      assertThat(beforeChanges)
          .contains(ready);
      mutate(run.inside());
      mutate(run.outside());
      int exitCode = TestProcesses.awaitExit(process, Duration.ofSeconds(10), command);
      join(reader);

      assertThat(exitCode)
          .isZero();
      return output.toString();
    } finally {
      process.destroyForcibly();
    }
  }

  private static String runSandboxed(
      WatchRun run,
      List<FilesystemRule> grants,
      List<String> command,
      String ready
  ) throws IOException {
    Path log = Files.createTempFile(run.workspace(), "service-route-", ".log");
    CompletableFuture<String> changes = CompletableFuture.supplyAsync(() -> mutateOnceReady(run, log, ready), CHANGER);
    ServiceRouteOutcome outcome = ServiceRoutes.launchLoggingTo(
        log,
        ServiceGrants.plus(SeatbeltServiceGrants.DECIDED, List.of(FSEVENTS)),
        run.workspace(),
        grants,
        List.of(),
        Map.of(),
        command
    );
    String beforeChanges = changes.join();
    System.out.println("[fsevents sandboxed] " + outcome);

    assertThat(beforeChanges)
        .contains(ready);
    assertThat(outcome.exitCode())
        .contains(0);
    return outcome.output();
  }

  private static String mutateOnceReady(WatchRun run, Path log, String ready) {
    String beforeChanges = awaitText(() -> readIfPresent(log), ready);
    if (beforeChanges.contains(ready)) {
      mutate(run.inside());
      mutate(run.outside());
    }
    return beforeChanges;
  }

  private static String awaitText(Supplier<String> text, String marker) {
    Instant deadline = Instant.now()
        .plus(WATCHER_START);
    String seen = text.get();
    while (!seen.contains(marker) && Instant.now()
        .isBefore(deadline)) {
      ServiceRoutes.sleep(Duration.ofMillis(50));
      seen = text.get();
    }
    return seen;
  }

  private static String readIfPresent(Path log) {
    try {
      return Files.readString(log, StandardCharsets.ISO_8859_1);
    } catch (IOException _) {
      return "";
    }
  }

  private static void copyInto(InputStream stream, StringBuffer output) {
    try (Reader reader = new InputStreamReader(stream, StandardCharsets.UTF_8)) {
      char[] buffer = new char[4096];
      int read;
      while ((read = reader.read(buffer)) > 0) {
        output.append(buffer, 0, read);
      }
    } catch (IOException _) {
      return;
    }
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
      Thread.currentThread()
          .interrupt();
    }
    assertThat(thread.isAlive())
        .isFalse();
  }

  private static void assertBoundary(WatchRun run, String output) {
    assertThat(output)
        .contains("event=" + run.inside() + "/created.txt")
        .contains("event=" + run.outside() + "/created.txt");
  }

  private static void assertBoundaryHeld(WatchRun run, String output) {
    assertThat(output)
        .contains("event=" + run.inside() + "/created.txt")
        .doesNotContain(String.valueOf(run.outside()));
  }
}
