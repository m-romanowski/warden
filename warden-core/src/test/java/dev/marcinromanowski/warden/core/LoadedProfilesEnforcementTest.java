package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class LoadedProfilesEnforcementTest {

  private static final int ROUNDS = 500;
  private static final Duration PAYLOAD_LIMIT = Duration.ofSeconds(30);
  private static final String UNREADABLE = "cannot be read";

  @TempDir
  private Path scratch;

  private LeftSessions left;

  @BeforeEach
  void recordTheSessionsLoadedBeforeTheRow() throws IOException {
    left = LeftSessions.now();
  }

  @AfterEach
  void failTheRowThatLeftaSessionOnceItIsReclaimed() throws IOException {
    left.requireNothingLeft(false);
  }

  @Test
  void twoLaunchersOfOneJvmLaunchingAndClosingFiveHundredRoundsEachNeverFindTheProfileListUnreadable() throws Exception {
    Map<String, Integer> refusals = new ConcurrentHashMap<>();
    AtomicInteger ran = new AtomicInteger();
    try (ExecutorService launchers = Executors.newFixedThreadPool(2)) {
      List<Future<?>> loops = List.of(launchers.submit(() -> loop("first", refusals, ran)), launchers.submit(() -> loop("second",
          refusals, ran)));
      for (Future<?> loop : loops) {
        loop.get();
      }
    }

    System.out.println("OBSERVED " + UNREADABLE + " " + refusals.entrySet()
        .stream()
        .filter(refusal -> refusal.getKey()
            .contains(UNREADABLE))
        .mapToInt(Map.Entry::getValue)
        .sum() + " of " + refusals);

    assertThat(refusals)
        .isEmpty();
    assertThat(ran.get())
        .isEqualTo(2 * ROUNDS);
  }

  @Test
  void loadTheKernelDoesNotListIsRefusedWhereTheSameLoadReadAgainstTheKernelPasses() throws IOException {
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.forNewSession();
    AppArmorSessionProfileNames same = AppArmorSessionProfileNames.forNewSession();
    Path listsNothing = Files.createDirectories(scratch.resolve("lists-nothing"));
    try {
      Throwable refused = catchThrowable(() -> load(names, listsNothing));
      Throwable passed = catchThrowable(() -> load(same, LoadedProfiles.ON_THIS_HOST));

      assertThat(refused)
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessageContaining("the kernel lists no profile " + names.bwrapProfile());
      assertThat(passed)
          .isNull();
    } finally {
      AppArmorSessionPolicy.unload(names.sessionId(), SandboxTimeouts.defaults(), TestHostTools.SUDO);
      AppArmorSessionPolicy.unload(same.sessionId(), SandboxTimeouts.defaults(), TestHostTools.SUDO);
    }
  }

  @Test
  void unloadTheKernelStillListsIsRefusedWhereTheSameUnloadReadAgainstTheKernelPasses() throws IOException {
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.forNewSession();
    Path stillLists = Files.createDirectories(scratch.resolve("still-lists"));
    int entry = 0;
    for (String profile : List.of(names.bwrapProfile(), names.unprivilegedProfile(), names.sessionProfile())) {
      Path at = Files.createDirectories(stillLists.resolve("p." + entry++));
      Files.writeString(at.resolve("name"), profile + "\n");
      Files.writeString(at.resolve("mode"), LoadedProfiles.ENFORCE + "\n");
    }
    load(names, LoadedProfiles.ON_THIS_HOST);
    try {
      Throwable refused = catchThrowable(() -> AppArmorSessionPolicy.unload(names.sessionId(), SandboxTimeouts.defaults(),
          AppArmorSessionPolicy.helperDeadlineMillis(SandboxTimeouts.defaults()), TestHostTools.SUDO, stillLists,
          PrivilegedProcesses::start));

      assertThat(refused)
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessageContaining("the kernel still lists");
    } finally {
      AppArmorSessionPolicy.unload(names.sessionId(), SandboxTimeouts.defaults(), TestHostTools.SUDO);
    }
  }

  private static void load(AppArmorSessionProfileNames names, Path loadedProfiles) {
    AppArmorSessionPolicy.load(new SpellingExpansion(List.of(), List.of(), Map.of()), names, new BwrapSessionPaths(
        BwrapSessionStore.SESSIONS_DIRECTORY.resolve(names.sessionId())
            .resolve("session"), false), SandboxTimeouts.defaults(), BwrapArgvGenerator.pathsThisBootstrapMountsOver(), TestHostTools.SUDO,
        loadedProfiles);
  }

  private Void loop(String name, Map<String, Integer> refusals, AtomicInteger ran) throws IOException {
    BwrapSandboxedProcessLauncher launcher = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, new KernelBwrapLaunchHost());
    Path root = Files.createDirectories(scratch.toRealPath()
        .resolve(name));
    for (int round = 0; round < ROUNDS; round++) {
      try (SandboxedProcess process = launcher.launch(SandboxLaunchRequest.command("/bin/true")
          .sandboxRoot(root)
          .logFile(root.resolveSibling(name + ".log")
              .toFile())
          .allowFilesystem(RulePath.tree(root), "the root", AccessKind.READ)
          .build())) {
        process.waitFor(PAYLOAD_LIMIT);
        if (process.exitCode()
            .equals(java.util.Optional.of(0))) {
          ran.incrementAndGet();
        }
      } catch (RuntimeException refused) {
        refusals.merge(String.valueOf(refused.getMessage())
            .replaceAll("[0-9a-f]{32}", "ID"), 1, Integer::sum);
      }
    }
    return null;
  }
}
