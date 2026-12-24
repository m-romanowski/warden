package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.LINUX)
@KernelTest
class PolicyLoadStopEnforcementTest {

  private static final Duration LIMIT = Duration.ofSeconds(60);
  private static final int STOPS = 20;
  private static final int DENIED_NAMES = 60;
  private static final int ENDED_BY_KILL = 137;
  private static final String STOPPED_PARSER =
      "#!/bin/sh\ncase \" $* \" in *\" -a \"*) ;; *) exec " + GeneratedPolicyHelper.INSTALLED_PARSER + " \"$@\" ;; esac\n"
          + "/usr/bin/setsid " + GeneratedPolicyHelper.INSTALLED_PARSER + " \"$@\" &\np=$!\n/bin/sleep DELAY\n"
          + "[ \"$p\" -gt 1 ] && /bin/kill -KILL -- \"-$p\"\nwait \"$p\"\n";

  @TempDir
  private Path scratch;

  @ParameterizedTest
  @ValueSource(strings = {"bwrap", "unpriv", "denies", "sandbox"})
  void loadThatFindsOneOfItsNamesLoadedIsRefusedAndTheUnloadLeavesNone(String kind) throws IOException {
    String taken = GeneratedPolicyHelper.newSessionId();
    String clean = GeneratedPolicyHelper.newSessionId();
    try {
      KernelProfiles.add(scratch, "warden-" + kind + "-" + taken, "  /etc/hostname r,\n");

      final HelperRun refused = installed("load", taken);
      final HelperRun loaded = installed("load", clean);
      final HelperRun unloaded = installed("unload", taken);

      assertThat(refused.exit())
          .isEqualTo(73);
      assertThat(refused.err())
          .contains("warden-load-refused: a profile of this session is already loaded");
      assertThat(loaded.exit())
          .isZero();
      assertThat(KernelProfiles.of(clean))
          .hasSize(4);
      assertThat(unloaded.exit())
          .isZero();
      assertThat(KernelProfiles.of(taken))
          .isEmpty();
    } finally {
      LeftSessions.unloadIfLoaded(taken);
      LeftSessions.unloadIfLoaded(clean);
    }
  }

  @Test
  void loadWhoseParserIsKilledFailsAndTheUnloadLeavesNoneOfItsNames() throws Exception {
    loadWithoutaStopHoldsAllFourNames();
    List<Integer> leftLoaded = new ArrayList<>();
    int stopped = 0;
    for (int stop = 0; stop < STOPS; stop++) {
      String id = GeneratedPolicyHelper.newSessionId();
      String delay = String.format("0.%03d", stop * 15);
      try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
          .parserScript(STOPPED_PARSER.replace("DELAY", delay))
          .build()) {
        HelperRun load = helper.run(List.of(), manyDenies(id), "load", id);
        List<String> loaded = KernelProfiles.of(id);
        HelperRun unload = helper.run(List.of(), "", "unload", id);

        assertThat(load.exit())
            .isIn(0, ENDED_BY_KILL);
        if (load.exit() == ENDED_BY_KILL) {
          stopped++;
          leftLoaded.add(loaded.size());
        } else {
          assertThat(loaded)
              .hasSize(4);
        }
        assertThat(unload.exit())
            .isZero();
        assertThat(KernelProfiles.of(id))
            .isEmpty();
      } finally {
        LeftSessions.unloadIfLoaded(id);
      }
    }
    System.out.println("OBSERVED stopped=" + stopped + " of " + STOPS + " names left loaded by the stopped " + leftLoaded);

    assertThat(stopped)
        .isPositive();
  }

  private void loadWithoutaStopHoldsAllFourNames() throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    try (GeneratedPolicyHelper helper = GeneratedPolicyHelper.in(scratch)
        .handingOffParser(Duration.ZERO)
        .build()) {
      HelperRun load = helper.run(List.of(), manyDenies(id), "load", id);

      assertThat(load.exit())
          .isZero();
      assertThat(KernelProfiles.of(id))
          .containsExactlyInAnyOrderElementsOf(AppArmorSessionProfileNames.of(id)
              .all());
    } finally {
      LeftSessions.unloadIfLoaded(id);
    }
  }

  private HelperRun installed(String action, String id) throws IOException {
    return HelperRun.finished(HelperRun.start(scratch, List.of("/usr/bin/sudo", "-n", AppArmorSessionPolicy.POLICY_HELPER.toString(),
        action, id), HelperBodies.READING_EVERYTHING), LIMIT);
  }

  private static String manyDenies(String id) {
    List<FilesystemRule> rules = IntStream.range(0, DENIED_NAMES)
        .mapToObj(index -> FilesystemRule.deny(RulePath.glob("**/*.denied" + index + "-*"), "many", AccessKind.READ, AccessKind.WRITE))
        .toList();
    return AppArmorProfileGenerator.sessionProfileBody("warden-sandbox-" + id, rules, Optional.empty(), Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver());
  }
}
