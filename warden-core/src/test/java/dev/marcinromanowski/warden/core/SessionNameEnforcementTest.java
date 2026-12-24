package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxEndScanKind;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.LINUX)
@KernelTest
class SessionNameEnforcementTest {

  private static final Duration LIMIT = Duration.ofSeconds(30);
  private static final String EVERYTHING = "  file rwlkm /{**,},\n  signal,\n";

  @TempDir
  private Path scratch;

  @ParameterizedTest
  @ValueSource(strings = {"bwrap", "unpriv", "denies", "sandbox"})
  void liveTaskUnderOneOfTheNamesAloneKeepsItLoadedAndItsEndLetsTheUnloadRemoveIt(String kind) throws Exception {
    String id = GeneratedPolicyHelper.newSessionId();
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of(id);
    String name = "warden-" + kind + "-" + id;
    Process bystander = TestProcesses.start(List.of("/bin/sleep", "600"));
    Process carrier = null;
    try {
      KernelProfiles.add(scratch, name, EVERYTHING);
      carrier = TestProcesses.start(List.of("aa-exec", "-p", name, "--", "/bin/sleep", "600"));
      awaitCarrier(names, carrier);

      final HelperRun kept = unload(id);
      final List<String> stillLoaded = KernelProfiles.of(id);
      Set<String> leftBehind = new InstalledHelperSessionSources()
          .loadedIds();
      SandboxEndScanOutcome scanned = SessionProcesses.onThisHost()
          .scan(id);
      final boolean ended = carrier.waitFor(LIMIT.toSeconds(), TimeUnit.SECONDS);
      HelperRun removed = unload(id);

      assertThat(names.all())
          .contains(name);
      assertThat(kept.exit())
          .isEqualTo(75);
      assertThat(stillLoaded)
          .containsExactly(name);
      assertThat(leftBehind)
          .contains(id);
      assertThat(scanned.kind())
          .isEqualTo(SandboxEndScanKind.EMPTY);
      assertThat(ended)
          .isTrue();
      assertThat(bystander.isAlive())
          .isTrue();
      assertThat(removed.exit())
          .isZero();
      assertThat(KernelProfiles.of(id))
          .isEmpty();
    } finally {
      bystander.destroyForcibly();
      if (carrier != null) {
        carrier.destroyForcibly()
            .waitFor();
      }
      LeftSessions.unloadIfLoaded(id);
    }
  }

  private HelperRun unload(String id) throws IOException {
    return HelperRun.finished(HelperRun.start(scratch, List.of("/usr/bin/sudo", "-n", AppArmorSessionPolicy.POLICY_HELPER.toString(),
        "unload", id), ""), LIMIT);
  }

  private static void awaitCarrier(AppArmorSessionProfileNames names, Process carrier) throws IOException {
    long deadline = System.nanoTime() + LIMIT.toNanos();
    while (!SessionCarriers.of(names)
        .contains(carrier.pid())) {
      if (System.nanoTime() - deadline >= 0) {
        throw new IllegalStateException("no task carries a name of " + names.sessionId() + ": " + SessionCarriers.labelOf(carrier.pid()));
      }
      SandboxedPayloadRows.pause(Duration.ofMillis(20));
    }
  }
}
