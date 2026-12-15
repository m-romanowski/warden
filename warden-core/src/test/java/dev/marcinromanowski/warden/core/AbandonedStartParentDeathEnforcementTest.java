package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class AbandonedStartParentDeathEnforcementTest {

  private static final Duration END_LIMIT = Duration.ofSeconds(10);
  private static final Duration SURVIVAL_WINDOW = Duration.ofSeconds(2);
  private static final Duration RELEASE_LIMIT = Duration.ofSeconds(30);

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
  void abandonedStartWhoseListIsDroppedEndsItsNamespaceOnceItsOuterIsKilledThroughTheParentDeathSignal() throws Exception {
    AbandonedStartHost host = new AbandonedStartHost(UnaryOperator.identity(), END_LIMIT);

    AbandonedStartObservation observed = abandonedAndKilled(host, "with");

    assertThat(observed.thrown())
        .isInstanceOf(AbandonedStart.class);
    assertThat(observed.inside())
        .isNotEmpty();
    assertThat(observed.survivors())
        .isEmpty();
    assertThat(observed.ran())
        .isFalse();
  }

  @Test
  void abandonedStartWithoutTheParentDeathSignalKeepsItsNamespaceRunningPastTheOuterKill() throws Exception {
    AbandonedStartHost host = new AbandonedStartHost(FastExitKernelEnforcementTest::withoutTheParentDeathSignal, SURVIVAL_WINDOW);

    AbandonedStartObservation observed = abandonedAndKilled(host, "without");

    assertThat(observed.thrown())
        .isInstanceOf(AbandonedStart.class);
    assertThat(observed.inside())
        .isNotEmpty();
    assertThat(observed.survivors())
        .isNotEmpty();
    assertThat(observed.ran())
        .isFalse();
  }

  private AbandonedStartObservation abandonedAndKilled(AbandonedStartHost host, String name) throws Exception {
    Path root = Files.createDirectories(scratch.resolve(name))
        .toRealPath();
    Path marker = root.resolve("ran");
    SandboxLaunchRequest request = HeldStartProbe.request(root, List.of("/bin/sh", "-c", "echo ran > \"$0\"", marker.toString()));
    Throwable thrown;
    try {
      thrown = catchThrowable(() -> new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host)
          .launch(request));
    } finally {
      host.letTheStartEnd();
    }
    boolean released = host.awaitReleased(RELEASE_LIMIT);
    System.out.println("OBSERVED " + name + " --die-with-parent: refusal " + thrown + ", in the namespace before the outer KILL "
        + host.inside() + ", after it " + host.after() + ", left past the window " + host.survivors() + ", released " + released
        + ", payload ran " + Files.exists(marker));
    assertThat(released)
        .isTrue();
    return new AbandonedStartObservation(thrown, host.inside(), host.survivors(), Files.exists(marker));
  }
}
