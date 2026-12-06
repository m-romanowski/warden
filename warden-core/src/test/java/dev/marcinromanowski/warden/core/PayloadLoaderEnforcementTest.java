package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.function.Predicate;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class PayloadLoaderEnforcementTest {

  private static final Duration END_LIMIT = Duration.ofSeconds(30);
  private static final Duration SEEN_LIMIT = Duration.ofSeconds(5);
  private static final Duration HELD = Duration.ofMillis(500);
  private static final Duration DRAINED = Duration.ofMillis(500);
  private static final int SAMPLES = 5;
  private static final int SANDBOX_CONTROL_PLANE_PORT = 9878;
  private static final Set<String> LOADER_ENVIRONMENT = Set.of("PATH", "PWD", "HOME");
  private static final String MEMFD = "memfd:";
  private static final String UNLINKED = " (deleted)";
  private static final String ENFORCE = " (enforce)";
  private static final String BRIDGE = "bridge";
  private static final String FORK_OF_THE_BRIDGE = "fork of the bridge";
  private static final String BWRAP_OUTER = "bwrap outer";
  private static final String BWRAP_INIT = "bwrap init";

  @TempDir
  private Path scratch;

  @Test
  void loaderWaitsForTheLaunchersCaptureUnderTheSessionsFullStackAndThePayloadRunsUnderItOnlyAfterwards() throws Exception {
    Path root = root("waiting");
    List<String> waiting = new ArrayList<>();
    List<String> labelsWhileWaiting = new ArrayList<>();
    Set<String> heldWhileWaiting = new TreeSet<>();
    SeamedCaptureLaunchHost[] host = new SeamedCaptureLaunchHost[1];
    host[0] = SeamedCaptureLaunchHost.after(_ -> {
      try {
        awaitTheLoaderReading(host[0].session())
            .ifPresent(loader -> {
              heldWhileWaiting.addAll(SessionCarriers.environmentOf(loader)
                  .keySet());
              for (int sample = 0; sample < SAMPLES; sample++) {
                waiting.add(SessionCarriers.labelOf(loader));
                SandboxedPayloadRows.pause(HELD.dividedBy(SAMPLES));
              }
            });
        labelsWhileWaiting.addAll(LabelWriter.read(root));
      } catch (IOException unreadable) {
        throw new UncheckedIOException(unreadable);
      }
    });
    Path program = LabelWriter.compiledIn(root);
    List<String> labels;
    try (SandboxedProcess process = launcher(host[0])
        .launch(HeldStartProbe.request(root, LabelWriter.command(program, root)))) {
      labels = awaitedLabels(root);
      process.destroyForcibly();
    }
    String stack = AppArmorSessionProfileNames.of(host[0].sessionId())
        .stackedLabel();
    System.out.println("OBSERVED loader waiting " + waiting.size() + " holds " + heldWhileWaiting + " payload labels while waiting "
        + labelsWhileWaiting.size() + " after " + labels.stream()
        .distinct()
        .toList());

    assertThat(waiting)
        .hasSize(SAMPLES)
        .containsOnly(stack + ENFORCE);
    assertThat(LOADER_ENVIRONMENT)
        .containsAll(heldWhileWaiting);
    assertThat(labelsWhileWaiting)
        .isEmpty();
    assertThat(labels)
        .isNotEmpty()
        .allMatch(label -> label.startsWith(stack));
  }

  @Test
  void outerAndInitBwrapAndOneBridgeWithItsForksHoldTheEnvironmentsDescriptorBeforeThePayloadNeverSocatOrSleepAndNoProcessOnceItRuns()
      throws Exception {
    assertHeldOnlyByWardensOwnBeforeThePayloadAndByNoProcessOnceItRuns("descriptors", _ -> link -> link.contains(MEMFD),
        List.of(BWRAP_OUTER, BWRAP_INIT, BRIDGE, FORK_OF_THE_BRIDGE));
  }

  @Test
  void oneBridgeWithItsForksAloneHoldTheGateBeforeThePayloadNeitherBwrapsOuterNorItsInitNorSocatOrSleepAndNoProcessOnceItRuns()
      throws Exception {
    assertHeldOnlyByWardensOwnBeforeThePayloadAndByNoProcessOnceItRuns("gate", session -> {
      String gate = session.toolsDirectory()
          .resolve(FifoLaunchGate.FILE_NAME)
          .toString();
      return link -> link.equals(gate) || link.equals(gate + UNLINKED);
    }, List.of(BRIDGE, FORK_OF_THE_BRIDGE));
  }

  private void assertHeldOnlyByWardensOwnBeforeThePayloadAndByNoProcessOnceItRuns(String name,
      Function<BwrapSession, Predicate<String>> heldDescriptor, List<String> holderRoles) throws Exception {
    Path root = root(name);
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.beforeTheStart(BridgePlumbingPathEnforcementTest::delayTheEgressListener);
    Set<String> seen = new TreeSet<>();
    Set<String> holding = new TreeSet<>();
    Set<String> holders = new TreeSet<>();
    Set<String> seenAfter = new TreeSet<>();
    Set<String> holdingAfter = new TreeSet<>();
    try (SandboxedProcess process = launcher(host)
        .launch(PlumbingEnvironmentEnforcementTest.request(root, Map.of(), "echo started > '" + root.resolve("started")
            + "'; /bin/sleep 5", Optional.of(URI.create("http://127.0.0.1:" + SANDBOX_CONTROL_PLANE_PORT))))) {
      AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of(host.sessionId());
      Predicate<String> held = heldDescriptor.apply(host.session());
      long deadline = System.nanoTime() + END_LIMIT.toNanos();
      while (!Files.exists(root.resolve("started")) && System.nanoTime() - deadline < 0) {
        scan(names, held, seen, holding, holders);
      }
      SandboxedPayloadRows.pause(DRAINED);
      for (int sample = 0; sample < SAMPLES; sample++) {
        scan(names, held, seenAfter, holdingAfter, new TreeSet<>());
      }
      process.destroyForcibly();
    }
    System.out.println("OBSERVED before the payload seen " + seen + " holding " + holding + " holders " + holders + " after seen "
        + seenAfter + " holding " + holdingAfter);

    assertThat(seen)
        .contains(BwrapSessionPaths.SOCAT_FILE_NAME, BwrapSessionPaths.SLEEP_FILE_NAME, "target-shell");
    assertThat(holders.stream()
        .map(holder -> holder.substring(holder.indexOf(' ') + 1))
        .toList())
        .containsOnlyOnce(BRIDGE)
        .isSubsetOf(holderRoles);
    assertThat(seenAfter)
        .contains(BwrapSessionPaths.SOCAT_FILE_NAME, BwrapSessionPaths.SLEEP_FILE_NAME, "bwrap");
    assertThat(holdingAfter)
        .isEmpty();
  }

  @Test
  void valuesOfTheJvmAndOfTheCallerRestInNoFileNoCommandLineNoLogAndNoDiagnosticsLineWhileTheLoaderWaitsAndWhileThePayloadRuns()
      throws Exception {
    Path root = root("at-rest");
    List<byte[]> environment = List.of(ExactEnvironment.entry("PATH=/usr/bin:/bin"), ExactEnvironment.entry("HOME=" + root),
        ExactEnvironment.entry("LANG=C.UTF-8"), ExactEnvironment.entry(PayloadDeliveryProbe.JVM_VARIABLE + "="
            + PayloadDeliveryProbe.JVM_VALUE));
    Map<String, String> reported = ExactEnvironment.probe(scratch, root, environment, PayloadDeliveryProbe.AT_REST);

    assertThat(reported)
        .containsEntry("exit", "done")
        .containsEntry("payload-holds", "[CALLER, JVM]")
        .containsEntry("waiting", "[]")
        .containsEntry("running", "[]")
        .containsEntry("log", "[]")
        .containsEntry("diagnostics", "[]");
  }

  private static String roleOf(long pid, String name) {
    return switch (name) {
      case "payload-shell" -> BRIDGE;
      case "target-shell" -> SessionCarriers.exeOf(parentOf(pid))
          .endsWith("/bwrap") ? BRIDGE : FORK_OF_THE_BRIDGE;
      case "bwrap" -> initOrOuter(pid);
      default -> name;
    };
  }

  private static String initOrOuter(long pid) {
    String status;
    try {
      status = Files.readString(Path.of("/proc", String.valueOf(pid), "status"));
    } catch (IOException gone) {
      return "bwrap that ended";
    }
    if (NamespaceInit.namesInit(status)) {
      return BWRAP_INIT;
    }
    return status.lines()
        .anyMatch(line -> line.startsWith("NSpid:") && line.split("\t").length == 2) ? BWRAP_OUTER : BRIDGE;
  }

  private static long parentOf(long pid) {
    try {
      String stat = Files.readString(Path.of("/proc", String.valueOf(pid), "stat"));
      return Long.parseLong(stat.substring(stat.lastIndexOf(')') + 2)
          .split(" ")[1]);
    } catch (IOException gone) {
      return 0;
    }
  }

  private static void scan(AppArmorSessionProfileNames names, Predicate<String> held, Set<String> seen, Set<String> holding,
      Set<String> holders) throws IOException {
    for (long pid : SessionCarriers.of(names)) {
      List<String> descriptors = SessionCarriers.descriptorsOf(pid);
      String exe = SessionCarriers.exeOf(pid);
      String name = exe.substring(exe.lastIndexOf('/') + 1);
      if (descriptors.isEmpty() || name.isEmpty()) {
        continue;
      }
      seen.add(name);
      if (descriptors.stream()
          .anyMatch(held)) {
        holding.add(name);
        holders.add(pid + " " + roleOf(pid, name));
      }
    }
  }

  static Optional<Long> awaitTheLoaderReading(BwrapSession session) throws IOException {
    String loader = session.sessionDirectory()
        .resolve(BwrapSessionPaths.PAYLOAD_SHELL_FILE_NAME)
        .toString();
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of(String.valueOf(session.root()
        .getFileName()));
    long deadline = System.nanoTime() + SEEN_LIMIT.toNanos();
    while (System.nanoTime() - deadline < 0) {
      for (long pid : SessionCarriers.of(names)) {
        if (SessionCarriers.exeOf(pid)
            .equals(loader) && readsPipe(pid)) {
          return Optional.of(pid);
        }
      }
      SandboxedPayloadRows.pause(Duration.ofMillis(20));
    }
    return Optional.empty();
  }

  private static boolean readsPipe(long pid) {
    return new String(SessionCarriers.readOrEmpty(Path.of("/proc", String.valueOf(pid), "wchan")), StandardCharsets.US_ASCII)
        .contains("pipe_read");
  }

  private static List<String> awaitedLabels(Path root) throws IOException {
    long deadline = System.nanoTime() + END_LIMIT.toNanos();
    List<String> labels = LabelWriter.read(root);
    while (labels.isEmpty() && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(20));
      labels = LabelWriter.read(root);
    }
    return labels;
  }

  private static BwrapSandboxedProcessLauncher launcher(BwrapLaunchHost host) {
    return new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host);
  }

  private Path root(String name) throws IOException {
    return Files.createDirectories(scratch.resolve(name))
        .toRealPath();
  }
}
