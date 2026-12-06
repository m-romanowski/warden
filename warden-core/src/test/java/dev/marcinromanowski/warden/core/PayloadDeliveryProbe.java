package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchInterruptedException;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.UnaryOperator;

final class PayloadDeliveryProbe {

  static final String AT_REST = "at-rest";
  static final String FILE_SIZE_LIMIT = "file-size-limit";
  static final String KILLED_OUTER = "killed-outer";
  static final String INTERRUPTED = "interrupted";
  static final String VIEW = "view";
  static final String PLAIN = "plain";
  static final String JVM_VARIABLE = "JVM_DECOY";
  static final String JVM_VALUE = "JVM-FAKE-DECOY-NOT-REAL-aaaa";
  static final int KILLED_RUNS = 40;
  static final int INTERRUPTED_RUNS = 60;

  private static final String CALLER_VARIABLE = "CALLER_DECOY";
  private static final String CALLER_VALUE = "CALLER-FAKE-DECOY-NOT-REAL-aaaa";
  private static final Duration END_LIMIT = Duration.ofSeconds(30);
  private static final long LATEST_KILL_MICROS = 3000;
  private static final long LATEST_INTERRUPT_MICROS = 6_000;
  private static final Set<String> NOT_OF_THE_JVM = notOfTheJvm();
  private static final String REFERENCE = "exec /bin/sh -c 'exec \"$0\" \"$@\"' /usr/bin/env -0 > \"$0\"";
  private static final String BRIDGE_SCRIPT = Path.of(AppArmorProfileGenerator.BWRAP_BRIDGE_DIRECTORY)
      .resolve(BwrapSessionPaths.BRIDGE_SCRIPT_FILE_NAME)
      .toString();

  private PayloadDeliveryProbe() {
  }

  static Map<String, String> run(String scenario, Path root, List<String> more) throws Exception {
    return switch (scenario) {
      case AT_REST -> atRest(root);
      case FILE_SIZE_LIMIT -> fileSizeLimit(root, more.get(0), largeCallerValues(more.get(1)));
      case KILLED_OUTER -> killedOuter(root, largeCallerValues(more.get(0)));
      case INTERRUPTED -> interrupted(root, largeCallerValues(more.get(0)));
      case VIEW -> view(root);
      case PLAIN -> plain(root, more);
      default -> throw new IllegalArgumentException("unknown scenario " + scenario);
    };
  }

  static Map<String, String> largeCallerValues(String countAndBytes) {
    String[] given = countAndBytes.split("x");
    String value = "x".repeat(Integer.parseInt(given[1]));
    Map<String, String> caller = new LinkedHashMap<>();
    for (int index = 0; index < Integer.parseInt(given[0]); index++) {
      caller.put("X_LARGE_" + index, value);
    }
    return caller;
  }

  static UnaryOperator<List<String>> bridgeStartingAfter(Path sleep, Duration delay) {
    return argv -> {
      List<String> delayed = new ArrayList<>(argv);
      int script = delayed.indexOf(BRIDGE_SCRIPT);
      String shell = delayed.get(script - 1);
      delayed.set(script, "-c");
      delayed.add(script + 1, "'" + sleep + "' " + delay.toSeconds() + "; exec '" + shell + "' '" + BRIDGE_SCRIPT + "' \"$@\"");
      delayed.add(script + 2, BRIDGE_SCRIPT);
      return delayed;
    };
  }

  private static Map<String, String> atRest(Path root) throws Exception {
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    List<String> waiting = new ArrayList<>();
    List<String> running = new ArrayList<>();
    Set<String> payloadHolds = new TreeSet<>();
    SeamedCaptureLaunchHost[] host = new SeamedCaptureLaunchHost[1];
    host[0] = SeamedCaptureLaunchHost.after(_ -> {
      try {
        PayloadLoaderEnforcementTest.awaitTheLoaderReading(host[0].session());
        waiting.addAll(atRest(host[0].session()));
      } catch (IOException unreadable) {
        waiting.add(unreadable.toString());
      }
    });
    Map<String, String> caller = Map.of(CALLER_VARIABLE, CALLER_VALUE);
    try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), diagnostics::add, host[0])
        .launch(PlumbingEnvironmentEnforcementTest.request(root, caller, "/bin/sleep 20", Optional.empty(), JVM_VARIABLE))) {
      long deadline = System.nanoTime() + END_LIMIT.toNanos();
      while (payloadHolds.isEmpty() && process.isAlive() && System.nanoTime() - deadline < 0) {
        payloadHolds.addAll(payloadHolds(host[0].sessionId()));
      }
      running.addAll(atRest(host[0].session()));
      process.destroyForcibly();
    }
    Map<String, String> reported = new TreeMap<>();
    reported.put("exit", "done");
    reported.put("payload-holds", String.valueOf(payloadHolds));
    reported.put("waiting", String.valueOf(waiting));
    reported.put("running", String.valueOf(running));
    reported.put("log", String.valueOf(heldBy(Files.readString(root.resolveSibling(root.getFileName() + ".log"),
        StandardCharsets.ISO_8859_1))));
    reported.put("diagnostics", String.valueOf(heldBy(String.join("\n", diagnostics))));
    return reported;
  }

  private static List<String> atRest(BwrapSession session) throws IOException {
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of(String.valueOf(session.root()
        .getFileName()));
    List<String> found = new ArrayList<>(SessionCarriers.holding(names, session.root(), JVM_VALUE.getBytes(StandardCharsets.US_ASCII)));
    found.addAll(SessionCarriers.holding(names, session.root(), CALLER_VALUE.getBytes(StandardCharsets.US_ASCII)));
    return found;
  }

  private static Set<String> payloadHolds(String sessionId) throws IOException {
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of(sessionId);
    Set<String> held = new TreeSet<>();
    for (long pid : SessionCarriers.of(names)) {
      if (SessionCarriers.exeOf(pid)
          .endsWith("/sleep") && SessionCarriers.labelOf(pid)
          .contains(names.sessionProfile())) {
        Map<String, String> environment = SessionCarriers.environmentOf(pid);
        if (JVM_VALUE.equals(environment.get(JVM_VARIABLE))) {
          held.add("JVM");
        }
        if (CALLER_VALUE.equals(environment.get(CALLER_VARIABLE))) {
          held.add("CALLER");
        }
      }
    }
    return held;
  }

  private static List<String> heldBy(String text) {
    List<String> held = new ArrayList<>();
    for (String wanted : List.of(JVM_VARIABLE, JVM_VALUE, CALLER_VARIABLE, CALLER_VALUE)) {
      if (text.contains(wanted)) {
        held.add(wanted);
      }
    }
    return held;
  }

  private static Map<String, String> fileSizeLimit(Path root, String softAndHard, Map<String, String> caller) throws Exception {
    DescriptorExhaustionProbe.requireZero(TestProcesses.run(List.of("/usr/bin/prlimit", "--pid", String.valueOf(ProcessHandle.current()
        .pid()), "--fsize=" + softAndHard)));
    Map<String, String> reported = new TreeMap<>();
    try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, new KernelBwrapLaunchHost())
        .launch(PlumbingEnvironmentEnforcementTest.request(root, caller,
            "ulimit -S -f; ulimit -H -f; /usr/bin/env -0 | /usr/bin/wc -c", Optional.empty()))) {
      process.waitFor(END_LIMIT);
      reported.put("exit", String.valueOf(process.exitCode()));
    } catch (SandboxEstablishmentException refused) {
      reported.put("exit", "refused " + refused.getMessage());
    }
    List<String> printed = Files.readAllLines(root.resolveSibling(root.getFileName() + ".log"));
    reported.put("soft", printed.isEmpty() ? "none" : printed.get(0));
    reported.put("hard", printed.size() < 2 ? "none" : printed.get(1));
    reported.put("bytes", printed.size() < 3 ? "0" : printed.get(2));
    return reported;
  }

  private static String bytesThePayloadGets(Path root, Map<String, String> caller) throws Exception {
    try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, new KernelBwrapLaunchHost())
        .launch(PlumbingEnvironmentEnforcementTest.request(root, caller, "/usr/bin/env -0 | /usr/bin/wc -c", Optional.empty()))) {
      process.waitFor(END_LIMIT);
    }
    return Files.readString(root.resolveSibling(root.getFileName() + ".log"))
        .strip();
  }

  private static Map<String, String> killedOuter(Path root, Map<String, String> caller) throws Exception {
    final String bytes = bytesThePayloadGets(root, caller);
    long longest = 0;
    List<String> wrong = new ArrayList<>();
    Map<String, Integer> outcomes = new TreeMap<>();
    for (int run = 0; run < KILLED_RUNS; run++) {
      long delay = TimeUnit.MICROSECONDS.toNanos(LATEST_KILL_MICROS * run / KILLED_RUNS);
      SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(outer -> {
        long until = System.nanoTime() + delay;
        while (System.nanoTime() - until < 0) {
          Thread.onSpinWait();
        }
        outer.destroyForcibly();
      });
      long began = System.nanoTime();
      try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host)
          .launch(PlumbingEnvironmentEnforcementTest.request(root, caller, "/bin/sleep 1", Optional.empty()))) {
        outcomes.merge("launched", 1, Integer::sum);
        process.destroyForcibly();
      } catch (SandboxEstablishmentException refused) {
        outcomes.merge("refused", 1, Integer::sum);
      } catch (RuntimeException failed) {
        wrong.add("run " + run + " " + failed);
      }
      longest = Math.max(longest, System.nanoTime() - began);
      if (!SessionCarriers.of(AppArmorSessionProfileNames.of(host.sessionId()))
          .isEmpty()) {
        wrong.add("run " + run + " left carriers");
      }
    }
    return Map.of("exit", "done", "bytes", bytes, "longest-millis", String.valueOf(Duration.ofNanos(longest)
        .toMillis()), "wrong", String.valueOf(wrong), "outcomes", String.valueOf(outcomes));
  }

  private static Map<String, String> interrupted(Path root, Map<String, String> caller) throws Exception {
    final String bytes = bytesThePayloadGets(root, caller);
    List<String> refused = new ArrayList<>();
    List<String> lost = new ArrayList<>();
    int sent = 0;
    int refusedAsInterrupted = 0;
    Thread launching = Thread.currentThread();
    for (int run = 0; run < INTERRUPTED_RUNS; run++) {
      long delay = LATEST_INTERRUPT_MICROS * run / INTERRUPTED_RUNS;
      AtomicLong interruptedAt = new AtomicLong(Long.MAX_VALUE);
      Thread interrupting = Thread.ofPlatform()
          .daemon()
          .unstarted(() -> {
            SandboxedPayloadRows.pause(Duration.of(delay, ChronoUnit.MICROS));
            launching.interrupt();
            interruptedAt.set(System.nanoTime());
          });
      SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.beforeTheStart(_ -> interrupting.start());
      try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host)
          .launch(PlumbingEnvironmentEnforcementTest.request(root, caller, "/bin/sleep 1", Optional.empty()))) {
        long returned = System.nanoTime();
        boolean kept = Thread.interrupted();
        if (kept) {
          sent++;
        }
        if (!kept && interruptedAt.get() - returned < 0) {
          lost.add("run " + run + " after " + delay + " us");
        }
        process.destroyForcibly();
      } catch (SandboxLaunchInterruptedException interrupted) {
        refusedAsInterrupted++;
        if (!Thread.interrupted()) {
          lost.add("run " + run + " refused after " + delay + " us");
        }
      } catch (RuntimeException failed) {
        refused.add("run " + run + " after " + delay + " us " + failed.getMessage());
      }
      joinedThroughInterrupts(interrupting);
      Thread.interrupted();
    }
    return Map.of("exit", "done", "bytes", bytes, "refused", String.valueOf(refused), "kept-flag", String.valueOf(sent), "lost-flag",
        String.valueOf(lost), "refused-as-interrupted", String.valueOf(refusedAsInterrupted));
  }

  private static void joinedThroughInterrupts(Thread thread) {
    while (thread.isAlive()) {
      try {
        thread.join();
      } catch (InterruptedException _) {
        SandboxedPayloadRows.pause(Duration.ofMillis(1));
      }
    }
  }

  private static Map<String, String> plain(Path root, List<String> names) throws IOException {
    ObservedPayload payload = PayloadParityProbe.launchReportingTheEnvironment(root, Map.of());
    Map<String, String> reported = new TreeMap<>();
    reported.put("exit", String.valueOf(payload.exit()));
    names.forEach(name -> reported.put(name, payload.variable(name)));
    return reported;
  }

  private static Map<String, String> view(Path root) throws Exception {
    ObservedPayload payload = PayloadParityProbe.launchReportingTheEnvironment(root, Map.of(), Embedder.VARIABLES);
    Path output = root.resolveSibling(root.getFileName() + ".reference");
    Process reference = TestProcesses.startWithoutTheWrapper(List.of("/bin/sh", "-c", REFERENCE, output.toString()), root, Map.of());
    reference.getInputStream()
        .readAllBytes();
    reference.waitFor();
    Map<String, byte[]> given = PayloadParityProbe.variables(Files.readAllBytes(output));
    Map<String, byte[]> got = new TreeMap<>(payload.environment());
    Set<String> inherited = new TreeSet<>(InheritanceDecoys.LISTED);
    inherited.addAll(Embedder.VARIABLES);
    given.keySet()
        .retainAll(inherited);
    NOT_OF_THE_JVM.forEach(got::remove);
    Map<String, String> reported = new TreeMap<>();
    reported.put("exit", String.valueOf(payload.exit()));
    reported.put("names", String.valueOf(got.size()));
    reported.put("differing", String.valueOf(PayloadParityProbe.differing(given, got)));
    for (String name : Embedder.VARIABLES) {
      reported.put(name, payload.variable(name));
    }
    return reported;
  }

  private static Set<String> notOfTheJvm() {
    Set<String> names = new TreeSet<>(InheritanceDecoys.linuxProxySet(PayloadParityProbe.PROXY)
        .keySet());
    names.add("PWD");
    return Set.copyOf(names);
  }
}
