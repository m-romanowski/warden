package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

final class PayloadInheritanceProbe {

  static final String EXACT = "inheritance-exact";
  static final String CARRIERS = "inheritance-carriers";
  static final String HANDED = "inheritance-handed";
  static final String PROC = "inheritance-proc";

  private static final Duration END_LIMIT = Duration.ofSeconds(30);
  private static final String MEMFD = "memfd:";
  private static final String NAMING_THE_JVM = "if [ -e \"/proc/$0\" ]; then echo jvm=present; else echo jvm=absent; fi; "
      + "echo own=$(/usr/bin/cat /proc/self/environ | /usr/bin/tr '\\0' '\\n' | /usr/bin/grep -c '^"
      + InheritanceDecoys.CALLER_MARKER + "=')";

  private PayloadInheritanceProbe() {
  }

  static Map<String, String> run(String scenario, Path root, List<String> more) throws Exception {
    return switch (scenario) {
      case EXACT -> exact(root);
      case CARRIERS -> carriers(root);
      case HANDED -> handed(root, Path.of(more.get(0)));
      case PROC -> proc(root);
      default -> throw new IllegalArgumentException("unknown scenario " + scenario);
    };
  }

  private static Map<String, String> exact(Path root) throws Exception {
    Map<String, byte[]> expected = new TreeMap<>(PayloadParityProbe.identifierVariablesOfThisJvm());
    expected.keySet()
        .retainAll(InheritanceDecoys.LISTED);
    InheritanceDecoys.callers()
        .forEach((name, value) -> expected.put(name, value.getBytes(StandardCharsets.US_ASCII)));
    InheritanceDecoys.linuxProxySet(PayloadParityProbe.PROXY)
        .forEach((name, value) -> expected.put(name, value.getBytes(StandardCharsets.US_ASCII)));
    expected.put("PWD", root.toString()
        .getBytes(StandardCharsets.US_ASCII));
    ObservedPayload observed = PayloadParityProbe.launchReportingTheEnvironment(root, InheritanceDecoys.callers());
    Map<String, String> reported = controls(root);
    reported.put("exit", String.valueOf(observed.exit()));
    reported.put("names", String.valueOf(observed.environment()
        .size()));
    reported.put("differing", String.valueOf(PayloadParityProbe.differing(expected, observed.environment())));
    return reported;
  }

  private static Map<String, String> carriers(Path root) throws Exception {
    SeamedCaptureLaunchHost[] host = new SeamedCaptureLaunchHost[1];
    Set<String> waitingJvm = new TreeSet<>();
    Set<String> waitingCaller = new TreeSet<>();
    host[0] = SeamedCaptureLaunchHost.after(_ -> {
      try {
        PayloadLoaderEnforcementTest.awaitTheLoaderReading(host[0].session());
        AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of(host[0].sessionId());
        waitingJvm.addAll(holding(names, InheritanceDecoys.JVM_VALUE));
        waitingCaller.addAll(holding(names, InheritanceDecoys.CALLER_VALUE));
      } catch (IOException unreadable) {
        waitingJvm.add(unreadable.toString());
      }
    });
    final Set<String> runningJvm;
    final Set<String> runningCaller;
    try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host[0])
        .launch(PlumbingEnvironmentEnforcementTest.request(root, InheritanceDecoys.callers(), "/bin/sleep 20", Optional.empty()))) {
      AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of(host[0].sessionId());
      PlumbingEnvironmentEnforcementTest.awaitThePayload(names);
      runningJvm = holding(names, InheritanceDecoys.JVM_VALUE);
      runningCaller = holding(names, InheritanceDecoys.CALLER_VALUE);
      process.destroyForcibly();
    }
    Map<String, String> reported = controls(root);
    reported.put("exit", "done");
    reported.put("waiting-jvm", String.valueOf(waitingJvm));
    reported.put("waiting-caller", String.valueOf(waitingCaller));
    reported.put("running-jvm", String.valueOf(runningJvm));
    reported.put("running-caller", String.valueOf(runningCaller));
    return reported;
  }

  private static Set<String> holding(AppArmorSessionProfileNames names, String wanted) throws IOException {
    byte[] value = wanted.getBytes(StandardCharsets.US_ASCII);
    Set<String> holding = new TreeSet<>();
    for (long pid : SessionCarriers.of(names)) {
      Path process = Path.of("/proc", String.valueOf(pid));
      String exe = SessionCarriers.exeOf(pid);
      String name = exe.substring(exe.lastIndexOf('/') + 1);
      if (SessionCarriers.contains(SessionCarriers.readOrEmpty(process.resolve("environ")), value)) {
        holding.add("environ " + name);
      }
      for (int descriptor = 0; descriptor < 8; descriptor++) {
        Path link = process.resolve("fd")
            .resolve(String.valueOf(descriptor));
        if (SessionCarriers.linkOf(link)
            .contains(MEMFD) && SessionCarriers.contains(SessionCarriers.readOrEmpty(link), value)) {
          holding.add("memfd " + name);
        }
      }
    }
    return holding;
  }

  private static Map<String, String> handed(Path root, Path holder) throws Exception {
    Set<String> handed = new TreeSet<>();
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(outer -> {
      HeldStart.awaitStopped(outer.pid());
      handed.addAll(SessionCarriers.environmentOf(outer.pid())
          .keySet());
      try {
        HeldStart.resume(outer.pid());
      } catch (IOException notResumed) {
        throw new IllegalStateException(notResumed);
      }
    })
        .startingThrough(HeldStart.through(holder));
    Map<String, String> reported = controls(root);
    try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host)
        .launch(PlumbingEnvironmentEnforcementTest.request(root, InheritanceDecoys.callers(), ":", Optional.empty()))) {
      process.waitFor(END_LIMIT);
      reported.put("exit", String.valueOf(process.exitCode()));
    }
    Set<String> expected = new TreeSet<>(InheritanceDecoys.LISTED);
    expected.addAll(InheritanceDecoys.callers()
        .keySet());
    expected.addAll(InheritanceDecoys.linuxProxySet(PayloadParityProbe.PROXY)
        .keySet());
    Set<String> missing = new TreeSet<>(expected);
    missing.removeAll(handed);
    handed.removeAll(expected);
    reported.put("missing", String.valueOf(missing));
    reported.put("beyond", String.valueOf(handed));
    return reported;
  }

  private static Map<String, String> proc(Path root) throws Exception {
    String pid = String.valueOf(ProcessHandle.current()
        .pid());
    Path log = root.resolveSibling(root.getFileName() + ".log");
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", NAMING_THE_JVM, pid)
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(log.toFile())
        .environment(InheritanceDecoys.callers())
        .allowFilesystem(RulePath.tree(root), "probe", AccessKind.READ)
        .allowFilesystem(RulePath.tree("/proc"), "what another process holds", AccessKind.READ)
        .build();
    Map<String, String> reported = controls(root);
    try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, new KernelBwrapLaunchHost())
        .launch(request)) {
      process.waitFor(END_LIMIT);
      reported.put("exit", String.valueOf(process.exitCode()));
    }
    reported.put("inside", String.valueOf(Files.readAllLines(log)));
    reported.put("outside", String.valueOf(TestProcesses.run(List.of("/bin/sh", "-c", NAMING_THE_JVM, pid))
        .output()
        .lines()
        .filter(line -> line.startsWith("jvm="))
        .toList()));
    return reported;
  }

  private static Map<String, String> controls(Path root) throws Exception {
    Process child = TestProcesses.startWithoutTheWrapper(List.of("/usr/bin/env", "-0"), root, Map.of());
    byte[] block = child.getInputStream()
        .readAllBytes();
    child.waitFor();
    Map<String, String> reported = new TreeMap<>();
    reported.put("jvm-lacks", String.valueOf(InheritanceDecoys.unlistedMissingFrom(System.getenv()
        .keySet())));
    reported.put("child-lacks", String.valueOf(InheritanceDecoys.unlistedMissingFrom(PayloadParityProbe.variables(block)
        .keySet())));
    return reported;
  }
}
