package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

final class StubBwrapLaunchHost implements BwrapLaunchHost {

  private final Path sessionsDirectory;
  private final Supplier<Optional<String>> unload;
  private final Runnable policy;
  private final Supplier<Process> process;
  private final SessionScan scan;
  private final ProcessView view;
  private final BiFunction<Process, Consumer<String>, SessionEnd> capture;
  private final List<String> calls = new ArrayList<>();
  private List<String> arguments = List.of();
  private PayloadLoader loader = PayloadLoader.forArch("aarch64");

  StubBwrapLaunchHost(Path sessionsDirectory, Runnable unload, Runnable policy, Supplier<Process> process) {
    this(sessionsDirectory, unload, policy, process, _ -> SandboxEndScanOutcome.empty());
  }

  StubBwrapLaunchHost(Path sessionsDirectory, Runnable unload, Runnable policy, Supplier<Process> process, SessionScan scan) {
    this(sessionsDirectory, unload, policy, process, scan, ProcFsView.onThisHost());
  }

  StubBwrapLaunchHost(Path sessionsDirectory, Runnable unload, Runnable policy, Supplier<Process> process, SessionScan scan,
      ProcessView view) {
    this(sessionsDirectory, unload, policy, process, scan, view, (_, _) -> NoNamespace.end());
  }

  private StubBwrapLaunchHost(Path sessionsDirectory, Runnable unload, Runnable policy, Supplier<Process> process, SessionScan scan,
      ProcessView view, BiFunction<Process, Consumer<String>, SessionEnd> capture) {
    this(sessionsDirectory, BwrapSessions.removed(unload), policy, process, scan, view, capture);
  }

  private StubBwrapLaunchHost(Path sessionsDirectory, Supplier<Optional<String>> unload, Runnable policy, Supplier<Process> process,
      SessionScan scan, ProcessView view, BiFunction<Process, Consumer<String>, SessionEnd> capture) {
    this.view = view;
    this.capture = capture;
    this.sessionsDirectory = sessionsDirectory;
    this.unload = unload;
    this.policy = policy;
    this.process = process;
    this.scan = scan;
  }

  static StubBwrapLaunchHost keptByTheHelper(Path sessionsDirectory, String reason, Runnable policy) {
    return new StubBwrapLaunchHost(sessionsDirectory, () -> Optional.of(reason), policy, () -> null, _ -> SandboxEndScanOutcome.empty(),
        ProcFsView.onThisHost(), (_, _) -> NoNamespace.end());
  }

  static StubBwrapLaunchHost capturingThrough(Path sessionsDirectory, Runnable unload, Supplier<Process> process,
      Function<Process, SessionEnd> capture) {
    return new StubBwrapLaunchHost(sessionsDirectory, unload, () -> {}, process, _ -> SandboxEndScanOutcome.empty(),
        ProcFsView.onThisHost(), (outer, _) -> capture.apply(outer));
  }

  static StubBwrapLaunchHost capturingThrough(Path sessionsDirectory, Runnable unload, Supplier<Process> process, ProcessView view,
      SessionEnd end) {
    return new StubBwrapLaunchHost(sessionsDirectory, unload, () -> {}, process, _ -> SandboxEndScanOutcome.empty(), view, (_, _) -> end);
  }

  static StubBwrapLaunchHost scanningAndCapturing(Path sessionsDirectory, Supplier<Process> process, SessionScan scan,
      BiFunction<Process, Consumer<String>, SessionEnd> capture) {
    return new StubBwrapLaunchHost(sessionsDirectory, () -> {}, () -> {}, process, scan, ProcFsView.onThisHost(), capture);
  }

  static StubBwrapLaunchHost capturingWithTheLaunchersConsumer(Path sessionsDirectory, Supplier<Process> process,
      BiFunction<Process, Consumer<String>, SessionEnd> capture) {
    return new StubBwrapLaunchHost(sessionsDirectory, () -> {}, () -> {}, process, _ -> SandboxEndScanOutcome.empty(),
        ProcFsView.onThisHost(), capture);
  }

  List<String> calls() {
    return List.copyOf(calls);
  }

  StubBwrapLaunchHost givingTheLoader(PayloadLoader given) {
    loader = given;
    return this;
  }

  @Override
  public PayloadLoader payloadLoader(Path bwrapExecutable) {
    return loader;
  }

  List<String> arguments() {
    return arguments;
  }

  @Override
  public void refuseWhereForbidden() {
    calls.add("refuse");
  }

  @Override
  public void requireInstalled() {
    calls.add("install");
  }

  @Override
  public BwrapSession open(String sessionId, Consumer<String> diagnostics, SandboxTimeouts timeouts, Path sudo) {
    calls.add("open");
    Path root = sessionsDirectory.resolve(sessionId);
    return BwrapSessionStore.openAt(root, lock -> new BwrapSession(root, lock, timeouts, unload, scan, CloseDiagnostics.over(diagnostics)));
  }

  @Override
  public void loadPolicy(
      SandboxLaunchRequest request,
      AppArmorSessionProfileNames names,
      BwrapSessionPaths sessionPaths,
      Set<Path> namespaceMountPoints,
      Path sudo
  ) {
    calls.add("policy");
    policy.run();
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> argv) {
    calls.add("start");
    arguments = List.copyOf(argv);
    return process.get();
  }

  @Override
  public SessionEnd captureInit(Process outer, AppArmorSessionProfileNames names, CloseDiagnostics diagnostics, SandboxTimeouts timeouts) {
    calls.add("capture");
    return capture.apply(outer, diagnostics);
  }

  @Override
  public ProcessView processView() {
    return view;
  }

  @Override
  public InitPidfds initPidfds() {
    RecordingPidfdBinding binding = new RecordingPidfdBinding();
    return new InitPidfds() {
      @Override
      public InitPidfd open(long pid, LineSink diagnostics) {
        return new FakeInitPidfd();
      }
    };
  }
}
