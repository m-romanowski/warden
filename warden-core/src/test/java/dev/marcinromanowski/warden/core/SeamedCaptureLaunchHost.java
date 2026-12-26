package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.AccessDeniedException;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;

final class SeamedCaptureLaunchHost implements BwrapLaunchHost {

  private static final Path LABEL = Path.of("attr", "apparmor", "current");

  private final KernelBwrapLaunchHost kernel = new KernelBwrapLaunchHost();
  private final UnaryOperator<InitPidfds> pidfds;
  private final Consumer<Process> started;
  private final Consumer<Process> beforeCapture;
  private final Consumer<Process> afterCapture;
  private final boolean labelsReadable;
  private volatile UnaryOperator<SessionScan> scans = UnaryOperator.identity();
  private volatile Consumer<BwrapSession> beforeStart = _ -> {};
  private volatile Runnable beforeLoad = () -> {};
  private volatile UnaryOperator<List<String>> arguments = UnaryOperator.identity();
  private volatile UnaryOperator<Process> processes = UnaryOperator.identity();
  private volatile UnaryOperator<LaunchGate> gates = UnaryOperator.identity();
  private volatile UnaryOperator<ProcFile> reads = UnaryOperator.identity();
  private volatile BwrapSession session;
  private volatile Process outer;
  private volatile SessionEnd end;
  private volatile Runnable firstReading = () -> {};
  private volatile Consumer<String> captureDecision = _ -> {};
  private volatile Path policySudo;
  private final List<Long> timeReadings = new CopyOnWriteArrayList<>();

  private SeamedCaptureLaunchHost(UnaryOperator<InitPidfds> pidfds, Consumer<Process> started, Consumer<Process> beforeCapture,
      Consumer<Process> afterCapture, boolean labelsReadable) {
    this.pidfds = pidfds;
    this.started = started;
    this.beforeCapture = beforeCapture;
    this.afterCapture = afterCapture;
    this.labelsReadable = labelsReadable;
  }

  static SeamedCaptureLaunchHost openingThrough(UnaryOperator<InitPidfds> pidfds) {
    return new SeamedCaptureLaunchHost(pidfds, _ -> {}, _ -> {}, _ -> {}, true);
  }

  static SeamedCaptureLaunchHost before(Consumer<Process> beforeCapture) {
    return new SeamedCaptureLaunchHost(UnaryOperator.identity(), _ -> {}, beforeCapture, _ -> {}, true);
  }

  static SeamedCaptureLaunchHost after(Consumer<Process> afterCapture) {
    return new SeamedCaptureLaunchHost(UnaryOperator.identity(), _ -> {}, _ -> {}, afterCapture, true);
  }

  static SeamedCaptureLaunchHost started(Consumer<Process> started) {
    return new SeamedCaptureLaunchHost(UnaryOperator.identity(), started, _ -> {}, _ -> {}, true);
  }

  static SeamedCaptureLaunchHost startedScanning(Consumer<Process> started, UnaryOperator<SessionScan> scans) {
    SeamedCaptureLaunchHost host = started(started);
    host.scans = scans;
    return host;
  }

  static SeamedCaptureLaunchHost beforeTheStart(Consumer<BwrapSession> beforeStart) {
    SeamedCaptureLaunchHost host = started(_ -> {});
    host.beforeStart = beforeStart;
    return host;
  }

  static SeamedCaptureLaunchHost withoutLabels() {
    return new SeamedCaptureLaunchHost(UnaryOperator.identity(), _ -> {}, _ -> {}, _ -> {}, false);
  }

  static InitPidfds opening(InitPidfds real, CaptureOpenSeam seam) {
    return new InitPidfds() {
      @Override
      public InitPidfd open(long pid, LineSink diagnostics) {
        return seam.open(pid, () -> real.open(pid, diagnostics));
      }
    };
  }

  SeamedCaptureLaunchHost loadingAfter(Runnable before) {
    beforeLoad = before;
    return this;
  }

  SeamedCaptureLaunchHost startingThrough(UnaryOperator<List<String>> rewritten) {
    arguments = rewritten;
    return this;
  }

  SeamedCaptureLaunchHost readingThrough(UnaryOperator<ProcFile> seamed) {
    reads = seamed;
    return this;
  }

  SeamedCaptureLaunchHost gatedThrough(UnaryOperator<LaunchGate> seamed) {
    gates = seamed;
    return this;
  }

  SeamedCaptureLaunchHost startedAs(UnaryOperator<Process> started) {
    processes = started;
    return this;
  }

  SeamedCaptureLaunchHost announcingTheFirstReading(Runnable announce) {
    firstReading = announce;
    return this;
  }

  SeamedCaptureLaunchHost announcingCaptureDecision(Consumer<String> announce) {
    captureDecision = announce;
    return this;
  }

  SeamedCaptureLaunchHost loadingPolicyThrough(Path sudo) {
    policySudo = sudo;
    return this;
  }

  Process outer() {
    return outer;
  }

  BwrapSession session() {
    return session;
  }

  long initPid() {
    return end == null ? -1 : end.initPid();
  }

  String sessionId() {
    return String.valueOf(session.root()
        .getFileName());
  }

  @Override
  public void refuseWhereForbidden() {
    kernel.refuseWhereForbidden();
  }

  @Override
  public void requireInstalled() {
    kernel.requireInstalled();
  }

  @Override
  public BwrapSession open(String sessionId, Consumer<String> diagnostics, SandboxTimeouts timeouts, Path sudo) {
    BwrapSession opened = kernel.open(sessionId, diagnostics, timeouts, sudo);
    session = new BwrapSession(opened.root(), opened.lock(), opened.timeouts(), opened.unload(), scans.apply(opened.scan()),
        opened.diagnostics());
    return session;
  }

  @Override
  public void loadPolicy(
      SandboxLaunchRequest request,
      AppArmorSessionProfileNames names,
      BwrapSessionPaths sessionPaths,
      SpellingExpansion expansion,
      Path sudo
  ) {
    beforeLoad.run();
    kernel.loadPolicy(request, names, sessionPaths, expansion, policySudo == null ? sudo : policySudo);
  }

  @Override
  public LaunchGate gate(Path toolsDirectory) {
    return gates.apply(kernel.gate(toolsDirectory));
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> argv) {
    beforeStart.accept(session);
    outer = processes.apply(kernel.start(request, arguments.apply(argv)));
    started.accept(outer);
    return outer;
  }

  @Override
  public SessionEnd captureInit(Process outer, AppArmorSessionProfileNames names, CloseDiagnostics diagnostics, SandboxTimeouts timeouts) {
    ProcFile files = labelsReadable ? ProcFile.ON_THIS_HOST : file -> {
      if (file.endsWith(LABEL)) {
        throw new AccessDeniedException(file.toString());
      }
      return ProcFile.ON_THIS_HOST.read(file);
    };
    NamespaceInitCapture capture = new NamespaceInitCapture(Path.of("/proc"), timeouts.payloadStart(), timeouts.setupCeiling(),
        reads.apply(files), pidfds.apply(kernel.initPidfds()), ProcessHandle.current()
            .pid(), new CaptureTiming(() -> {
              long now = System.nanoTime();
              timeReadings.add(now);
              if (timeReadings.size() == 1) {
                firstReading.run();
              }
              return now;
            }, NamespaceInitCapture::hostPauses));
    beforeCapture.accept(outer);
    SessionEnd captured;
    try {
      captured = capture.capture(outer, names, diagnostics);
    } catch (SandboxEstablishmentException refused) {
      captureDecision.accept("refused " + refused.getMessage());
      throw refused;
    }
    end = captured;
    captureDecision.accept("armed");
    afterCapture.accept(outer);
    return captured;
  }

  List<Long> timeReadings() {
    return List.copyOf(timeReadings);
  }

  @Override
  public InitPidfds initPidfds() {
    return kernel.initPidfds();
  }

  @Override
  public ProcessView processView() {
    return kernel.processView();
  }
}
