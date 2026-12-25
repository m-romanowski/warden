package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.EmbeddedTerminalState;
import dev.marcinromanowski.warden.api.LinuxHostTools;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLimits;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.IntSupplier;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

final class BwrapSandboxedProcessLauncher {

  private static final Path IN_SANDBOX_BRIDGE_DIRECTORY = Path.of(AppArmorProfileGenerator.BWRAP_BRIDGE_DIRECTORY);
  private static final String BRIDGE_SCRIPT_FILE_NAME = BwrapSessionPaths.BRIDGE_SCRIPT_FILE_NAME;
  private static final String PROXY_SOCKET_FILE_NAME = BwrapSessionPaths.PROXY_SOCKET_FILE_NAME;
  private static final String TARGET_BINARY_FILE_NAME = BwrapSessionPaths.TARGET_BINARY_FILE_NAME;
  static final String SESSION_BWRAP_FILE_NAME = "bwrap";
  static final String TRAMPOLINE_FILE_NAME = "start";
  static final String BWRAP_TOOL_NAME = "bwrap";

  private static final Duration OUTER_END_BOUND = SessionEnd.END_BOUND;
  private static final Duration BYTE_EXIT_WAIT = Duration.ofMillis(100);
  private static final LongSupplier MONOTONIC = System::nanoTime;

  private final LinuxHostTools tools;
  private final Consumer<String> diagnostics;
  private final BwrapLaunchHost host;
  private final HostToolFacts facts;
  private final IntSupplier launchingUid;
  private final ProxyBudgetLedger ledger;

  BwrapSandboxedProcessLauncher(LinuxHostTools tools, Consumer<String> diagnostics) {
    this(tools, diagnostics, ProxyBudgetLedger.ofThisLoader());
  }

  BwrapSandboxedProcessLauncher(LinuxHostTools tools, Consumer<String> diagnostics, ProxyBudgetLedger ledger) {
    this(tools, diagnostics, new KernelBwrapLaunchHost(), HostToolFacts.ON_LINUX, AppArmorSessionPolicy::uidOfThisProcessOrRefuse,
        ledger);
  }

  BwrapSandboxedProcessLauncher(LinuxHostTools tools, Consumer<String> diagnostics, BwrapLaunchHost host) {
    this(tools, diagnostics, host, HostToolFacts.ON_LINUX, AppArmorSessionPolicy::uidOfThisProcessOrRefuse);
  }

  BwrapSandboxedProcessLauncher(LinuxHostTools tools, Consumer<String> diagnostics, BwrapLaunchHost host, HostToolFacts facts,
      IntSupplier launchingUid) {
    this(tools, diagnostics, host, facts, launchingUid, ProxyBudgetLedger.ofThisLoader());
  }

  BwrapSandboxedProcessLauncher(LinuxHostTools tools, Consumer<String> diagnostics, BwrapLaunchHost host, HostToolFacts facts,
      IntSupplier launchingUid, ProxyBudgetLedger ledger) {
    this.tools = Preconditions.nonNull(tools, "tools");
    this.diagnostics = Preconditions.nonNull(diagnostics, "diagnostics");
    this.host = Preconditions.nonNull(host, "host");
    this.facts = Preconditions.nonNull(facts, "facts");
    this.launchingUid = Preconditions.nonNull(launchingUid, "launchingUid");
    this.ledger = Preconditions.nonNull(ledger, "ledger");
  }

  SandboxedProcess launch(SandboxLaunchRequest request) {
    if (request.terminalMode() == TerminalMode.INHERIT) {
      throw new SandboxEstablishmentException("Linux INHERIT terminal mode is unavailable: Ctrl-C reaches the launcher JVM's "
          + "shared foreground group. Use an embedder-owned PTY with EMBEDDED or a headless NONE launch.");
    }
    Path resolvedSandboxRoot =
        AppArmorProfileGenerator.requireEveryBindResolves(request.sandboxRoot(), request.pathMounts());
    AppArmorProfileGenerator.requireEveryDeclaredMountNamedAsResolved(request.pathMounts());
    AppArmorProfileGenerator.requireNothingTheBootstrapGrantsIsBoundOverIt(
        request.sandboxRoot(), resolvedSandboxRoot, request.pathMounts()
    );
    CheckedLinuxHostTools checked = LinuxHostToolChecks.check(tools, request, facts, launchingUid.getAsInt(),
        AppArmorSessionPolicy.POLICY_HELPER);
    final Path bwrapExecutable = tools.bwrap();

    host.refuseWhereForbidden();
    host.requireInstalled();
    final SpellingExpansion expansion = ResolvedDenySpellings.withEverySpellingTheKernelMayPresent(
        request.filesystemRules(), namespaceMountPoints(request));
    List<Path> privateDirectories = BwrapArgvGenerator.directoriesToPrepare(AncestorLock.of(expansion), request.sandboxRoot(),
        request.pathMounts());
    final List<Path> preparedDirectories = BwrapArgvGenerator.withoutMissingStartDirectories(privateDirectories, request);
    ExceptionAncestorDiagnostics.of(expansion,
        directory -> BwrapArgvGenerator.hasHostContentAt(directory, request.sandboxRoot(), request.pathMounts()),
        directory -> BwrapArgvGenerator.isOnPrivateFilesystem(directory, request.sandboxRoot(), request.pathMounts()),
        directory -> privateDirectories.contains(directory) && !preparedDirectories.contains(directory))
        .forEach(diagnostics);
    PayloadLoader payloadLoader = host.payloadLoader(bwrapExecutable);
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.forNewSession();
    SandboxLimits limits = request.limits();
    ProxyReservation reservation = ledger.reserve(limits.proxyConnections(), limits.proxyThreads(),
        ProxyFixedShare.onLinux(limits.controlPlaneConnections()), 0);
    BwrapSession session;
    try {
      session = host.open(names.sessionId(), diagnostics, request.timeouts(), checked.sudo());
    } catch (Throwable failure) {
      LaunchCleanup.releaseOnto(failure, reservation::close);
      throw failure;
    }
    CloseDiagnostics sessionDiagnostics = session.diagnostics();
    Path sessionDirectory = session.sessionDirectory();
    Path uniqueTargetBinary;
    SandboxProxyServer proxy = null;
    Optional<ControlPlaneRelay> controlPlaneRelay = Optional.empty();
    LaunchGate gate = null;
    Process process = null;
    BackendExit outerExit = null;
    SessionEnd end = null;
    SandboxedProcess sandboxedProcess = null;
    boolean policyOutcomeUnknown = false;

    try {
      LaunchInterrupts.refuseIfInterrupted("once its session was open");
      uniqueTargetBinary = LaunchInterrupts.setAside(() -> sessionTool(checked.shell(), sessionDirectory.resolve(TARGET_BINARY_FILE_NAME),
          "sandbox target binary"));
      final Path payloadShell = LaunchInterrupts.setAside(() -> payloadLoader.copyTo(sessionDirectory.resolve(
          BwrapSessionPaths.PAYLOAD_SHELL_FILE_NAME)));
      final Path trampoline = LaunchInterrupts.setAside(() -> payloadLoader.copyTo(session.toolsDirectory()
          .resolve(TRAMPOLINE_FILE_NAME)));
      LaunchInterrupts.setAside(() -> sessionTool(checked.bwrap(), session.toolsDirectory()
          .resolve(SESSION_BWRAP_FILE_NAME), "sandbox bwrap"));
      Optional<Integer> controlPlanePort = controlPlanePort(request);
      BwrapSessionPaths sessionPaths = new BwrapSessionPaths(sessionDirectory, controlPlanePort.isPresent());
      List<PlumbingBind> plumbingBinds = new ArrayList<>();
      LaunchInterrupts.setAside(() -> plumbingTool(checked.socat(), sessionPaths.socat(), sessionPaths.inSandboxSocat()))
          .ifPresent(plumbingBinds::add);
      LaunchInterrupts.setAside(() -> plumbingTool(checked.sleep(), sessionPaths.sleep(), sessionPaths.inSandboxSleep()))
          .ifPresent(plumbingBinds::add);
      LaunchInterrupts.refuseIfInterrupted("while warden wrote the session's tools");
      try {
        LaunchInterrupts.setAside(() -> host.loadPolicy(request, names, sessionPaths, expansion,
            checked.sudo()));
      } catch (PrivilegedOutcomeUnknownException e) {
        policyOutcomeUnknown = true;
        throw e;
      }
      LaunchInterrupts.refuseIfInterrupted("while warden loaded the session's AppArmor policy");

      proxy = startProxy(request, sessionDirectory, sessionDiagnostics);
      controlPlaneRelay = sessionPaths.controlSocket()
          .map(socket -> startControlPlaneRelay(socket, request.timeouts(), limits.controlPlaneConnections(), sessionDiagnostics));
      LaunchInterrupts.refuseIfInterrupted("while warden started the session's proxy");

      LaunchInterrupts.setAside(() -> writeBridgeScript(sessionDirectory, sessionPaths, sessionPaths.inSandboxSocat(),
          sessionPaths.inSandboxSleep(), controlPlanePort, limits.controlPlaneConnections(), request.terminalMode()));
      List<String> argv = BwrapArgvGenerator.withPreparedDirectories(buildArgv(
          trampoline,
          plumbingBinds,
          sessionDirectory,
          request,
          resolvedSandboxRoot,
          uniqueTargetBinary,
          payloadShell
      ), preparedDirectories);

      LaunchInterrupts.refuseIfInterrupted("before warden started bwrap");
      gate = host.gate(session.toolsDirectory());
      final Optional<URI> resolvedControlPlaneUri = resolvedControlPlaneUri(request, controlPlaneRelay);
      final ProcessView processView = host.processView();
      process = host.start(request, argv);
      outerExit = outerExitOf(process, host::backendPidfds);
      LaunchInterrupts.refuseIfInterrupted("once bwrap started");
      end = host.captureInit(process, names, sessionDiagnostics, request.timeouts());
      Optional<ManagedEmbeddedTerminal> embedded = request.terminalMode() == TerminalMode.EMBEDDED
          ? Optional.of(embeddedControl(process, outerExit)) : Optional.empty();
      refuseAnEmbeddedRootThatEnded(embedded, process);
      sandboxedProcess = new BwrapSandboxedProcess(
          new OuterProcess(process, outerExit),
          end,
          new ReservedProxy(proxy, reservation),
          controlPlaneRelay,
          session,
          resolvedControlPlaneUri,
          new OuterWatch(processView, embedded)
      );
      gate.dropTheLaunchersReader();
      sessionDiagnostics.accept("sandboxed process started pid=" + process.pid());
      LaunchInterrupts.refuseIfInterrupted("before warden let the payload go");
      letThePayloadGo(gate, outerExit, end, MONOTONIC);
      return sandboxedProcess;
    } catch (Throwable launchFailure) {
      Optional<LaunchGate> openedGate = Optional.ofNullable(gate);
      if (sandboxedProcess != null) {
        LaunchCleanup.releaseOnto(launchFailure, () -> openedGate.ifPresent(LaunchGate::close), sandboxedProcess::close);
        throw launchFailure;
      }
      SandboxProxyServer startedProxy = proxy;
      Optional<ControlPlaneRelay> startedRelay = controlPlaneRelay;
      BackendExit startedProcess = outerExit != null || process == null ? outerExit : exitAfterTheStart(process, host::backendPidfds);
      SessionEnd capturedEnd = end;
      boolean outcomeUnknown = policyOutcomeUnknown;
      boolean[] confirmed = {false};
      LaunchFailureScan scanned = new LaunchFailureScan();
      LaunchCleanup.releaseOnto(
          launchFailure,
          () -> openedGate.ifPresent(LaunchGate::close),
          () -> startedRelay.ifPresent(ControlPlaneRelay::close),
          () -> Optional.ofNullable(startedProxy)
              .ifPresent(SandboxProxyServer::close),
          () -> confirmed[0] = endTheStartedTree(startedProcess, capturedEnd),
          () -> releaseAfterTheStart(launchFailure, session, outcomeUnknown, scanned, startedProcess),
          () -> scanned.judge(launchFailure, session, startedProcess, capturedEnd, confirmed[0]),
          () -> Optional.ofNullable(startedProcess)
              .ifPresent(BackendExit::close),
          reservation::close
      );
      throw launchFailure;
    }
  }

  static void letThePayloadGo(LaunchGate gate, BackendExit outer, SessionEnd end, LongSupplier time) {
    try {
      gate.letGo();
    } catch (IOException failed) {
      end.killInit();
      InterruptRecord interrupts = new InterruptRecord();
      boolean exited = ExitWait.blockUntilExited(outer, BYTE_EXIT_WAIT, time, true, interrupts) == ExitWaitOutcome.EXITED;
      interrupts.restore();
      String ended = !exited ? "" : ", and bwrap pid " + outer.pid() + " ended" + outer.exitStatus()
          .stream()
          .mapToObj(status -> " with exit " + status)
          .findFirst()
          .orElse("");
      throw new SandboxEstablishmentException("writing the byte that lets the payload go to the gate of bwrap pid " + outer.pid()
          + " failed with " + failed.getMessage() + ended + ", so warden let no payload go", failed);
    }
  }

  private static boolean endTheStartedTree(BackendExit outer, SessionEnd end) {
    if (outer == null) {
      return false;
    }
    if (end == null) {
      ProcessTree.destroyTreeForcibly(outer);
      return false;
    }
    boolean[] confirmed = {false};
    LaunchCleanup.runEach(
        end::killInit,
        () -> outer.signal(BackendSignal.KILL),
        () -> confirmed[0] = end.awaitEnd(outer)
    );
    return confirmed[0];
  }

  private static Optional<URI> resolvedControlPlaneUri(
      SandboxLaunchRequest request,
      Optional<ControlPlaneRelay> controlPlaneRelay
  ) {
    return controlPlaneRelay.map(
        relay -> withPort(
            request.controlPlaneHint()
                .orElseThrow(),
            relay.port()
        )
    );
  }

  private static void releaseAfterTheStart(Throwable launchFailure, BwrapSession session, boolean policyOutcomeUnknown,
      LaunchFailureScan scanned, BackendExit outer) {
    if (launchFailure instanceof AbandonedStart abandoned) {
      abandoned.afterTheStartEnds(started -> releaseOnceTheAbandonedStartEnded(session, policyOutcomeUnknown, started));
      return;
    }
    releaseSession(session, policyOutcomeUnknown, scanned::record, Optional.ofNullable(outer));
  }

  private static void releaseOnceTheAbandonedStartEnded(BwrapSession session, boolean policyOutcomeUnknown,
      Optional<BackendExit> started) {
    try {
      releaseSession(session, policyOutcomeUnknown, outcome -> {}, started);
    } catch (RuntimeException | Error failure) {
      session.diagnostics()
          .accept("the session of a start abandoned at its bound was not released once that start ended: " + failure);
    } finally {
      started.ifPresent(BackendExit::close);
    }
  }

  private static void releaseSession(BwrapSession session, boolean policyOutcomeUnknown, Consumer<SandboxEndScanOutcome> recorded,
      Optional<BackendExit> outer) {
    if (policyOutcomeUnknown) {
      BwrapSessionStore.abandon(session);
      return;
    }
    session.close(recorded, outer.filter(started -> !endsWithin(started, OUTER_END_BOUND))
        .map(BwrapSandboxedProcessLauncher::notEndedReason));
  }

  private static String notEndedReason(BackendExit started) {
    if (started instanceof HandleBackendExit) {
      return "pid " + started.pid() + ", which warden started for it, could not be confirmed ended";
    }
    return "pid " + started.pid() + ", which warden started for it, has not ended";
  }

  static BackendExit outerExitOf(Process outer) {
    return outerExitOf(outer, FfmPidfdBinding::link);
  }

  static BackendExit outerExitOf(Process outer, Supplier<PidfdBinding> pidfds) {
    if (outer instanceof TerminalBackendProcess backend) {
      return PidfdBackendExit.open(outer.pid(), backend.retainedHandle(), pidfds.get());
    }
    return BackendExit.of(outer);
  }

  static BackendExit exitAfterTheStart(Process outer, Supplier<PidfdBinding> pidfds) {
    if (!(outer instanceof TerminalBackendProcess backend)) {
      return BackendExit.of(outer);
    }
    try {
      return PidfdBackendExit.openIfRunning(outer.pid(), backend.retainedHandle(), pidfds.get())
          .<BackendExit>map(exit -> exit)
          .orElseGet(() -> HandleBackendExit.gone(outer.pid()));
    } catch (RuntimeException | Error refused) {
      return retainedExitOf(outer);
    }
  }

  static BackendExit retainedExitOf(Process outer) {
    if (outer instanceof TerminalBackendProcess backend) {
      return new HandleBackendExit(outer.pid(), backend.retainedHandle());
    }
    return BackendExit.of(outer);
  }

  static boolean endsWithin(BackendExit outer, Duration bound) {
    long deadline = System.nanoTime() + bound.toNanos();
    boolean interrupted = false;
    try {
      while (!outer.ended()) {
        long remaining = deadline - System.nanoTime();
        if (remaining <= 0) {
          return false;
        }
        try {
          outer.awaitEnded(Duration.ofNanos(remaining));
        } catch (InterruptedException _) {
          interrupted = true;
        }
      }
      return true;
    } finally {
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    }
  }

  private static Path sessionTool(CheckedHostTool tool, Path destination, String description) {
    if (tool.copiedSha256()
        .isPresent()) {
      return CopiedHostTool.copy(tool.name(), tool.given(), destination, tool.copiedSha256()
          .get());
    }
    return copyExecutable(tool.given(), destination, description);
  }

  private static Optional<PlumbingBind> plumbingTool(CheckedHostTool tool, Path hostPath, Path inSandboxPath) {
    if (tool.copiedSha256()
        .isPresent()) {
      CopiedHostTool.copy(tool.name(), tool.given(), hostPath, tool.copiedSha256()
          .get());
      return Optional.empty();
    }
    try {
      Files.createFile(hostPath);
      Files.setPosixFilePermissions(hostPath, PosixFilePermissions.fromString("r--------"));
    } catch (IOException e) {
      throw new SandboxEstablishmentException("Failed to create the session's place for " + tool.name(), e);
    }
    return Optional.of(new PlumbingBind(tool.given(), inSandboxPath));
  }

  private static Path copyExecutable(Path source, Path destination, String description) {
    try {
      Files.copy(source, destination, StandardCopyOption.COPY_ATTRIBUTES);
      Files.setPosixFilePermissions(destination, PosixFilePermissions.fromString("r-xr-x---"));
      return destination;
    } catch (IOException e) {
      throw new SandboxEstablishmentException("Failed to create unique per-session " + description, e);
    }
  }

  static SandboxProxyServer startProxy(SandboxLaunchRequest request, Path sessionDirectory, CloseDiagnostics diagnostics) {
    Path proxySocketPath = sessionDirectory.resolve(PROXY_SOCKET_FILE_NAME);
    return SandboxProxyServer.startOnUnixSocket(
        proxySocketPath,
        request.networkRules(),
        request.networkAskHandler(),
        request.sandboxRoot()
            .toString(),
        diagnostics,
        SandboxProxyServer.assembly(request.limits(), List::of)
            .withBrokeredUpstreams(request.brokeredUpstreams())
    );
  }

  static Set<Path> namespaceMountPoints(SandboxLaunchRequest request) {
    Set<Path> mounted = new LinkedHashSet<>(BwrapArgvGenerator.pathsThisBootstrapMountsOver());
    mounted.add(request.sandboxRoot());
    request.pathMounts()
        .forEach(mount -> mounted.add(mount.path()));
    return Set.copyOf(mounted);
  }

  private static ManagedEmbeddedTerminal embeddedControl(Process process, BackendExit exit) {
    return embeddedControl(process, exit, LinuxEmbeddedTerminal::new);
  }

  static ManagedEmbeddedTerminal embeddedControl(Process process, java.util.function.LongFunction<LinuxEmbeddedTerminal> attach) {
    return embeddedControl(process, BackendExit.of(process), attach);
  }

  static ManagedEmbeddedTerminal embeddedControl(Process process, BackendExit exit,
      java.util.function.LongFunction<LinuxEmbeddedTerminal> attach) {
    Optional<ProcessHandle> retained = process instanceof TerminalBackendProcess backend
        ? backend.retainedHandle() : Optional.of(process.toHandle());
    if (retained.isEmpty() || !retained.orElseThrow()
        .isAlive()) {
      return endedEmbeddedControl(exit);
    }
    ProcessHandle identity = retained.orElseThrow();
    if (identity.pid() != process.pid()) {
      throw new SandboxEstablishmentException("Embedded terminal backend lost its native process identity");
    }
    LinuxEmbeddedTerminal terminal = null;
    try {
      terminal = attach.apply(process.pid());
      boolean rootExited = terminal.exited();
      if (!rootExited) {
        terminal.verifyCapability();
      }
      if (!rootExited && identity.isAlive() && !terminal.exited()) {
        return new ManagedEmbeddedTerminal(terminal::state, terminal::resume, () -> !exit.ended());
      }
    } catch (RuntimeException failure) {
      if (identity.isAlive() && (terminal == null || !terminal.exited())) {
        throw failure;
      }
    }
    return endedEmbeddedControl(exit);
  }

  static void refuseAnEmbeddedRootThatEnded(Optional<ManagedEmbeddedTerminal> embedded, Process outer) {
    if (embedded.filter(control -> control.state() == EmbeddedTerminalState.EXITED)
        .isPresent()) {
      throw new SandboxEstablishmentException("the embedded terminal's root, bwrap pid " + outer.pid() + ", ended after warden"
          + " captured its init and before warden let the payload go, so warden let no payload go");
    }
  }

  static ManagedEmbeddedTerminal endedEmbeddedControl(Process process) {
    return endedEmbeddedControl(BackendExit.of(process));
  }

  static ManagedEmbeddedTerminal endedEmbeddedControl(BackendExit process) {
    try {
      if (!process.ended() && !process.awaitEnded(Duration.ofMillis(500))) {
        throw new SandboxEstablishmentException("Embedded terminal identity was lost while its backend is still running");
      }
      return new ManagedEmbeddedTerminal(() -> EmbeddedTerminalState.EXITED,
          () -> {}, () -> false);
    } catch (InterruptedException failure) {
      Thread.currentThread()
          .interrupt();
      throw LaunchInterrupts.refused("while warden waited for the backend of an embedded terminal whose root had ended", failure);
    }
  }

  private static Optional<Integer> controlPlanePort(SandboxLaunchRequest request) {
    return request.controlPlaneHint()
        .map(URI::getPort)
        .filter(port -> port > 0);
  }

  private static ControlPlaneRelay startControlPlaneRelay(Path controlSocketPath, SandboxTimeouts timeouts, int connections,
      CloseDiagnostics diagnostics) {
    try {
      return ControlPlaneRelay.start(
          controlSocketPath,
          diagnostics,
          timeouts.controlPlaneRelayDrain(),
          timeouts.controlPlanePairingWait(),
          connections
      );
    } catch (UncheckedIOException e) {
      throw new SandboxEstablishmentException("Failed to start sandbox control-plane relay", e);
    }
  }

  private static void writeBridgeScript(
      Path sessionDirectory,
      BwrapSessionPaths sessionPaths,
      Path socatExecutable,
      Path sleepExecutable,
      Optional<Integer> controlPlanePort,
      int controlPlaneConnections,
      TerminalMode terminalMode
  ) {
    String script = BwrapNetworkBridgeScript.generate(sessionPaths, socatExecutable, sleepExecutable, controlPlanePort,
        controlPlaneConnections, terminalMode);
    try {
      Path scriptFile = sessionDirectory.resolve(BRIDGE_SCRIPT_FILE_NAME);
      Files.writeString(scriptFile, script);
      Files.setPosixFilePermissions(scriptFile, PosixFilePermissions.fromString("r--------"));
    } catch (IOException e) {
      throw new SandboxEstablishmentException("Failed to write sandbox network bridge script", e);
    }
  }

  private static List<String> buildArgv(
      Path trampoline,
      List<PlumbingBind> plumbingBinds,
      Path sessionDirectory,
      SandboxLaunchRequest request,
      Path resolvedSandboxRoot,
      Path uniqueTargetBinary,
      Path payloadShell
  ) {
    Path inSandboxScriptPath = IN_SANDBOX_BRIDGE_DIRECTORY.resolve(BRIDGE_SCRIPT_FILE_NAME);
    List<String> wrappedCommand = new ArrayList<>();
    wrappedCommand.add(uniqueTargetBinary.toString());
    wrappedCommand.add(inSandboxScriptPath.toString());
    wrappedCommand.addAll(request.command());

    BwrapBridgeMount bridgeMount = new BwrapBridgeMount(sessionDirectory, IN_SANDBOX_BRIDGE_DIRECTORY, plumbingBinds);
    List<String> generated = BwrapArgvGenerator.generate(
        request.sandboxRoot(),
        resolvedSandboxRoot,
        request.pathMounts(),
        uniqueTargetBinary,
        payloadShell,
        bridgeMount,
        wrappedCommand
    );

    List<String> argv = BwrapArgvGenerator.withPayloadPtyPolicy(generated, request.ownPtyReadingUsersTerminalsAllowed());
    argv.set(0, trampoline.toString());
    if (request.terminalMode() == TerminalMode.NONE) {
      argv.add(1, "--new-session");
    }
    return argv;
  }

  static Process startProcess(SandboxLaunchRequest request, List<String> argv) {
    ProcessStartPolicy.refuseWhereForbidden(BwrapSandboxedProcessLauncher.class, BWRAP_TOOL_NAME);
    try {
      return SandboxProcessIo.start(processBuilder(request, argv), request, ProcessBuilder::start);
    } catch (IOException e) {
      throw new SandboxEstablishmentException("Failed to start sandboxed process", e);
    }
  }

  static ProcessBuilder processBuilder(SandboxLaunchRequest request, List<String> argv) {
    ProcessBuilder processBuilder = new ProcessBuilder(argv);
    SandboxProcessIo.configure(processBuilder, request);
    if (request.workingDirectory() != null) {
      processBuilder.directory(request.workingDirectory());
    }
    return PayloadEnvironment.given(processBuilder, request, PayloadEnvironment.LINUX,
        "http://127.0.0.1:" + BwrapNetworkBridgeScript.EGRESS_BRIDGE_PORT);
  }

  private static URI withPort(URI original, int newPort) {
    try {
      return new URI(
          original.getScheme(),
          original.getUserInfo(),
          original.getHost(),
          newPort,
          original.getPath(),
          original.getQuery(),
          original.getFragment()
      );
    } catch (URISyntaxException e) {
      throw new SandboxEstablishmentException("Failed to construct sandbox control-plane relay URI", e);
    }
  }
}
