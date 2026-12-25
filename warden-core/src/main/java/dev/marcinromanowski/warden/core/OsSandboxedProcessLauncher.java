package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.HostTools;
import dev.marcinromanowski.warden.api.LinuxHostTools;
import dev.marcinromanowski.warden.api.MacOsHostTools;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchInterruptedException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLimits;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.api.SandboxedProcessLauncher;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.LongConsumer;
import java.util.function.Supplier;

/**
 * The public entry point of this module: wraps a raw process launch request in an OS-level
 * filesystem+network sandbox - macOS's Seatbelt (a generated SBPL profile plus a loopback
 * {@code SandboxProxyServer}) or Linux's AppArmor+bwrap. On any other platform this fails closed
 * with {@link SandboxEstablishmentException} rather than silently running the target process
 * unsandboxed.
 *
 * <p>On macOS a payload starts under a session monitor run by {@code /usr/bin/perl} through
 * {@code /usr/bin/env}, with a session socket directory of its own named in
 * {@code WARDEN_SOCKET_DIR}.
 */
public final class OsSandboxedProcessLauncher implements SandboxedProcessLauncher {

  private static final String DARWIN_PLATFORM_PREFIX = "darwin";
  private static final String LINUX_PLATFORM_PREFIX = "linux";
  static final int MACOS_ARGUMENT_LIMIT = 1_048_576;
  static final int ARGUMENT_MARGIN = 64 * 1024;
  private static final int POINTER_BYTES = 8;

  private final HostTools tools;
  private final Consumer<String> diagnostics;
  private final SeatbeltServiceGrants serviceGrants;
  private final SeatbeltLaunchHost host;
  private final HostToolFacts facts;
  private final ProxyLaunchSettings proxySettings;
  private final MacOsLaunchServices services;

  /**
   * Creates a launcher that starts the host tools given and reports nothing. warden searches no
   * {@code PATH} for them, and checks each one, every directory on the way to it and every link it
   * passes through at every launch, before anything starts.
   */
  public OsSandboxedProcessLauncher(HostTools tools) {
    this(tools, message -> {});
  }

  /**
   * Creates a launcher that starts the host tools given. The diagnostics consumer is the caller's
   * code, so whatever it needs in order to run, such as a class it has not loaded yet when the
   * process runs out of file descriptors, is the caller's to provide. A call of the consumer that
   * never returns can hold a close of its session for good, so a consumer hands its lines on and returns.
   */
  public OsSandboxedProcessLauncher(HostTools tools, Consumer<String> diagnostics) {
    this(tools, diagnostics, SeatbeltServiceGrants.DECIDED, new KernelSeatbeltLaunchHost(), HostToolFacts.ON_MACOS);
  }

  OsSandboxedProcessLauncher(HostTools tools, Consumer<String> diagnostics, SeatbeltServiceGrants serviceGrants) {
    this(tools, diagnostics, serviceGrants, new KernelSeatbeltLaunchHost(), HostToolFacts.ON_MACOS);
  }

  OsSandboxedProcessLauncher(
      HostTools tools,
      Consumer<String> diagnostics,
      SeatbeltServiceGrants serviceGrants,
      SeatbeltLaunchHost host,
      HostToolFacts facts
  ) {
    this(tools, diagnostics, serviceGrants, host, facts, ProxyLaunchSettings.ofThisMachine());
  }

  OsSandboxedProcessLauncher(HostTools tools, Consumer<String> diagnostics, InetAddress loopback) {
    this(tools, diagnostics, loopback, ProxyBudgetLedger.ofThisLoader(), ProxyPortHold::offLoopbackAddresses);
  }

  OsSandboxedProcessLauncher(
      HostTools tools,
      Consumer<String> diagnostics,
      InetAddress loopback,
      ProxyBudgetLedger ledger,
      Supplier<List<InetAddress>> offLoopback
  ) {
    this(tools, diagnostics, SeatbeltServiceGrants.DECIDED, new KernelSeatbeltLaunchHost(), HostToolFacts.ON_MACOS,
        new ProxyLaunchSettings(loopback, ledger, offLoopback));
  }

  private OsSandboxedProcessLauncher(
      HostTools tools,
      Consumer<String> diagnostics,
      SeatbeltServiceGrants serviceGrants,
      SeatbeltLaunchHost host,
      HostToolFacts facts,
      ProxyLaunchSettings proxySettings
  ) {
    this(tools, diagnostics, serviceGrants, host, facts, proxySettings, host.services());
  }

  private OsSandboxedProcessLauncher(
      HostTools tools,
      Consumer<String> diagnostics,
      SeatbeltServiceGrants serviceGrants,
      SeatbeltLaunchHost host,
      HostToolFacts facts,
      ProxyLaunchSettings proxySettings,
      MacOsLaunchServices services
  ) {
    this.services = Preconditions.nonNull(services, "services");
    this.tools = Preconditions.nonNull(tools, "tools");
    this.diagnostics = Preconditions.nonNull(diagnostics, "diagnostics");
    this.serviceGrants = Preconditions.nonNull(serviceGrants, "serviceGrants");
    this.host = Preconditions.nonNull(host, "host");
    this.facts = Preconditions.nonNull(facts, "facts");
    this.proxySettings = Preconditions.nonNull(proxySettings, "proxySettings");
    if (CurrentPlatform.current()
        .startsWith(LINUX_PLATFORM_PREFIX)) {
      new KernelBwrapLaunchHost()
          .initPidfds();
    }
  }

  static OsSandboxedProcessLauncher launchingThrough(HostTools tools, Consumer<String> diagnostics, SeatbeltLaunchHost host,
      HostToolFacts facts) {
    return new OsSandboxedProcessLauncher(tools, diagnostics, SeatbeltServiceGrants.DECIDED, host, facts);
  }

  static OsSandboxedProcessLauncher launchingThrough(HostTools tools, Consumer<String> diagnostics, SeatbeltServiceGrants serviceGrants,
      SeatbeltLaunchHost host, HostToolFacts facts, ProxyLaunchSettings proxySettings) {
    return new OsSandboxedProcessLauncher(tools, diagnostics, serviceGrants, host, facts, proxySettings);
  }

  static OsSandboxedProcessLauncher launchingThrough(HostTools tools, Consumer<String> diagnostics, SeatbeltServiceGrants serviceGrants,
      SeatbeltLaunchHost host, HostToolFacts facts, ProxyLaunchSettings proxySettings, MacOsLaunchServices services) {
    return new OsSandboxedProcessLauncher(tools, diagnostics, serviceGrants, host, facts, proxySettings, services);
  }

  ProxyLaunchSettings proxySettings() {
    return proxySettings;
  }

  @Override
  public SandboxedProcess launch(SandboxLaunchRequest request) {
    Preconditions.nonNull(request, "request");
    String currentPlatform = CurrentPlatform.current();
    if (currentPlatform.startsWith(LINUX_PLATFORM_PREFIX)) {
      return new BwrapSandboxedProcessLauncher(linuxTools(currentPlatform), diagnostics, proxySettings.ledger())
          .launch(request);
    }
    requireMacOs(currentPlatform);
    if (!(tools instanceof MacOsHostTools macOsTools)) {
      throw wrongSet(currentPlatform, "MacOsHostTools");
    }
    return launchOnMacOs(request, macOsTools);
  }

  private LinuxHostTools linuxTools(String currentPlatform) {
    if (tools instanceof LinuxHostTools linuxTools) {
      return linuxTools;
    }
    throw wrongSet(currentPlatform, "LinuxHostTools");
  }

  private SandboxEstablishmentException wrongSet(String currentPlatform, String expected) {
    return new SandboxEstablishmentException("warden runs on " + currentPlatform + " and was given " + tools.getClass()
        .getSimpleName() + ". Give " + expected + " here. Nothing was started");
  }

  private SandboxedProcess launchOnMacOs(SandboxLaunchRequest request, MacOsHostTools macOsTools) {
    MacOsSessionTeardown.refuseLaunchWhileClosing();
    if (request.ownPtyReadingUsersTerminalsAllowed()) {
      throw new SandboxEstablishmentException(
          "macOS refuses allowOwnPtyReadingUsersTerminals: no safe terminal-isolation model is available");
    }
    CheckedMacOsHostTools checked = MacOsHostToolChecks.check(macOsTools, facts);
    host.refuseWhereForbidden(checked.sandboxExec());
    Path temporary = host.userTemporaryDirectory(checked.getconf(), request.timeouts());
    SeatbeltFilePlace ownFiles = host.filePlace(temporary);
    int heldAddresses = ProxyPortHold.otherLoopbackAddresses(proxySettings.loopback())
        .size() + proxySettings.offLoopback()
        .get()
        .size() + proxySettings.wildcards()
        .count();
    SandboxLimits limits = request.limits();
    ProxyReservation reservation = proxySettings.ledger()
        .reserve(limits.proxyConnections(), limits.proxyThreads(), ProxyFixedShare.MAC_OS,
        heldAddresses);
    SessionOutbox outbox = new SessionOutbox(diagnostics, request.timeouts()
        .diagnosticsStall(), services.outboxSeams());
    return outbox.launch(scope -> launchInSession(request, checked, temporary, ownFiles, reservation, outbox, scope));
  }

  private SandboxedProcess launchInSession(SandboxLaunchRequest request, CheckedMacOsHostTools checked, Path temporary,
      SeatbeltFilePlace ownFiles, ProxyReservation reservation, SessionOutbox outbox, CallScope scope) {
    Consumer<String> events = outbox.sink(LineClass.EVENT);
    StartedSlot started = outbox.startedSlot();
    MacOsSessionTeardown teardown = MacOsSessionTeardown.launching(outbox, request.timeouts(), reservation, services);
    Process process = null;
    OsSandboxedProcess sandboxedProcess;
    try {
      LaunchInterrupts.refuseIfInterrupted("before warden made the session's directory");
      Path parent = LaunchInterrupts.setAside(() -> LauncherSessionDirectory.prepare(services.sessionRoot()
          .orElse(temporary), services.directoryAcl()));
      MacOsSessionRootLock lock = MacOsSessionRootLock.take(parent, services.directoryAcl(), request.timeouts()
          .sessionRootWait(), () -> services.rootSteps()
          .accept(MacOsSessionRootStep.WAITED));
      List<String> phaseOne = new ArrayList<>();
      MacOsSweepOutcome swept = null;
      MacOsSessionOwner owner;
      Path sessionDirectory;
      try {
        swept = LaunchInterrupts.setAside(() -> MacOsSessionStore.sweep(lock, parent, services, request.timeouts(), phaseOne::add));
        sessionDirectory = LaunchInterrupts.setAside(() -> LauncherSessionDirectory.createIn(parent, services.directoryAcl()))
            .path();
        teardown.madeDirectory(sessionDirectory);
        owner = LaunchInterrupts.setAside(() -> MacOsSessionOwner.create(lock.held(), sessionDirectory, services.directoryAcl(),
            services.kernelFactory(), request.timeouts(), events));
        services.rootSteps()
            .accept(MacOsSessionRootStep.PUBLISHED);
        teardown.owned(owner);
      } catch (Throwable underTheLock) {
        LaunchCleanup.releaseOnto(underTheLock, lock::release);
        phaseOne.forEach(line -> LaunchCleanup.releaseOnto(underTheLock, () -> deliverLine(line, events, outbox, scope)));
        if (swept != null) {
          MacOsSweepOutcome reclaimed = swept;
          LaunchCleanup.releaseOnto(underTheLock, () -> reclaimed.deleteDisowned(line -> deliverLine(line, events, outbox, scope)));
        }
        throw underTheLock;
      }
      Throwable afterTheRelease = attempted(null, lock::release);
      for (String line : phaseOne) {
        afterTheRelease = attempted(afterTheRelease, () -> deliverLine(line, events, outbox, scope));
      }
      services.rootSteps()
          .accept(MacOsSessionRootStep.RELEASED);
      MacOsSweepOutcome reclaimed = swept;
      afterTheRelease = attempted(afterTheRelease, () -> reclaimed.deleteDisowned(line -> deliverLine(line, events, outbox, scope)));
      LaunchCleanup.throwIfPresent(afterTheRelease);
      deliverWhileLaunching(outbox, scope);
      LaunchInterrupts.refuseIfInterrupted("while warden made the session's directory");
      Optional<Integer> controlPlane = controlPlanePort(request);
      swept.refuseHinted(controlPlane);
      if (controlPlane.isPresent()) {
        teardown.markTheControlPlane(proxySettings.wildcards()
            .linkedBinding(), controlPlane.get());
      }
      SandboxProxyServer proxy = startProxy(request, outbox.proxySinks(), swept.avoidedPorts());
      teardown.servedBy(proxy);
      teardown.adopted(proxy.adoptHolds());
      reservation.trueUp(teardown.heldDescriptors());
      LaunchInterrupts.refuseIfInterrupted("before warden started the session's port keeper");
      teardown.spawnThePortKeeper();
      deliverWhileLaunching(outbox, scope);
      LaunchInterrupts.refuseIfInterrupted("while warden started the session's proxy and port keeper");
      SpellingExpansion expansion = SeatbeltProfileGenerator.expansionOf(request);
      ExceptionAncestorDiagnostics.of(expansion, _ -> true, _ -> false, _ -> false)
          .forEach(events);
      String profile = services.profileTransform()
          .apply(profile(request, expansion, proxy.port(), ownFiles, sessionDirectory)) + "\n" + owner.clauses();
      SeatbeltCommand seatbelt = SeatbeltCommand.byText(checked.sandboxExec(), profile);
      String proxyUrl = childProxyUrl(proxy);
      if (argumentBytes(monitoredProcessBuilder(request, seatbelt.wrap(request.command()), proxyUrl, sessionDirectory))
          > MACOS_ARGUMENT_LIMIT - ARGUMENT_MARGIN) {
        Path profilePath = new SeatbeltProfileFile(temporary, ownFiles)
            .write(profile, host);
        teardown.profileAt(profilePath);
        seatbelt = SeatbeltCommand.byFile(checked.sandboxExec(), profilePath);
      }
      LaunchInterrupts.refuseIfInterrupted("before warden checked the session's profile");
      services.profileCheck()
          .verify(seatbelt, sessionDirectory, request.timeouts()
              .macOsProfileCheck());
      LaunchInterrupts.refuseIfInterrupted("while warden checked the session's profile");
      teardown.enterTheHostStart(OsSandboxedProcess.bindGuardStarter(teardown, request.controlPlaneHint(), outbox, request.timeouts(),
          () -> host.portListeners(request.timeouts(), checked.netstat())));
      process = host.start(request, seatbelt.wrap(request.command()), proxyUrl, sessionDirectory,
          MonitorEnrollment.of(pid -> {
            owner.enroll(pid);
            started.reserve(pid);
          }, events));
      teardown.started(process);
      LaunchInterrupts.refuseIfInterruptedOnceThePayloadMayRun("once sandbox-exec started");
      owner.requireEnrolled();
      sandboxedProcess = OsSandboxedProcess.inSession(process, teardown, request.controlPlaneHint(), outbox);
      started.fill(process.pid());
      LaunchInterrupts.refuseIfInterruptedOnceThePayloadMayRun("before warden handed the payload over");
    } catch (Throwable launchFailure) {
      teardown.failedLaunch(launchFailure);
      started.fill(process == null ? -1 : process.pid());
      services.afterTheFailedFill()
          .accept(started);
      DeliveredFailures delivered = outbox.deliverAt(scope);
      Throwable primary = delivered.primaryOver(launchFailure);
      outbox.handOverUnattended(delivered.unattended(), primary);
      try {
        outbox.handOver();
      } catch (RuntimeException | Error undelivered) {
        LaunchCleanup.suppressOnto(primary == null ? launchFailure : primary, undelivered);
      }
      LaunchCleanup.throwIfPresent(primary);
      throw launchFailure;
    }
    teardown.handOver();
    outbox.handOver();
    DeliveredFailures delivered = outbox.deliverAt(scope);
    outbox.handOverUnattended(delivered.unattended(), null);
    Throwable refused = refusedOnAnInterrupt(delivered.primaryOver(null));
    if (refused != null) {
      OsSandboxedProcess handedOver = sandboxedProcess;
      outbox.whileDelivering(scope, () -> LaunchCleanup.releaseOnto(refused, handedOver::close));
      LaunchCleanup.throwIfPresent(refused);
    }
    return sandboxedProcess;
  }

  private static Throwable refusedOnAnInterrupt(Throwable delivered) {
    if (!Thread.currentThread()
        .isInterrupted()) {
      return delivered;
    }
    String step = "while warden delivered the launch's diagnostics";
    SandboxLaunchInterruptedException interrupted = LaunchInterrupts.refusedOnceThePayloadMayRun(step,
        new InterruptedException("the launching thread was interrupted " + step));
    if (delivered == null) {
      return interrupted;
    }
    LaunchCleanup.suppressOnto(delivered, interrupted);
    return delivered;
  }

  private static Throwable attempted(Throwable first, Runnable step) {
    try {
      step.run();
      return first;
    } catch (RuntimeException | Error failed) {
      return LaunchCleanup.carried(first, failed);
    }
  }

  private static void deliverLine(String line, Consumer<String> events, SessionOutbox outbox, CallScope scope) {
    events.accept(line);
    deliverWhileLaunching(outbox, scope);
  }

  private static void deliverWhileLaunching(SessionOutbox outbox, CallScope scope) {
    DeliveredFailures delivered;
    scope.launchingClaimHeld(true);
    try {
      delivered = outbox.deliverAt(scope);
    } finally {
      scope.launchingClaimHeld(false);
    }
    outbox.handOverUnattended(delivered.unattended(), null);
    LaunchCleanup.throwIfPresent(delivered.primaryOver(null));
  }

  static long argumentBytes(ProcessBuilder builder) {
    long bytes = 0;
    for (String argument : builder.command()) {
      bytes += argument.getBytes(StandardCharsets.UTF_8).length + 1 + POINTER_BYTES;
    }
    for (Map.Entry<String, String> entry : builder.environment()
        .entrySet()) {
      bytes += entry.getKey()
          .getBytes(StandardCharsets.UTF_8).length + entry.getValue()
          .getBytes(StandardCharsets.UTF_8).length + 2 + POINTER_BYTES;
    }
    return bytes + 2L * POINTER_BYTES;
  }

  SandboxProxyServer startProxy(SandboxLaunchRequest request, ProxySinks sessionSink) {
    return startProxy(request, sessionSink, Set.of());
  }

  private SandboxProxyServer startProxy(SandboxLaunchRequest request, ProxySinks sessionSink, Set<Integer> avoidedPorts) {
    return SandboxProxyServer.startOnLoopback(
        proxySettings.loopback(),
        request.networkRules(),
        request.networkAskHandler(),
        request.sandboxRoot()
            .toString(),
        sessionSink,
        SandboxProxyServer.assembly(request.limits(), proxySettings.offLoopback(), proxySettings.wildcards(),
            proxySettings.macOsUpstreamResolver())
            .withPortForAttempt(services.proxyPortForAttempt())
            .withAvoidedPorts(avoidedPorts)
            .withBrokeredUpstreams(request.brokeredUpstreams())
    );
  }

  private static void requireMacOs(String currentPlatform) {
    if (!currentPlatform.startsWith(DARWIN_PLATFORM_PREFIX)) {
      throw new SandboxEstablishmentException(
          "OsSandboxedProcessLauncher only supports macOS (darwin-*) and Linux (linux-*); current"
              + " platform is " + currentPlatform
      );
    }
  }

  String profile(SandboxLaunchRequest request, SpellingExpansion expansion, int proxyPort, SeatbeltFilePlace ownFiles,
      Path socketDirectory) {
    return SeatbeltProfileGenerator.generate(request, expansion, proxyPort, controlPlanePort(request), serviceGrants, ownFiles,
        socketDirectory);
  }

  private static Optional<Integer> controlPlanePort(SandboxLaunchRequest request) {
    return request.controlPlaneHint()
        .map(URI::getPort)
        .filter(port -> port > 0);
  }

  static Process startProcess(
      SandboxLaunchRequest request,
      List<String> wrappedCommand,
      String proxyUrl,
      Path socketDirectory,
      LongConsumer enrollRoot
  ) {
    return startProcess(request, wrappedCommand, proxyUrl, socketDirectory, enrollRoot, ProcessBuilder::start);
  }

  static Process startProcess(
      SandboxLaunchRequest request,
      List<String> wrappedCommand,
      String proxyUrl,
      Path socketDirectory,
      LongConsumer enrollRoot,
      MacOsMonitorStarter starter
  ) {
    ProcessStartPolicy.refuseWhereForbidden(OsSandboxedProcessLauncher.class, wrappedCommand);
    ProcessBuilder processBuilder = processBuilder(request, wrappedCommand, proxyUrl, socketDirectory);
    try {
      return MacOsSessionControl.start(processBuilder, socketDirectory, request.timeouts()
          .macOsProfileCheck(), prepared -> SandboxProcessIo.start(prepared, request, starter), request.terminalMode(),
          Preconditions.nonNull(enrollRoot, "enrollRoot"));
    } catch (IOException e) {
      throw new SandboxEstablishmentException("Failed to start sandboxed process", e);
    }
  }

  static ProcessBuilder processBuilder(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl,
      Path socketDirectory) {
    ProcessBuilder processBuilder = new ProcessBuilder(wrappedCommand);
    SandboxProcessIo.configure(processBuilder, request);
    if (request.workingDirectory() != null) {
      processBuilder.directory(request.workingDirectory());
    }
    PayloadEnvironment.given(processBuilder, request, PayloadEnvironment.MACOS, proxyUrl);
    if (socketDirectory != null) {
      processBuilder.environment()
          .put(SessionSocketDirectory.ENVIRONMENT_NAME, socketDirectory.toString());
    }
    return processBuilder;
  }

  static ProcessBuilder monitoredProcessBuilder(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl,
      Path socketDirectory) {
    ProcessBuilder processBuilder = processBuilder(request, wrappedCommand, proxyUrl, socketDirectory);
    return processBuilder.command(MacOsProcessGroup.wrap(wrappedCommand, processBuilder.environment(),
        MacOsSessionControl.endpointOf(socketDirectory), request.terminalMode(), request.timeouts()
            .macOsProfileCheck()));
  }

  String childProxyUrl(SandboxProxyServer proxy) {
    return SandboxProxyEnvironment.proxyUrl(proxySettings.loopback(), proxy.port());
  }
}
