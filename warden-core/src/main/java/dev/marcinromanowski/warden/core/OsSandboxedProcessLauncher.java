package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.HostTools;
import dev.marcinromanowski.warden.api.LinuxHostTools;
import dev.marcinromanowski.warden.api.MacOsHostTools;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLimits;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.api.SandboxedProcessLauncher;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * The public entry point of this module: wraps a raw process launch request in an OS-level
 * filesystem+network sandbox - macOS's Seatbelt (a generated SBPL profile plus a loopback
 * {@code SandboxProxyServer}) or Linux's AppArmor+bwrap. On any other platform this fails closed
 * with {@link SandboxEstablishmentException} rather than silently running the target process
 * unsandboxed.
 */
public final class OsSandboxedProcessLauncher implements SandboxedProcessLauncher {

  private static final String DARWIN_PLATFORM_PREFIX = "darwin";
  private static final String LINUX_PLATFORM_PREFIX = "linux";
  private static final String SANDBOX_EXEC_FILE_FLAG = "-f";
  private static final String SANDBOX_EXEC_TEXT_FLAG = "-p";
  static final int MACOS_ARGUMENT_LIMIT = 1_048_576;
  static final int ARGUMENT_MARGIN = 64 * 1024;
  private static final int POINTER_BYTES = 8;

  private final HostTools tools;
  private final Consumer<String> diagnostics;
  private final SeatbeltServiceGrants serviceGrants;
  private final SeatbeltLaunchHost host;
  private final HostToolFacts facts;
  private final ProxyLaunchSettings proxySettings;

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
   * process runs out of file descriptors, is the caller's to provide.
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
    SandboxProxyServer proxy = null;
    Path profilePath = null;
    Process process = null;
    SandboxedProcess sandboxedProcess = null;
    try {
      proxy = startProxy(request);
      reservation.trueUp(proxy.heldAddresses());
      String proxyUrl = childProxyUrl(proxy);
      String profile = profile(request, proxy.port(), ownFiles);
      List<String> byText = wrappedCommand(checked.sandboxExec(), SANDBOX_EXEC_TEXT_FLAG, profile, request.command());
      List<String> wrapped = byText;
      if (argumentBytes(processBuilder(request, byText, proxyUrl)) > MACOS_ARGUMENT_LIMIT - ARGUMENT_MARGIN) {
        profilePath = new SeatbeltProfileFile(temporary, ownFiles)
            .write(profile, host);
        wrapped = wrappedCommand(checked.sandboxExec(), SANDBOX_EXEC_FILE_FLAG, profilePath.toString(), request.command());
      }
      process = host.start(request, wrapped, proxyUrl);
      sandboxedProcess = new OsSandboxedProcess(
          process,
          new ReservedProxy(proxy, reservation),
          profilePath,
          request.controlPlaneHint(),
          diagnostics,
          request.timeouts(),
          () -> host.portListeners(request.timeouts(), checked.netstat())
      );
      diagnostics.accept("sandboxed process started pid=" + process.pid());
      return sandboxedProcess;
    } catch (Throwable launchFailure) {
      if (sandboxedProcess != null) {
        LaunchCleanup.releaseOnto(launchFailure, sandboxedProcess::close);
        throw launchFailure;
      }
      Path writtenProfile = profilePath;
      Process startedProcess = process;
      SandboxProxyServer startedProxy = proxy;
      boolean[] killSent = {false};
      LaunchCleanup.releaseOnto(
          launchFailure,
          () -> {
            Optional.ofNullable(startedProcess)
                .ifPresent(ProcessTree::destroyTreeForcibly);
            killSent[0] = true;
          },
          () -> Optional.ofNullable(writtenProfile)
              .ifPresent(this::deleteProfileQuietly)
      );
      if (killSent[0]) {
        LaunchCleanup.releaseOnto(launchFailure, () -> Optional.ofNullable(startedProxy)
            .ifPresentOrElse(started -> OsSandboxedProcess.releaseHolds(started, reservation), reservation::close));
      }
      throw launchFailure;
    }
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

  SandboxProxyServer startProxy(SandboxLaunchRequest request) {
    return SandboxProxyServer.startOnLoopback(
        proxySettings.loopback(),
        request.networkRules(),
        request.networkAskHandler(),
        request.sandboxRoot()
            .toString(),
        diagnostics,
        SandboxProxyServer.assembly(request.limits(), proxySettings.offLoopback(), proxySettings.wildcards(),
            proxySettings.macOsUpstreamResolver())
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

  String profile(SandboxLaunchRequest request, int proxyPort, SeatbeltFilePlace ownFiles) {
    Optional<Integer> listenPort = request.controlPlaneHint()
        .map(URI::getPort)
        .filter(port -> port > 0);
    return SeatbeltProfileGenerator.generate(request.filesystemRules(), proxyPort, listenPort, serviceGrants, ownFiles);
  }

  static Process startProcess(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl) {
    ProcessStartPolicy.refuseWhereForbidden(OsSandboxedProcessLauncher.class, wrappedCommand);
    try {
      return processBuilder(request, wrappedCommand, proxyUrl)
          .start();
    } catch (IOException e) {
      throw new SandboxEstablishmentException("Failed to start sandboxed process", e);
    }
  }

  static ProcessBuilder processBuilder(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl) {
    ProcessBuilder processBuilder = new ProcessBuilder(wrappedCommand)
        .redirectErrorStream(true)
        .redirectOutput(request.logFile());
    if (request.workingDirectory() != null) {
      processBuilder.directory(request.workingDirectory());
    }
    return PayloadEnvironment.given(processBuilder, request, PayloadEnvironment.MACOS, proxyUrl);
  }

  String childProxyUrl(SandboxProxyServer proxy) {
    return SandboxProxyEnvironment.proxyUrl(proxySettings.loopback(), proxy.port());
  }

  private static List<String> wrappedCommand(Path sandboxExec, String flag, String profile, List<String> originalCommand) {
    List<String> wrapped = new ArrayList<>();
    wrapped.add(sandboxExec.toString());
    wrapped.add(flag);
    wrapped.add(profile);
    wrapped.addAll(originalCommand);
    return wrapped;
  }

  private void deleteProfileQuietly(Path profilePath) {
    try {
      SeatbeltProfileFile.remove(profilePath);
    } catch (UncheckedIOException e) {
      diagnostics.accept("failed to delete sandbox profile file " + profilePath + ": " + e.getCause());
    }
  }
}
