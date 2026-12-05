package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;

final class BwrapSandboxedProcessLauncher {

  private static final Path IN_SANDBOX_BRIDGE_DIRECTORY = Path.of(AppArmorProfileGenerator.BWRAP_BRIDGE_DIRECTORY);
  private static final String BRIDGE_SCRIPT_FILE_NAME = BwrapSessionPaths.BRIDGE_SCRIPT_FILE_NAME;
  private static final String PROXY_SOCKET_FILE_NAME = BwrapSessionPaths.PROXY_SOCKET_FILE_NAME;
  private static final String TARGET_BINARY_FILE_NAME = BwrapSessionPaths.TARGET_BINARY_FILE_NAME;
  private static final String SESSION_BWRAP_FILE_NAME = "bwrap";
  private static final String SOURCE_SHELL_EXECUTABLE = "/bin/sh";
  private static final String HTTP_PROXY_ENV = "HTTP_PROXY";
  private static final String HTTPS_PROXY_ENV = "HTTPS_PROXY";
  private static final String BWRAP_TOOL_NAME = "bwrap";
  private static final String SOCAT_TOOL_NAME = "socat";

  private final LinuxTools linuxTools;
  private final Consumer<String> diagnostics;

  BwrapSandboxedProcessLauncher(LinuxTools linuxTools, Consumer<String> diagnostics) {
    this.linuxTools = Preconditions.nonNull(linuxTools, "linuxTools");
    this.diagnostics = Preconditions.nonNull(diagnostics, "diagnostics");
  }

  SandboxedProcess launch(SandboxLaunchRequest request) {
    Path resolvedSandboxRoot =
        AppArmorProfileGenerator.requireEveryBindResolves(request.sandboxRoot(), request.pathMounts());
    AppArmorProfileGenerator.requireEveryDeclaredMountNamedAsResolved(request.pathMounts());
    AppArmorProfileGenerator.requireNothingTheBootstrapGrantsIsBoundOverIt(
        request.sandboxRoot(), resolvedSandboxRoot, request.pathMounts()
    );
    Path bwrapExecutable = linuxTools.resolveExecutable(BWRAP_TOOL_NAME);
    Path socatExecutable = linuxTools.resolveExecutable(SOCAT_TOOL_NAME);

    AppArmorSessionPolicy.requireInstalled();
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.forNewSession();
    BwrapSession session = BwrapSessionStore.open(names.sessionId(), diagnostics, request.timeouts());
    Path sessionDirectory = session.sessionDirectory();
    Path uniqueTargetBinary;
    SandboxProxyServer proxy = null;
    Optional<ControlPlaneRelay> controlPlaneRelay = Optional.empty();
    Process process = null;
    boolean established = false;
    boolean policyOutcomeUnknown = false;

    try {
      uniqueTargetBinary = createUniqueTargetBinary(sessionDirectory);
      final Path payloadShell = copyExecutable(
          Path.of(SOURCE_SHELL_EXECUTABLE),
          sessionDirectory.resolve(BwrapSessionPaths.PAYLOAD_SHELL_FILE_NAME),
          "sandbox payload shell"
      );
      final Path sessionBwrapExecutable = copyExecutable(
          bwrapExecutable,
          session.toolsDirectory()
              .resolve(SESSION_BWRAP_FILE_NAME),
          "sandbox bwrap"
      );
      Optional<Integer> controlPlanePort = controlPlanePort(request);
      BwrapSessionPaths sessionPaths = new BwrapSessionPaths(sessionDirectory, controlPlanePort.isPresent());
      try {
        AppArmorSessionPolicy.load(
            request.filesystemRules(),
            names,
            sessionPaths,
            asTheKernelWillNameIt(socatExecutable),
            request.timeouts(),
            namespaceMountPoints(request)
        );
      } catch (PrivilegedOutcomeUnknownException e) {
        policyOutcomeUnknown = true;
        throw e;
      }

      proxy = startProxy(request, sessionDirectory);
      controlPlaneRelay = sessionPaths.controlSocket()
          .map(socket -> startControlPlaneRelay(socket, request.timeouts()));

      writeBridgeScript(sessionDirectory, sessionPaths, socatExecutable, controlPlanePort);
      List<String> argv = buildArgv(
          sessionBwrapExecutable,
          socatExecutable,
          sessionDirectory,
          request,
          resolvedSandboxRoot,
          uniqueTargetBinary,
          payloadShell
      );

      process = startProcess(request, argv);
      diagnostics.accept("sandboxed process started pid=" + process.pid());
      Optional<URI> resolvedControlPlaneUri = resolvedControlPlaneUri(request, controlPlaneRelay);
      SandboxedProcess sandboxedProcess = new BwrapSandboxedProcess(
          process,
          proxy,
          controlPlaneRelay,
          session,
          resolvedControlPlaneUri
      );
      established = true;
      return sandboxedProcess;
    } finally {
      if (!established) {
        releasePartialLaunchResources(session, proxy, controlPlaneRelay, process, policyOutcomeUnknown);
      }
    }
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

  private static void releasePartialLaunchResources(
      BwrapSession session,
      SandboxProxyServer proxy,
      Optional<ControlPlaneRelay> controlPlaneRelay,
      Process process,
      boolean policyOutcomeUnknown
  ) {
    if (process != null) {
      process.destroyForcibly();
    }
    controlPlaneRelay.ifPresent(ControlPlaneRelay::close);
    if (proxy != null) {
      proxy.close();
    }
    if (policyOutcomeUnknown) {
      BwrapSessionStore.abandon(session);
      return;
    }
    session.close();
  }

  private static Path createUniqueTargetBinary(Path sessionDirectory) {
    return copyExecutable(
        Path.of(SOURCE_SHELL_EXECUTABLE),
        sessionDirectory.resolve(TARGET_BINARY_FILE_NAME),
        "sandbox target binary"
    );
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

  private static Path asTheKernelWillNameIt(Path executable) {
    try {
      return executable.toRealPath();
    } catch (IOException unresolvable) {
      String message = "Resolved " + executable + " for the sandbox bridge, and it names nothing"
          + " this machine can resolve, so the clause granting it would carry a name no exec matches";
      throw new SandboxEstablishmentException(message, unresolvable);
    }
  }

  private SandboxProxyServer startProxy(SandboxLaunchRequest request, Path sessionDirectory) {
    Path proxySocketPath = sessionDirectory.resolve(PROXY_SOCKET_FILE_NAME);
    return SandboxProxyServer.start(
        request.networkRules(),
        request.networkAskHandler(),
        request.sandboxRoot()
            .toString(),
        diagnostics,
        Optional.of(proxySocketPath)
    );
  }

  static Set<Path> namespaceMountPoints(SandboxLaunchRequest request) {
    Set<Path> mounted = new LinkedHashSet<>(BwrapArgvGenerator.pathsThisBootstrapMountsOver());
    mounted.add(request.sandboxRoot());
    request.pathMounts()
        .forEach(mount -> mounted.add(mount.path()));
    return Set.copyOf(mounted);
  }

  private static Optional<Integer> controlPlanePort(SandboxLaunchRequest request) {
    return request.controlPlaneHint()
        .map(URI::getPort)
        .filter(port -> port > 0);
  }

  private ControlPlaneRelay startControlPlaneRelay(Path controlSocketPath, SandboxTimeouts timeouts) {
    try {
      return ControlPlaneRelay.start(
          controlSocketPath,
          diagnostics,
          timeouts.controlPlaneRelayDrain()
      );
    } catch (UncheckedIOException e) {
      throw new SandboxEstablishmentException("Failed to start sandbox control-plane relay", e);
    }
  }

  private static void writeBridgeScript(
      Path sessionDirectory,
      BwrapSessionPaths sessionPaths,
      Path socatExecutable,
      Optional<Integer> controlPlanePort
  ) {
    String script = BwrapNetworkBridgeScript.generate(sessionPaths, socatExecutable, controlPlanePort);
    try {
      Path scriptFile = sessionDirectory.resolve(BRIDGE_SCRIPT_FILE_NAME);
      Files.writeString(scriptFile, script);
      Files.setPosixFilePermissions(scriptFile, PosixFilePermissions.fromString("r--------"));
    } catch (IOException e) {
      throw new SandboxEstablishmentException("Failed to write sandbox network bridge script", e);
    }
  }

  private static List<String> buildArgv(
      Path sessionBwrapExecutable,
      Path socatExecutable,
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

    BwrapBridgeMount bridgeMount = new BwrapBridgeMount(sessionDirectory, IN_SANDBOX_BRIDGE_DIRECTORY);
    List<PathMount> mounts = new ArrayList<>(request.pathMounts());
    mounts.add(PathMount.readOnly(socatExecutable));
    List<String> generated = BwrapArgvGenerator.generate(
        request.sandboxRoot(),
        resolvedSandboxRoot,
        List.copyOf(mounts),
        uniqueTargetBinary,
        payloadShell,
        bridgeMount,
        wrappedCommand
    );

    List<String> argv = new ArrayList<>(generated);
    argv.set(0, sessionBwrapExecutable.toString());
    return argv;
  }

  static Process startProcess(SandboxLaunchRequest request, List<String> argv) {
    ProcessStartPolicy.refuseWhereForbidden(BwrapSandboxedProcessLauncher.class, argv);
    ProcessBuilder processBuilder = new ProcessBuilder(argv)
        .redirectErrorStream(true)
        .redirectOutput(request.logFile());
    processBuilder.environment()
        .putAll(proxyEnvironment(request.environmentVariables()));
    if (request.workingDirectory() != null) {
      processBuilder.directory(request.workingDirectory());
    }
    try {
      return processBuilder.start();
    } catch (IOException e) {
      throw new SandboxEstablishmentException("Failed to start sandboxed process", e);
    }
  }

  private static Map<String, String> proxyEnvironment(Map<String, String> baseEnvironment) {
    Map<String, String> environment = new LinkedHashMap<>(baseEnvironment);
    String proxyUrl = "http://127.0.0.1:" + BwrapNetworkBridgeScript.EGRESS_BRIDGE_PORT;
    environment.put(HTTP_PROXY_ENV, proxyUrl);
    environment.put(HTTPS_PROXY_ENV, proxyUrl);
    return environment;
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
