package dev.marcinromanowski.warden.api;

import java.io.File;
import java.net.URI;
import java.nio.file.Path;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * A fully-specified request to launch a command inside an OS-level sandbox. Build one with
 * {@link #command(String...)} or {@link #command(List)}.
 *
 * @param command the argv to launch, never empty
 * @param workingDirectory the child process's own working directory, or {@code null} to inherit
 *     the launching JVM's own
 * @param environmentVariables environment variables to set on the child process. A name whose lower case
 *     ends in {@code _proxy} names a proxy setting warden sets itself, {@code NO_PROXY} among them, so it is
 *     refused, in any case
 * @param inheritedEnvironmentVariables the names of the launching JVM's environment variables the
 *     child process gets, {@link #DEFAULT_INHERITED_ENVIRONMENT_VARIABLES} always among them
 * @param logFile where the child process's stdout/stderr are redirected in NONE mode, otherwise
 *     optional and unused
 * @param terminalMode the terminal supplied to the child, explicitly independent of the JVM's terminal
 * @param ownPtyReadingUsersTerminalsAllowed whether to allow payload PTY creation at the cost of
 *     access to other terminals belonging to this user on macOS, including reading and consuming
 *     their input. Disabled by default and independent of terminal mode. macOS currently refuses
 *     enabled requests before creating resources because no safe terminal-isolation model is available
 * @param embeddedTerminalStarter the embedder's PTY process factory, required only in EMBEDDED mode
 * @param filesystemRules filesystem allow/deny rules, in any order - a {@code DENY} wins over
 *     every {@code ALLOW} it overlaps on both platforms, and {@code ALLOW_EXCEPTION} is the only
 *     caller decision that out-ranks a caller {@code DENY}; mandatory platform terminal/device
 *     and session guards also constrain these rules, including exceptions
 * @param networkRules egress allow/deny rules, in priority order, first entry wins
 * @param sandboxRoot the workspace root the sandbox is scoped around
 * @param pathMounts host paths made reachable inside the sandbox alongside the sandbox root, in
 *     the order they were declared - a mount nested inside the sandbox root is allowed even though
 *     the sandbox root already makes it reachable, it is redundant rather than wrong, while a
 *     mount equal to or above the sandbox root is rejected because it would shadow the root itself
 * @param controlPlaneHint a hint URI for a control-plane endpoint the child process exposes, if
 *     any - see {@link SandboxedProcess#controlPlaneUri()} for why the resolved URI can differ
 * @param networkAskHandler resolves an unmatched egress request live, if supplied
 * @param brokeredUpstreams the sentinel hosts under {@code .invalid} that hooks outside the sandbox answer for this
 *     launch, each sentinel at most once. warden adds no network rule for the host a hook talks to, so deny that
 *     host ahead of every rule that would allow it
 * @param timeouts how long the sandbox waits where it could wait forever
 * @param limits how much of the host the session's network proxy and control-plane relay may hold
 */
public record SandboxLaunchRequest(
    List<String> command,
    File workingDirectory,
    Map<String, String> environmentVariables,
    Set<String> inheritedEnvironmentVariables,
    File logFile,
    TerminalMode terminalMode,
    boolean ownPtyReadingUsersTerminalsAllowed,
    Optional<EmbeddedTerminalStarter> embeddedTerminalStarter,
    List<FilesystemRule> filesystemRules,
    List<NetworkRule> networkRules,
    Path sandboxRoot,
    List<PathMount> pathMounts,
    Optional<URI> controlPlaneHint,
    Optional<NetworkAskHandler> networkAskHandler,
    List<BrokeredUpstream> brokeredUpstreams,
    SandboxTimeouts timeouts,
    SandboxLimits limits
) {

  /** The names of the launching JVM's environment variables every child process gets. */
  public static final Set<String> DEFAULT_INHERITED_ENVIRONMENT_VARIABLES = InheritedEnvironment.DEFAULT;

  private static final String PROXY_SETTING_SUFFIX = "_proxy";

  /** Validates and normalizes the components above. */
  public SandboxLaunchRequest {
    command = List.copyOf(Preconditions.nonNull(command, "command"));
    if (command.isEmpty()) {
      throw new IllegalArgumentException("command must not be empty");
    }
    environmentVariables = normalizedEnvironment(environmentVariables, InheritedEnvironment.onMacOs());
    inheritedEnvironmentVariables = InheritedEnvironment.defaultAnd(inheritedEnvironmentVariables);
    terminalMode = Preconditions.nonNull(terminalMode, "terminalMode");
    embeddedTerminalStarter = Preconditions.nonNull(embeddedTerminalStarter, "embeddedTerminalStarter");
    if (terminalMode == TerminalMode.NONE) {
      logFile = Preconditions.nonNull(logFile, "logFile");
    }
    if ((terminalMode == TerminalMode.EMBEDDED) != embeddedTerminalStarter.isPresent()) {
      throw new IllegalArgumentException("EMBEDDED requires a PTY starter, and other terminal modes must not supply one");
    }
    filesystemRules = List.copyOf(Preconditions.nonNull(filesystemRules, "filesystemRules"));
    networkRules = List.copyOf(Preconditions.nonNull(networkRules, "networkRules"));
    sandboxRoot = Preconditions.nonNull(sandboxRoot, "sandboxRoot")
        .toAbsolutePath()
        .normalize();
    pathMounts = validatedMounts(pathMounts, sandboxRoot);
    controlPlaneHint = Preconditions.nonNull(controlPlaneHint, "controlPlaneHint");
    networkAskHandler = Preconditions.nonNull(networkAskHandler, "networkAskHandler");
    brokeredUpstreams = withDistinctSentinels(brokeredUpstreams);
    timeouts = Preconditions.nonNull(timeouts, "timeouts");
    limits = Preconditions.nonNull(limits, "limits");
  }

  /** Returns a defensive copy of the environment variables. */
  @Override
  public Map<String, String> environmentVariables() {
    return Collections.unmodifiableMap(new LinkedHashMap<>(environmentVariables));
  }

  /** Names every component and gives the value of every one but the environment variables. */
  @Override
  public String toString() {
    return "SandboxLaunchRequest[command=" + command
        + ", workingDirectory=" + workingDirectory
        + ", environmentVariables=" + new TreeSet<>(environmentVariables.keySet())
        + ", inheritedEnvironmentVariables=" + inheritedEnvironmentVariables
        + ", logFile=" + logFile
        + ", terminalMode=" + terminalMode
        + ", ownPtyReadingUsersTerminalsAllowed=" + ownPtyReadingUsersTerminalsAllowed
        + ", embeddedTerminalStarter=" + embeddedTerminalStarter
        + ", filesystemRules=" + filesystemRules
        + ", networkRules=" + networkRules
        + ", sandboxRoot=" + sandboxRoot
        + ", pathMounts=" + pathMounts
        + ", controlPlaneHint=" + controlPlaneHint
        + ", networkAskHandler=" + networkAskHandler
        + ", brokeredUpstreams=" + brokeredUpstreams
        + ", timeouts=" + timeouts
        + ", limits=" + limits + "]";
  }

  /** Starts building a request for the given argv. */
  public static SandboxLaunchRequestBuilder command(String... argv) {
    return new SandboxLaunchRequestBuilder(List.of(argv));
  }

  /** Starts building a request for the given argv. */
  public static SandboxLaunchRequestBuilder command(List<String> argv) {
    return new SandboxLaunchRequestBuilder(argv);
  }

  private static List<PathMount> validatedMounts(List<PathMount> pathMounts, Path sandboxRoot) {
    List<PathMount> mounts = List.copyOf(Preconditions.nonNull(pathMounts, "pathMounts"));
    Set<Path> declaredPaths = new LinkedHashSet<>();
    for (PathMount mount : mounts) {
      Path path = mount.path();
      if (sandboxRoot.startsWith(path)) {
        throw new IllegalArgumentException("path mount " + path + " would shadow the sandbox root " + sandboxRoot);
      }
      if (!declaredPaths.add(path)) {
        throw new IllegalArgumentException("duplicate path mount " + path);
      }
    }
    return mounts;
  }

  private static List<BrokeredUpstream> withDistinctSentinels(List<BrokeredUpstream> brokeredUpstreams) {
    List<BrokeredUpstream> upstreams = List.copyOf(Preconditions.nonNull(brokeredUpstreams, "brokeredUpstreams"));
    Set<String> sentinels = new LinkedHashSet<>();
    for (BrokeredUpstream upstream : upstreams) {
      if (!sentinels.add(upstream.host())) {
        throw new IllegalArgumentException("two brokered upstreams use sentinel " + upstream.host());
      }
    }
    return upstreams;
  }

  static Map<String, String> normalizedEnvironment(Map<String, String> environmentVariables, boolean onMacOs) {
    Map<String, String> normalized = new LinkedHashMap<>();
    for (Map.Entry<String, String> entry : Preconditions.nonNull(environmentVariables, "environmentVariables")
        .entrySet()) {
      String name = assignableName(Preconditions.nonBlank(entry.getKey(), "environment variable name"));
      refuseProxySetting(name);
      Optional<String> refusal = onMacOs ? InheritedEnvironment.refusalOnMacOs(name) : Optional.empty();
      if (refusal.isPresent()) {
        throw new IllegalArgumentException("cannot set " + name + ": " + refusal.get());
      }
      normalized.put(name, Preconditions.nonBlank(entry.getValue(), "environment variable value"));
    }
    return Collections.unmodifiableMap(normalized);
  }

  private static String assignableName(String name) {
    int equals = name.indexOf('=');
    if (equals >= 0) {
      String assigned = name.substring(0, equals);
      String shown = InheritedEnvironment.isExactName(assigned) ? " \"" + assigned + "=...\"" : "";
      throw new IllegalArgumentException("environment variable name" + shown + " must not contain '='");
    }
    return name;
  }

  private static void refuseProxySetting(String name) {
    String lowerCase = name.toLowerCase(Locale.ROOT);
    if (lowerCase.endsWith(PROXY_SETTING_SUFFIX)) {
      String reason = "environment variable " + name
          + " names a proxy setting warden sets itself, so a caller cannot pass it";
      throw new IllegalArgumentException(reason);
    }
  }
}
