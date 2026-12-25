package dev.marcinromanowski.warden.api;

import java.io.File;
import java.net.URI;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/** Builds a {@link SandboxLaunchRequest}. Start with {@link SandboxLaunchRequest#command(String...)}. */
public final class SandboxLaunchRequestBuilder {

  private final List<String> command;
  private File workDir;
  private final Map<String, String> environmentVariables = new LinkedHashMap<>();
  private final Set<String> inheritedEnvironmentVariables = new LinkedHashSet<>();
  private File logOutputFile;
  private TerminalMode terminalMode = TerminalMode.NONE;
  private boolean ownPtyReadingUsersTerminalsAllowed;
  private EmbeddedTerminalStarter embeddedTerminalStarter;
  private final List<FilesystemRule> filesystemRules = new ArrayList<>();
  private final List<NetworkRule> networkRules = new ArrayList<>();
  private final List<PathMount> pathMounts = new ArrayList<>();
  private Path sandboxRootPath;
  private URI controlPlaneHintUri;
  private NetworkAskHandler askHandler;
  private final List<BrokeredUpstream> brokeredUpstreams = new ArrayList<>();
  private SandboxTimeouts sandboxTimeouts = SandboxTimeouts.defaults();
  private SandboxLimits sandboxLimits = SandboxLimits.defaults();

  SandboxLaunchRequestBuilder(List<String> command) {
    this.command = List.copyOf(Preconditions.nonNull(command, "command"));
  }

  /** Sets the child process's own working directory. Left unset, it inherits the launching JVM's own. */
  public SandboxLaunchRequestBuilder workingDirectory(File dir) {
    this.workDir = dir;
    return this;
  }

  /**
   * Adds the given environment variables to the child process's environment, on top of the variables
   * it inherits: the names in {@link SandboxLaunchRequest#DEFAULT_INHERITED_ENVIRONMENT_VARIABLES} and
   * those named with {@link #inheritEnvironment}. Nothing else of the launching JVM's environment
   * reaches it. Warden sets the proxy variables itself, so a name whose lower case ends in
   * {@code _proxy} is refused when the request is built, {@code NO_PROXY} in any case among them.
   * On macOS, {@code WARDEN_SOCKET_DIR} is reserved and replaced at launch.
   */
  public SandboxLaunchRequestBuilder environment(Map<String, String> env) {
    this.environmentVariables.putAll(Preconditions.nonNull(env, "env"));
    return this;
  }

  /** Adds a single environment variable to the child process's environment, under the same rules. */
  public SandboxLaunchRequestBuilder environment(String key, String value) {
    this.environmentVariables.put(
        Preconditions.nonBlank(key, "key"),
        Preconditions.nonBlank(value, "value")
    );
    return this;
  }

  /**
   * Names variables of the launching JVM's environment the child process gets besides
   * {@link SandboxLaunchRequest#DEFAULT_INHERITED_ENVIRONMENT_VARIABLES}. A name is exact and there
   * is no pattern. A variable the JVM lacks stays absent, and {@link #environment(Map)} wins over
   * an inherited value. {@code environment(System.getenv())} would hand the child process every
   * variable of the JVM.
   */
  public SandboxLaunchRequestBuilder inheritEnvironment(String... names) {
    this.inheritedEnvironmentVariables.addAll(List.of(Preconditions.nonNull(names, "names")));
    return this;
  }

  /** Sets where the child process's stdout/stderr are redirected. Required in NONE mode and unused in terminal modes. */
  public SandboxLaunchRequestBuilder logFile(File file) {
    this.logOutputFile = Preconditions.nonNull(file, "file");
    return this;
  }

  /** Sets terminal handling. Defaults to NONE, even when the JVM has a terminal. */
  public SandboxLaunchRequestBuilder terminalMode(TerminalMode mode) {
    terminalMode = Preconditions.nonNull(mode, "terminalMode");
    return this;
  }

  /**
   * Allows payload PTY creation, independently of attachment; disabled by default in every mode.
   * On macOS the accepted cost includes reading and consuming input from other terminals belonging to
   * this user, including later terminals. macOS currently refuses enabled requests before
   * creating resources: no safe terminal-isolation model is available. Experiments found writes
   * and control affecting outside sessions. It never grants hid-control.
   * Linux retains private devpts when enabled or masks allocation otherwise; it exposes no host terminals.
   */
  public SandboxLaunchRequestBuilder allowOwnPtyReadingUsersTerminals(boolean allowed) {
    ownPtyReadingUsersTerminalsAllowed = allowed;
    return this;
  }

  /** Selects EMBEDDED and supplies the public PTY backend. */
  public SandboxLaunchRequestBuilder embeddedTerminal(EmbeddedTerminalStarter starter) {
    embeddedTerminalStarter = Preconditions.nonNull(starter, "embeddedTerminalStarter");
    terminalMode = TerminalMode.EMBEDDED;
    return this;
  }

  /** Sets the workspace root the sandbox is scoped around. Required before {@link #build()}. */
  public SandboxLaunchRequestBuilder sandboxRoot(Path root) {
    this.sandboxRootPath = Preconditions.nonNull(root, "root");
    return this;
  }

  /** Sets a hint URI for a control-plane endpoint the child process exposes. */
  public SandboxLaunchRequestBuilder controlPlaneHint(URI uri) {
    this.controlPlaneHintUri = Preconditions.nonNull(uri, "uri");
    return this;
  }

  /** Overrides the wait bounds this launch uses. Defaults to {@link SandboxTimeouts#defaults()}. */
  public SandboxLaunchRequestBuilder timeouts(SandboxTimeouts sandboxTimeouts) {
    this.sandboxTimeouts = Preconditions.nonNull(sandboxTimeouts, "sandboxTimeouts");
    return this;
  }

  /** Overrides what the session's proxy and relay may hold. Defaults to {@link SandboxLimits#defaults()}. */
  public SandboxLaunchRequestBuilder limits(SandboxLimits limits) {
    this.sandboxLimits = Preconditions.nonNull(limits, "limits");
    return this;
  }

  /** Sets the handler that resolves an unmatched network-egress request live. */
  public SandboxLaunchRequestBuilder networkAskHandler(NetworkAskHandler handler) {
    this.askHandler = Preconditions.nonNull(handler, "handler");
    return this;
  }

  /**
   * Adds a sentinel host the payload reaches as plain http through warden's proxy, and that a hook outside the
   * sandbox answers, so the payload needs no real credential. Hand it
   * {@link BrokeredUpstream#baseUri()} and a placeholder credential. warden adds no rule for the host the hook
   * talks to: put {@link #denyNetwork} for it ahead of every rule that would allow it. The binding ends with the
   * session.
   */
  public SandboxLaunchRequestBuilder brokeredUpstream(BrokeredUpstream upstream) {
    this.brokeredUpstreams.add(Preconditions.nonNull(upstream, "upstream"));
    return this;
  }

  /** Adds an {@code ALLOW} filesystem rule for the given target and access kinds. */
  public SandboxLaunchRequestBuilder allowFilesystem(RulePath target, String reason, AccessKind... kinds) {
    return filesystemRule(FilesystemRule.allow(target, reason, kinds));
  }

  /**
   * Adds an {@code ALLOW_EXCEPTION} filesystem rule for the given target and access kinds - the
   * only decision that out-ranks an overlapping {@code DENY}. The target names one exact path: no
   * wildcard anywhere in it, and no trailing {@code "/"}. Call this once per path.
   *
   * <p>It also keeps the directories above that path in place, see {@link FilesystemRule#exception}.
   */
  public SandboxLaunchRequestBuilder exceptFilesystem(RulePath target, String reason, AccessKind... kinds) {
    return filesystemRule(FilesystemRule.exception(target, reason, kinds));
  }

  /** Adds a {@code DENY} filesystem rule for the given target and access kinds. */
  public SandboxLaunchRequestBuilder denyFilesystem(RulePath target, String reason, AccessKind... kinds) {
    return filesystemRule(FilesystemRule.deny(target, reason, kinds));
  }

  /**
   * Adds a filesystem rule. The order rules are added in does not decide a conflict between them -
   * a {@code DENY} wins over every {@code ALLOW} it overlaps, and only an
   * {@code ALLOW_EXCEPTION} out-ranks a {@code DENY}.
   */
  public SandboxLaunchRequestBuilder filesystemRule(FilesystemRule rule) {
    this.filesystemRules.add(Preconditions.nonNull(rule, "rule"));
    return this;
  }

  /**
   * Declares a read-only mount making the given host path reachable inside the sandbox. What may
   * then be read under it is still decided by the filesystem rules.
   */
  public SandboxLaunchRequestBuilder mountReadOnly(Path path) {
    return pathMount(PathMount.readOnly(path));
  }

  /**
   * Declares a read-write mount making the given host path reachable inside the sandbox. What may
   * then be read or written under it is still decided by the filesystem rules.
   */
  public SandboxLaunchRequestBuilder mountReadWrite(Path path) {
    return pathMount(PathMount.readWrite(path));
  }

  /** Adds a mount. Mounts are applied in the order they were added. */
  public SandboxLaunchRequestBuilder pathMount(PathMount mount) {
    this.pathMounts.add(Preconditions.nonNull(mount, "mount"));
    return this;
  }

  /** Adds an {@code ALLOW} network rule for the given host, any port. */
  public SandboxLaunchRequestBuilder allowNetwork(String hostPattern, String reason) {
    return networkRule(NetworkRule.allowHost(hostPattern, reason));
  }

  /** Adds a {@code DENY} network rule for the given host, any port. */
  public SandboxLaunchRequestBuilder denyNetwork(String hostPattern, String reason) {
    return networkRule(new NetworkRule(hostPattern, Optional.empty(), Decision.DENY, reason));
  }

  /** Adds a network rule. Rules are evaluated in the order they were added - first match wins. */
  public SandboxLaunchRequestBuilder networkRule(NetworkRule rule) {
    this.networkRules.add(Preconditions.nonNull(rule, "rule"));
    return this;
  }

  /**
   * Builds the request.
   *
   * @throws IllegalStateException if the sandbox root was never set, or NONE has no log file
   * @throws IllegalArgumentException if a declared mount duplicates another one, or is the
   *     sandbox root or an ancestor of it, if the name of an environment variable holds an
   *     {@code '='} or its lower case ends in {@code _proxy}, or if a name to inherit is not one
   *     letters, digits and underscores spell, is {@code PWD} or a proxy variable, or on macOS
   *     starts with {@code DYLD_}, or if two brokered upstreams use one sentinel
   */
  public SandboxLaunchRequest build() {
    if (terminalMode == TerminalMode.NONE && logOutputFile == null) {
      throw new IllegalStateException("logFile must be set before build() - call logFile(File)");
    }
    if (sandboxRootPath == null) {
      throw new IllegalStateException("sandboxRoot must be set before build() - call sandboxRoot(Path)");
    }
    return new SandboxLaunchRequest(
        command,
        workDir,
        environmentVariables,
        inheritedEnvironmentVariables,
        logOutputFile,
        terminalMode,
        ownPtyReadingUsersTerminalsAllowed,
        Optional.ofNullable(embeddedTerminalStarter),
        filesystemRules,
        networkRules,
        sandboxRootPath,
        pathMounts,
        Optional.ofNullable(controlPlaneHintUri),
        Optional.ofNullable(askHandler),
        brokeredUpstreams,
        sandboxTimeouts,
        sandboxLimits
    );
  }
}
