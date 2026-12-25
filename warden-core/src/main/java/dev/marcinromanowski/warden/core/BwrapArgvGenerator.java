package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.MountAccess;
import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedReason;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Collectors;

final class BwrapArgvGenerator {

  private static final List<String> BOOTSTRAP_READ_ONLY_PATHS =
      List.of("/bin", "/usr/bin", "/usr/lib", "/usr/share", "/lib", "/lib64", "/usr/lib64", "/etc");
  private static final List<NamespaceOwnedPath> NAMESPACE_OWNED_PATHS = List.of(
      new NamespaceOwnedPath("--proc", "/proc"),
      new NamespaceOwnedPath("--dev", "/dev"),
      new NamespaceOwnedPath("--tmpfs", "/tmp")
  );
  private static final List<Path> RESERVED_PATHS = reservedPaths();
  private static final Path JVM_DIRECTORY = Path.of("/proc/self/cwd");
  private static final Set<Path> MADE_BY_BWRAP = Set.of(Path.of("/tmp"), Path.of("/dev/shm"));

  private BwrapArgvGenerator() {
  }

  static List<String> withPayloadPtyPolicy(List<String> command, boolean ownPtyAllowed) {
    List<String> result = new ArrayList<>(command);
    if (ownPtyAllowed) {
      return result;
    }
    int separator = result.indexOf("--");
    if (separator < 0) {
      throw new IllegalArgumentException("bwrap command requires an option separator");
    }
    result.addAll(separator, List.of("--tmpfs", "/dev/pts", "--ro-bind", "/dev/null", "/dev/pts/ptmx"));
    return result;
  }

  static List<String> withPreparedDirectories(List<String> command, List<Path> directories) {
    List<String> result = new ArrayList<>(command);
    int firstCallerBind = result.indexOf("--bind");
    for (Path directory : directories.reversed()) {
      result.addAll(firstCallerBind, List.of("--perms", "0755", "--dir", directory.toString()));
    }
    return result;
  }

  static List<Path> directoriesToPrepare(List<AncestorLock> locks, Path sandboxRoot, List<PathMount> pathMounts) {
    return locks.stream()
        .filter(AncestorLock::isAboveAnException)
        .map(lock -> lock.directory()
            .onlyPathNamed())
        .filter(directory -> isOnPrivateFilesystem(directory, sandboxRoot, pathMounts) && !MADE_BY_BWRAP.contains(directory))
        .distinct()
        .toList();
  }

  static List<Path> withoutMissingStartDirectories(List<Path> directories, SandboxLaunchRequest request) {
    if (directories.isEmpty()) {
      return directories;
    }
    List<Path> missing = missingStartDirectories(request);
    return directories.stream()
        .filter(directory -> missing.stream()
            .noneMatch(directory::startsWith))
        .toList();
  }

  private static List<Path> missingStartDirectories(SandboxLaunchRequest request) {
    Set<Path> mounted = BwrapSandboxedProcessLauncher.namespaceMountPoints(request);
    Predicate<Path> isMissing = directory -> !MADE_BY_BWRAP.contains(directory)
        && !hasHostContentAt(directory, request.sandboxRoot(), request.pathMounts())
        && mounted.stream()
            .noneMatch(mount -> mount.startsWith(directory));
    Map<String, String> environment = request.environmentVariables();
    Optional<Path> start = startDirectoryOf(request.workingDirectory());
    List<Path> missing = new ArrayList<>();
    start.filter(isMissing)
        .ifPresent(missing::add);
    pathIn(environment.get("PWD"))
        .filter(isMissing)
        .ifPresent(missing::add);
    if (start.isEmpty() || !missing.isEmpty()) {
      pathIn(environment.getOrDefault("HOME", System.getenv("HOME")))
          .map(home -> nameInside(home, mounted))
          .filter(isMissing)
          .ifPresent(missing::add);
    }
    return missing;
  }

  private static Optional<Path> startDirectoryOf(File named) {
    try {
      Path directory = named != null && named.isAbsolute() ? named.toPath() : Files.readSymbolicLink(JVM_DIRECTORY);
      return Optional.of(named == null ? directory : directory.resolve(named.toPath())
          .toRealPath());
    } catch (IOException | InvalidPathException unreadable) {
      return Optional.empty();
    }
  }

  private static Optional<Path> pathIn(String value) {
    try {
      return Optional.ofNullable(value)
          .map(name -> Path.of("/")
              .resolve(name)
              .normalize());
    } catch (InvalidPathException noPath) {
      return Optional.empty();
    }
  }

  private static Path nameInside(Path spelled, Set<Path> mounted) {
    try {
      return ResolvedDenySpellings.asTheKernelNamesIt(spelled, mounted);
    } catch (UnresolvableTarget leadsNowhere) {
      return spelled;
    }
  }

  static boolean hasHostContentAt(Path directory, Path sandboxRoot, List<PathMount> pathMounts) {
    return directory.startsWith(sandboxRoot)
        || pathMounts.stream()
            .anyMatch(mount -> directory.startsWith(mount.path()))
        || bootstrapPaths()
            .stream()
            .anyMatch(bootstrap -> directory.startsWith(bootstrap)
                && (Files.exists(bootstrap) || mirroredAsTheHostsLink(bootstrap)));
  }

  static boolean isOnPrivateFilesystem(Path directory, Path sandboxRoot, List<PathMount> pathMounts) {
    return !hasHostContentAt(directory, sandboxRoot, pathMounts)
        && !directory.startsWith(Path.of("/proc"))
        && (!directory.startsWith(Path.of("/dev")) || directory.startsWith(Path.of("/dev/shm")));
  }

  static Set<Path> pathsThisBootstrapMountsOver() {
    Set<Path> mounted = new LinkedHashSet<>();
    for (Path bootstrapPath : bootstrapPaths()) {
      if (!mirroredAsTheHostsLink(bootstrapPath)) {
        mounted.add(bootstrapPath);
      }
    }
    NAMESPACE_OWNED_PATHS.forEach(owned -> mounted.add(owned.path()));
    return Set.copyOf(mounted);
  }

  static Set<Path> pathsNothingBindsContentOver() {
    Set<Path> empty = new LinkedHashSet<>();
    NAMESPACE_OWNED_PATHS.forEach(owned -> empty.add(owned.path()));
    for (Path bootstrapPath : bootstrapPaths()) {
      if (!mirroredAsTheHostsLink(bootstrapPath) && !Files.exists(bootstrapPath)) {
        empty.add(bootstrapPath);
      }
    }
    return Set.copyOf(empty);
  }

  static Set<Path> pathsTheKernelFills() {
    Set<Path> filled = new LinkedHashSet<>();
    for (NamespaceOwnedPath owned : NAMESPACE_OWNED_PATHS) {
      if (owned.theKernelFillsIt()) {
        filled.add(owned.path());
      }
    }
    return Set.copyOf(filled);
  }

  static boolean bindsTheCallersContentAt(Path named, Set<Path> namespaceMountPoints) {
    Set<Path> withNothingBehindThem = pathsNothingBindsContentOver();
    return namespaceMountPoints.stream()
        .filter(mountPoint -> !withNothingBehindThem.contains(mountPoint))
        .anyMatch(named::startsWith);
  }

  static String anchorsItOffers(Set<Path> namespaceMountPoints) {
    Set<Path> withNothingBehindThem = pathsNothingBindsContentOver();
    return namespaceMountPoints.stream()
        .filter(mountPoint -> !withNothingBehindThem.contains(mountPoint))
        .map(Path::toString)
        .sorted()
        .collect(Collectors.joining(", "));
  }

  private static List<Path> bootstrapPaths() {
    return BOOTSTRAP_READ_ONLY_PATHS.stream()
        .map(Path::of)
        .toList();
  }

  private static boolean mirroredAsTheHostsLink(Path bootstrapPath) {
    return hostLinkTarget(bootstrapPath) != null;
  }

  static List<String> generate(
      Path sandboxRoot,
      Path resolvedSandboxRoot,
      List<PathMount> pathMounts,
      Path uniqueTargetBinary,
      Path payloadShell,
      BwrapBridgeMount bridgeMount,
      List<String> command
  ) {
    List<String> argv = new ArrayList<>();
    argv.add("bwrap");
    appendNamespaceAndBootstrap(argv);
    appendSandboxRootBind(argv, sandboxRoot, resolvedSandboxRoot);
    appendDeclaredMounts(argv, pathMounts);
    appendTargetBinaryBind(argv, uniqueTargetBinary);
    appendTargetBinaryBind(argv, payloadShell);
    appendBridgeMount(argv, bridgeMount);
    for (PlumbingBind bind : bridgeMount.tools()) {
      argv.add("--ro-bind");
      argv.add(bind.source()
          .toString());
      argv.add(bind.inSandbox()
          .toString());
    }
    argv.add("--die-with-parent");
    argv.add("--");
    argv.addAll(requireCommand(command));
    return argv;
  }

  private static void appendNamespaceAndBootstrap(List<String> argv) {
    argv.add("--unshare-net");
    argv.add("--unshare-pid");
    argv.add("--unshare-ipc");
    argv.add("--tmpfs");
    argv.add("/");
    for (NamespaceOwnedPath owned : NAMESPACE_OWNED_PATHS) {
      argv.add(owned.flag());
      argv.add(owned.path()
          .toString());
    }
    for (String bootstrapPath : BOOTSTRAP_READ_ONLY_PATHS) {
      appendBootstrapPath(argv, Path.of(bootstrapPath));
    }
  }

  private static void appendBootstrapPath(List<String> argv, Path bootstrapPath) {
    Path linkTarget = hostLinkTarget(bootstrapPath);
    if (linkTarget == null) {
      argv.add("--ro-bind-try");
      argv.add(bootstrapPath.toString());
      argv.add(bootstrapPath.toString());
      return;
    }
    argv.add("--symlink");
    argv.add(linkTarget.toString());
    argv.add(bootstrapPath.toString());
  }

  private static Path hostLinkTarget(Path path) {
    try {
      if (!Files.isSymbolicLink(path)) {
        return null;
      }
      Path resolved = path.toRealPath();
      return BOOTSTRAP_READ_ONLY_PATHS.stream()
          .map(Path::of)
          .anyMatch(resolved::startsWith)
              ? Files.readSymbolicLink(path)
              : null;
    } catch (IOException unreadable) {
      return null;
    }
  }

  private static void appendSandboxRootBind(List<String> argv, Path sandboxRoot, Path resolvedSandboxRoot) {
    Path required = Preconditions.nonNull(sandboxRoot, "sandboxRoot");
    Path resolved = Preconditions.nonNull(resolvedSandboxRoot, "resolvedSandboxRoot");
    requireTheResolvedNameStillNamesTheRoot(required, resolved);
    rejectIfItShadowsThisGeneratorsOwnSetup(
        BindSpellings.of(required, resolved), required, "sandbox root",
        BwrapSessionStore.SESSIONS_DIRECTORY
    );
    argv.add("--bind");
    argv.add(resolved.toString());
    argv.add(required.toString());
  }

  private static void appendDeclaredMounts(List<String> argv, List<PathMount> pathMounts) {
    for (PathMount mount : Preconditions.nonNull(pathMounts, "pathMounts")) {
      rejectIfItShadowsThisGeneratorsOwnSetup(mount.path(), "path mount");
      String path = mount.path()
          .toString();
      argv.add(bindFlag(mount.access()));
      argv.add(path);
      argv.add(path);
    }
  }

  private static void requireTheResolvedNameStillNamesTheRoot(Path declared, Path resolved) {
    Path resolvedNow;
    try {
      resolvedNow = declared.toRealPath();
    } catch (IOException unresolvable) {
      return;
    }
    if (!resolvedNow.equals(resolved)) {
      String message = "sandbox root " + declared + " was resolved to " + resolved
          + " for this launch and now names " + resolvedNow
          + ", so the directory about to be bound is not the one every check was made against";
      throw new SandboxRuleRejectedException(message, declared.toString(), SandboxRuleRejectedReason.PATH_RESOLVES_ELSEWHERE);
    }
  }

  static void rejectIfItShadowsThisGeneratorsOwnSetup(Path bound, String what) {
    rejectIfItShadowsThisGeneratorsOwnSetup(
        BindSpellings.reachedBy(bound), bound, what, BwrapSessionStore.SESSIONS_DIRECTORY
    );
  }

  static void rejectIfItShadowsThisGeneratorsOwnSetup(Path bound, String what, Path store) {
    rejectIfItShadowsThisGeneratorsOwnSetup(BindSpellings.reachedBy(bound), bound, what, store);
  }

  static void rejectIfItShadowsThisGeneratorsOwnSetup(
      List<Path> spellings,
      Path bound,
      String what,
      Path store
  ) {
    for (Path spelling : spellings) {
      for (Path reserved : RESERVED_PATHS) {
        for (Path reservedSpelling : BindSpellings.reachedBy(reserved)) {
          if (reservedSpelling.startsWith(spelling)) {
            throw new SandboxRuleRejectedException(
                what + " " + bound + " would replace the sandbox's own " + reserved, bound.toString(),
                SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN
            );
          }
        }
      }
      for (Path storeSpelling : BindSpellings.reachedBy(store)) {
        if (spelling.startsWith(storeSpelling) || storeSpelling.startsWith(spelling)) {
          String message = what + " " + bound + " would expose " + store
              + ", which holds every session's own target binary, bridge script and sockets";
          throw new SandboxRuleRejectedException(message, bound.toString(), SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN);
        }
      }
    }
  }

  static List<Path> reservedPathsResolvedElsewhere() {
    List<Path> elsewhere = new ArrayList<>();
    for (Path reserved : RESERVED_PATHS) {
      for (Path spelling : BindSpellings.reachedBy(reserved)) {
        if (!spelling.equals(reserved)) {
          elsewhere.add(spelling);
        }
      }
    }
    return List.copyOf(elsewhere);
  }

  private static List<Path> reservedPaths() {
    List<Path> reserved = new ArrayList<>();
    reserved.add(Path.of("/"));
    reserved.add(Path.of("/proc"));
    reserved.add(Path.of("/dev"));
    reserved.add(Path.of("/tmp"));
    for (String bootstrapPath : BOOTSTRAP_READ_ONLY_PATHS) {
      reserved.add(Path.of(bootstrapPath));
    }
    return List.copyOf(reserved);
  }

  private static String bindFlag(MountAccess access) {
    return switch (access) {
      case READ_ONLY -> "--ro-bind";
      case READ_WRITE -> "--bind";
    };
  }

  private static void appendTargetBinaryBind(List<String> argv, Path uniqueTargetBinary) {
    Path required = Preconditions.nonNull(uniqueTargetBinary, "uniqueTargetBinary");
    argv.add("--ro-bind");
    argv.add(required.toString());
    argv.add(required.toString());
  }

  private static void appendBridgeMount(List<String> argv, BwrapBridgeMount bridgeMount) {
    BwrapBridgeMount required = Preconditions.nonNull(bridgeMount, "bridgeMount");
    argv.add("--ro-bind");
    argv.add(
        required.hostSessionDirectory()
            .toString()
    );
    argv.add(
        required.inSandboxPath()
            .toString()
    );
  }

  private static List<String> requireCommand(List<String> command) {
    List<String> requiredCommand = List.copyOf(Preconditions.nonNull(command, "command"));
    if (requiredCommand.isEmpty()) {
      throw new IllegalArgumentException("command must not be empty");
    }
    return requiredCommand;
  }
}
