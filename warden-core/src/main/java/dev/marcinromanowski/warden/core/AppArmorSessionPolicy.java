package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Stream;

final class AppArmorSessionPolicy {

  static final Path POLICY_HELPER = Path.of("/usr/local/sbin/warden-apparmor-policy");
  static final Path POLICY_DIRECTORY = Path.of("/var/lib/warden/policy");

  private static final Path PROCESS_SELF = Path.of("/proc/self");
  private static final List<String> POLICY_HELPER_CONTRACTS = List.of("5");
  private static final String CONTRACT_MARKER = "warden-policy-helper-contract:";
  private static final int CONTRACT_SEARCH_LINE_LIMIT = 64;
  private static final String LOAD_ACTION = "load";
  private static final String UNLOAD_ACTION = "unload";
  private static final int WORLD_WRITABLE_MODE_BITS = 0b000_010_010;
  private static final int GROUP_AND_WORLD_MODE_BITS = 0b000_111_111;
  private static final Duration HELPER_DEADLINE_MARGIN = Duration.ofSeconds(2);
  static final long MINIMUM_HELPER_DEADLINE_MILLIS = 1000;
  static final long MAXIMUM_HELPER_DEADLINE_MILLIS = 600000;
  static final int CARRIER_ALIVE = 75;
  static final int UNDECIDED = 77;

  private AppArmorSessionPolicy() {
  }

  static void load(
      List<FilesystemRule> filesystemRules,
      AppArmorSessionProfileNames names,
      BwrapSessionPaths sessionPaths,
      SandboxTimeouts timeouts,
      Set<Path> namespaceMountPoints,
      Path sudo
  ) {
    load(filesystemRules, names, sessionPaths, timeouts, namespaceMountPoints, sudo, LoadedProfiles.ON_THIS_HOST);
  }

  static void load(
      List<FilesystemRule> filesystemRules,
      AppArmorSessionProfileNames names,
      BwrapSessionPaths sessionPaths,
      SandboxTimeouts timeouts,
      Set<Path> namespaceMountPoints,
      Path sudo,
      Path loadedProfiles
  ) {
    String body = AppArmorProfileGenerator.sessionProfileBody(
        names.sessionProfile(),
        filesystemRules,
        Optional.of(sessionPaths),
        Optional.of(names.stackedLabel()),
        namespaceMountPoints
    );
    PrivilegedProcesses.requireSuccess(PrivilegedProcesses.exitThroughInterrupts(sudo, loadCommand(names.sessionId(), timeouts), body,
        timeouts, PrivilegedProcesses::start));
    LoadedProfiles.requireEnforced(loadedProfiles, names);
  }

  static List<String> loadCommand(String sessionId, SandboxTimeouts timeouts) {
    return List.of(POLICY_HELPER.toString(), LOAD_ACTION, sessionId, String.valueOf(helperDeadlineMillis(timeouts)));
  }

  static List<String> unloadCommand(String sessionId, long deadlineMillis) {
    return List.of(POLICY_HELPER.toString(), UNLOAD_ACTION, sessionId, String.valueOf(deadlineMillis));
  }

  static long helperDeadlineMillis(SandboxTimeouts timeouts) {
    return clampedDeadlineMillis(timeouts.privilegedCommand()
        .minus(HELPER_DEADLINE_MARGIN));
  }

  static long clampedDeadlineMillis(Duration budget) {
    return Math.clamp(budget.toMillis(), MINIMUM_HELPER_DEADLINE_MILLIS, MAXIMUM_HELPER_DEADLINE_MILLIS);
  }

  static Optional<String> unload(String sessionId, SandboxTimeouts timeouts, Path sudo) {
    return unload(sessionId, timeouts, helperDeadlineMillis(timeouts), sudo);
  }

  static Optional<String> unload(String sessionId, SandboxTimeouts timeouts, long deadlineMillis, Path sudo) {
    return unload(sessionId, timeouts, deadlineMillis, sudo, LoadedProfiles.ON_THIS_HOST, PrivilegedProcesses::start);
  }

  static Optional<String> unload(String sessionId, SandboxTimeouts timeouts, long deadlineMillis, Path sudo, Path loadedProfiles,
      Function<List<String>, Process> starter) {
    PrivilegedExit exit = PrivilegedProcesses.exitThroughInterrupts(sudo, unloadCommand(sessionId, deadlineMillis), "", timeouts,
        starter);
    return switch (exit.code()) {
      case 0 -> {
        LoadedProfiles.requireAbsent(loadedProfiles, AppArmorSessionProfileNames.of(sessionId));
        yield Optional.empty();
      }
      case CARRIER_ALIVE -> Optional.of("the policy helper found a task of the session still alive or its lock held (exit "
          + CARRIER_ALIVE + "): " + exit.output()
          .strip());
      case UNDECIDED -> Optional.of("the policy helper could not tell from where it ran whether a task of the session is alive (exit "
          + UNDECIDED + "): " + exit.output()
          .strip());
      default -> throw exit.failure();
    };
  }

  static void requireInstalled() {
    Optional<String> missing = missingPrerequisite();
    if (missing.isEmpty()) {
      return;
    }
    String message = "Linux sandboxing requires a one-time install step"
        + " (see scripts/install-apparmor-policy.sh) before any session can launch: it creates "
        + BwrapSessionStore.SESSIONS_DIRECTORY + ", writable by this user, and installs the"
        + " root-owned " + POLICY_HELPER + " with a passwordless sudo grant for it. Re-run that"
        + " step from the warden release you are running whenever you upgrade the library."
        + " Problem: " + missing.get() + ".";
    throw new SandboxEstablishmentException(message);
  }

  private static Optional<String> missingPrerequisite() {
    return missingPrerequisite(BwrapSessionStore.SESSIONS_DIRECTORY, POLICY_HELPER, POLICY_DIRECTORY);
  }

  static Optional<String> missingPrerequisite(Path sessions, Path helper, Path policyDirectory) {
    if (!Files.isDirectory(sessions) || !Files.isWritable(sessions)) {
      return Optional.of(sessions + " is missing or not writable by this user");
    }
    Optional<String> spelling = spelledAsTheKernelResolvesIt(sessions);
    if (spelling.isPresent()) {
      return spelling;
    }
    Optional<String> reach = reachableOnlyByItsOwner(sessions);
    if (reach.isPresent()) {
      return reach;
    }
    if (!Files.isExecutable(helper)) {
      return Optional.of(helper + " is missing or not executable");
    }
    Optional<String> ownership = rootOwnedAndOnlyRootWritable(helper);
    if (ownership.isPresent()) {
      return ownership;
    }
    Optional<String> policyProblem = rootOwnedAndOnlyRootWritable(policyDirectory);
    if (policyProblem.isPresent()) {
      return policyProblem;
    }
    return contractMismatch(helper);
  }

  static Optional<String> contractMismatch(Path helper) {
    Optional<String> declared;
    try {
      declared = declaredContract(helper);
    } catch (IOException e) {
      return Optional.of("could not read " + helper + ": " + e);
    }
    if (declared.isEmpty()) {
      return Optional.of(
          helper + " predates the contract this library checks for and was installed by an older"
              + " warden release, so it will refuse the policy this one generates"
      );
    }
    if (POLICY_HELPER_CONTRACTS.contains(declared.get())) {
      return Optional.empty();
    }
    return Optional.of(
        helper + " declares contract " + declared.get() + ", and this warden release generates"
            + " policy for contract " + POLICY_HELPER_CONTRACTS
    );
  }

  private static Optional<String> declaredContract(Path helper) throws IOException {
    try (Stream<String> lines = Files.lines(helper)) {
      return lines.limit(CONTRACT_SEARCH_LINE_LIMIT)
          .filter(line -> line.contains(CONTRACT_MARKER))
          .map(line -> line.substring(line.indexOf(CONTRACT_MARKER) + CONTRACT_MARKER.length())
              .trim()
          )
          .findFirst();
    }
  }

  static Optional<String> spelledAsTheKernelResolvesIt(Path directory) {
    try {
      Path canonical = directory.toRealPath();
      if (canonical.equals(directory.toAbsolutePath())) {
        return Optional.empty();
      }
      return Optional.of(
          directory + " is not the name the kernel gives these files, which is " + canonical
              + ". Every clause warden writes carries the spelling above, and the kernel matches"
              + " the canonical one, so a session's own shell cannot even be mapped: measured, the"
              + " launch reports success and the payload never runs. A symbolic link along the"
              + " path does this, and so does a \".\" or \"..\" segment. Write the canonical"
              + " path, or bind-mount the volume onto it"
      );
    } catch (IOException e) {
      return Optional.of("could not resolve " + directory + ": " + e);
    }
  }

  private static int uidOfThisProcess() throws IOException {
    return (int) Files.getAttribute(PROCESS_SELF, "unix:uid");
  }

  static int uidOfThisProcessOrRefuse() {
    try {
      return uidOfThisProcess();
    } catch (IOException | UnsupportedOperationException unreadable) {
      throw new SandboxEstablishmentException("warden cannot read which uid it runs as from " + PROCESS_SELF + ", so it cannot tell"
          + " which host tools that uid could replace: " + unreadable);
    }
  }

  static Optional<String> reachableOnlyByItsOwner(Path directory) {
    try {
      int owner = (int) Files.getAttribute(directory, "unix:uid");
      int self = uidOfThisProcess();
      if (owner != self) {
        return Optional.of(
            directory + " is owned by uid " + owner + " and warden runs as uid " + self + ", so its"
                + " contents are that user's to replace"
        );
      }
      int mode = (int) Files.getAttribute(directory, "unix:mode");
      if ((mode & GROUP_AND_WORLD_MODE_BITS) != 0) {
        return Optional.of(
            directory + " is reachable by a group or by everyone, and the install step makes it"
                + " reachable only by the user warden runs as"
        );
      }
      return Optional.empty();
    } catch (IOException | UnsupportedOperationException e) {
      return Optional.of("could not read the ownership and permissions behind " + directory + ": " + e);
    }
  }

  static Optional<String> rootOwnedAndOnlyRootWritable(Path path) {
    try {
      if ((int) Files.getAttribute(path, "unix:uid", LinkOption.NOFOLLOW_LINKS) != 0) {
        return Optional.of(path + " is not owned by root");
      }
      int mode = (int) Files.getAttribute(path, "unix:mode", LinkOption.NOFOLLOW_LINKS);
      if ((mode & WORLD_WRITABLE_MODE_BITS) != 0) {
        return Optional.of(path + " is writable by a group or by everyone");
      }
      return Optional.empty();
    } catch (IOException | UnsupportedOperationException e) {
      return Optional.of("could not read the ownership of " + path + ": " + e);
    }
  }
}
