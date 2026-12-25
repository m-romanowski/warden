package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyReason;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Stream;

final class AppArmorSessionPolicy {

  static final Path POLICY_HELPER = Path.of("/usr/local/sbin/warden-apparmor-policy");
  static final Path POLICY_DIRECTORY = Path.of("/var/lib/warden/policy");

  private static final Path PROCESS_SELF = Path.of("/proc/self");
  private static final List<String> POLICY_HELPER_CONTRACTS = List.of("7");
  private static final String CONTRACT_MARKER = "warden-policy-helper-contract:";
  private static final Pattern CONTRACT_NUMBER = Pattern.compile("[0-9]{1,9}");
  private static final int CONTRACT_SEARCH_LINE_LIMIT = 64;
  private static final String INSTALL_STEP = "Linux sandboxing requires a one-time install step"
      + " (see scripts/install-apparmor-policy.sh) before any session can launch: it creates "
      + BwrapSessionStore.SESSIONS_DIRECTORY + ", writable by this user, and installs the"
      + " root-owned " + POLICY_HELPER + " with a passwordless sudo grant for it. Re-run that"
      + " step from the warden release you are running whenever you upgrade the library.";
  private static final String NEWER_WARDEN = "A newer warden set this machine up. Update this program to a warden release of the"
      + " installed contract, and do not run the install step of the release it has now, which would take " + POLICY_HELPER
      + " away from the newer one.";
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
      SpellingExpansion expansion,
      AppArmorSessionProfileNames names,
      BwrapSessionPaths sessionPaths,
      SandboxTimeouts timeouts,
      Set<Path> namespaceMountPoints,
      Path sudo
  ) {
    load(expansion, names, sessionPaths, timeouts, namespaceMountPoints, sudo, LoadedProfiles.ON_THIS_HOST);
  }

  static void load(
      SpellingExpansion expansion,
      AppArmorSessionProfileNames names,
      BwrapSessionPaths sessionPaths,
      SandboxTimeouts timeouts,
      Set<Path> namespaceMountPoints,
      Path sudo,
      Path loadedProfiles
  ) {
    PolicyHalves policy = AppArmorProfileGenerator.sessionPolicy(
        names.sessionProfile(),
        expansion,
        Optional.of(sessionPaths),
        Optional.of(names.stackedLabel()),
        namespaceMountPoints
    );
    handOver(policy.text(), names, timeouts, sudo, loadedProfiles, PrivilegedProcesses::start);
  }

  static void handOver(String policy, AppArmorSessionProfileNames names, SandboxTimeouts timeouts, Path sudo, Path loadedProfiles,
      Function<List<String>, Process> starter) {
    PrivilegedExit load = PrivilegedProcesses.exitThroughInterrupts(sudo, loadCommand(names.sessionId(), timeouts), policy, timeouts,
        starter);
    SudoGrant.requireLoaded(load, sudo, timeouts, starter);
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
    Optional<SetupProblem> missing = missingPrerequisite(BwrapSessionStore.SESSIONS_DIRECTORY, POLICY_HELPER, POLICY_DIRECTORY);
    if (missing.isPresent()) {
      throw notReady(missing.get());
    }
  }

  static SandboxHostNotReadyException notReady(SetupProblem problem) {
    int required = Integer.parseInt(POLICY_HELPER_CONTRACTS.getLast());
    boolean ofNewerWarden = problem.installedContract()
        .orElse(required) > required;
    return new SandboxHostNotReadyException((ofNewerWarden ? NEWER_WARDEN : INSTALL_STEP) + " Problem: " + problem.what() + ".", null,
        problem.reason(), problem.path(), problem.installedContract(),
        problem.reason() == SandboxHostNotReadyReason.OTHER_CONTRACT ? OptionalInt.of(required) : OptionalInt.empty());
  }

  static Optional<SetupProblem> missingPrerequisite(Path sessions, Path helper, Path policyDirectory) {
    for (Path part : List.of(sessions, helper, policyDirectory)) {
      if (Files.notExists(part)) {
        return Optional.of(new SetupProblem(SandboxHostNotReadyReason.NOT_INSTALLED, part, part + " is missing"));
      }
    }
    return reachableOnlyByItsOwner(sessions)
        .map(reach -> new SetupProblem(ownedByAnotherUser(sessions) ? SandboxHostNotReadyReason.INSTALLED_FOR_ANOTHER_USER
            : SandboxHostNotReadyReason.INSTALLATION_ALTERED, sessions, reach))
        .or(() -> altered(sessions, writableDirectory(sessions)))
        .or(() -> altered(sessions, spelledAsTheKernelResolvesIt(sessions)))
        .or(() -> altered(helper, Files.isExecutable(helper) ? Optional.empty() : Optional.of(helper + " is not executable")))
        .or(() -> altered(helper, rootOwnedAndOnlyRootWritable(helper)))
        .or(() -> altered(policyDirectory, rootOwnedAndOnlyRootWritable(policyDirectory)))
        .or(() -> contractMismatch(helper));
  }

  private static Optional<SetupProblem> altered(Path part, Optional<String> what) {
    return what.map(problem -> new SetupProblem(SandboxHostNotReadyReason.INSTALLATION_ALTERED, part, problem));
  }

  private static Optional<String> unread(String what, Exception failure) {
    if (HostToolCheck.lasts(failure)) {
      return Optional.of(what + ": " + failure);
    }
    throw new SandboxEstablishmentException("warden could not check its installation on this machine, because it " + what + ": " + failure
        + ". Nothing was started", failure);
  }

  private static Optional<String> writableDirectory(Path directory) {
    return Files.isDirectory(directory) && Files.isWritable(directory) ? Optional.empty()
        : Optional.of(directory + " is not a directory this user can write");
  }

  private static boolean ownedByAnotherUser(Path directory) {
    try {
      return (int) Files.getAttribute(directory, "unix:uid") != uidOfThisProcess();
    } catch (IOException | UnsupportedOperationException _) {
      return false;
    }
  }

  static Optional<SetupProblem> contractMismatch(Path helper) {
    Optional<String> declared;
    try {
      declared = declaredContract(helper);
    } catch (IOException e) {
      return altered(helper, unread("could not read " + helper, e));
    } catch (UncheckedIOException e) {
      return altered(helper, unread("could not read " + helper, e.getCause()));
    }
    if (declared.isEmpty()) {
      return Optional.of(new SetupProblem(SandboxHostNotReadyReason.OTHER_CONTRACT, helper, helper
          + " predates the contract this library checks for and was installed by an older"
          + " warden release, so it will refuse the policy this one generates"));
    }
    if (POLICY_HELPER_CONTRACTS.contains(declared.get())) {
      return Optional.empty();
    }
    return Optional.of(new SetupProblem(SandboxHostNotReadyReason.OTHER_CONTRACT, helper,
        helper + " declares contract " + declared.get() + ", and this warden release generates"
            + " policy for contract " + POLICY_HELPER_CONTRACTS, contractNumber(declared.get())));
  }

  private static OptionalInt contractNumber(String declared) {
    return CONTRACT_NUMBER.matcher(declared)
        .matches() ? OptionalInt.of(Integer.parseInt(declared)) : OptionalInt.empty();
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
      return unread("could not resolve " + directory, e);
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
      return unread("could not read the ownership and permissions behind " + directory, e);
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
      return unread("could not read the ownership of " + path, e);
    }
  }
}
