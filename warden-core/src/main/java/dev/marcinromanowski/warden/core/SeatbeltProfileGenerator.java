package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedReason;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

final class SeatbeltProfileGenerator {

  private static final String WRITE_OPERATION = "file-write*";
  private static final String READ_OPERATION = "file-read*";
  private static final List<String> LEAF_WRITE_OPERATIONS =
      List.of("file-write-create", "file-write-unlink");
  private static final List<String> LEAF_READ_OPERATIONS =
      List.of("file-read-data", "file-read-metadata", "file-read-xattr");
  private static final String METADATA_OPERATION = "file-read-metadata";
  private static final String UNLINK_OPERATION = "file-write-unlink";
  private static final String CLONE_OPERATION = "file-clone";
  private static final String CREATE_OPERATION = "file-write-create";
  private static final String LINK_OPERATION = "file-link";
  private static final String DIRECTORY_ONLY = "(vnode-type DIRECTORY)";
  private static final String ONLY_SYMBOLIC_LINK = "(vnode-type SYMLINK)";
  private static final String EVERY_VNODE_TYPE = "";
  private static final String ANYTHING_BUT_DIRECTORY = "(require-not (vnode-type DIRECTORY))";
  private static final String WAY_TO_GRANT_REASON = "a directory on the way to a grant";
  private static final String TREE_ROOT_REASON = "the root of a granted tree";

  private static final String PROFILE_HEADER = "(version 1)\n(deny default)\n";
  private static final String BOOTSTRAP_ALLOWANCES =
      """
      (allow file-read-data (literal "/") (literal "/dev"))
      (allow file-read-metadata (literal "/var") (literal "/tmp") (literal "/etc") (literal "/dev") (literal "/private/var/select/sh"))
      (allow file-read* (subpath "/bin") \
      (subpath "/usr/bin") (subpath "/usr/lib") \
      (subpath "/usr/share") (subpath "/System/Library") (subpath "/private/var/db/dyld") \
      (subpath "/private/etc/ssl") (literal "/private/etc/hosts") \
      (literal "/private/etc/localtime") (literal "/private/etc/services") (literal "/private/etc/protocols") \
      (literal "/dev/zero") (literal "/dev/urandom") (literal "/dev/random"))
      (allow file-read* file-write* (literal "/dev/null"))
      (allow process-fork)
      (allow process-exec (subpath "/bin") (subpath "/usr/bin"))
      (allow sysctl-read)
      (deny sysctl-read (sysctl-name-prefix "kern.procargs") (with errno EINVAL))
      (deny sysctl-read (sysctl-name-regex #"^net\\..*pcblist"))
      (deny process-info*)
      (allow process-info* (target same-sandbox))
      (deny syscall-unix (syscall-number 459))
      (deny syscall-unix (syscall-number 251))
      (deny syscall-unix (syscall-number 252))
      (deny syscall-unix (syscall-number 253))
      (deny syscall-unix (syscall-number 254))
      (deny syscall-unix (syscall-number 255))
      (deny syscall-unix (syscall-number 256))
      (deny syscall-unix (syscall-number 258))
      (deny syscall-unix (syscall-number 259))
      (deny syscall-unix (syscall-number 260))
      (deny syscall-unix (syscall-number 261))
      (deny syscall-unix (syscall-number 262))
      (deny syscall-unix (syscall-number 263))
      (deny syscall-unix (syscall-number 264))
      (deny syscall-unix (syscall-number 265))
      (deny syscall-unix (syscall-number 418))
      (deny syscall-unix (syscall-number 419))
      (deny sysctl-read (sysctl-name-prefix "kern.skywalk.stats."))
      (deny sysctl-read (sysctl-name-prefix "net.cfil."))
      (deny sysctl-read (sysctl-name-prefix "debug.bpf"))
      (deny sysctl-read (sysctl-name-prefix "net.link.generic.system.get_ports_used"))
      (deny sysctl-read (sysctl-name-prefix "kern.memacct"))
      (allow process-info-listpids)
      """;
  private static final String ATTACHED_TERMINAL_ALLOWANCES =
      """
      (allow file-read* file-read-data file-read-metadata file-read-xattr file-write* file-ioctl (literal "/dev/tty"))
      (allow file-read* file-read-data file-read-metadata file-read-xattr file-write* file-ioctl \
      (literal (param "WARDEN_TTY_0")) \
      (literal (param "WARDEN_TTY_1")) (literal (param "WARDEN_TTY_2")))
      """;
  private static final String PAYLOAD_PTY_ALLOWANCES =
      """
      (allow file-read* file-read-data file-read-metadata file-read-xattr file-write* (literal "/dev/ptmx"))
      (allow file-ioctl (literal "/dev/ptmx"))
      (allow file-read* file-read-data file-read-metadata file-read-xattr file-write* file-ioctl (regex #"^/dev/ttys[0-9]+$"))
      (allow file-read* file-read-data file-read-metadata file-read-xattr file-write* file-ioctl (literal "/dev/tty"))
      (deny file-read* file-read-data file-read-metadata file-read-xattr file-write* file-ioctl (regex (param "WARDEN_EXISTING_TTYS")))
      """;
  private static final String DEVICE_RESTRICTIONS =
      """
      (deny file-read* file-read-data file-read-metadata file-read-xattr \
      (require-all (vnode-type CHARACTER-DEVICE) \
      (require-not (require-any (literal "/dev/null") (literal "/dev/zero") (literal "/dev/urandom") (literal "/dev/random")))))
      (deny file-write* (require-all (vnode-type CHARACTER-DEVICE) (require-not (literal "/dev/null"))))
      (deny file-ioctl (vnode-type CHARACTER-DEVICE))
      """;

  private SeatbeltProfileGenerator() {
  }

  static String generate(
      List<FilesystemRule> filesystemRules,
      int proxyPort,
      Optional<Integer> listenPort,
      SeatbeltServiceGrants serviceGrants,
      SeatbeltFilePlace ownFiles
  ) {
    return generateProfile(expansionOf(filesystemRules), proxyPort, listenPort, serviceGrants, ownFiles, Optional.empty(),
        SeatbeltTerminal.NONE);
  }

  static String generate(
      List<FilesystemRule> filesystemRules,
      int proxyPort,
      Optional<Integer> listenPort,
      SeatbeltServiceGrants serviceGrants,
      SeatbeltFilePlace ownFiles,
      Path socketDirectory
  ) {
    return generateProfile(expansionOf(filesystemRules), proxyPort, listenPort, serviceGrants, ownFiles, Optional.of(socketDirectory),
        SeatbeltTerminal.NONE);
  }

  static String generate(
      SandboxLaunchRequest request,
      SpellingExpansion expansion,
      int proxyPort,
      Optional<Integer> listenPort,
      SeatbeltServiceGrants serviceGrants,
      SeatbeltFilePlace ownFiles,
      Path socketDirectory
  ) {
    return generateProfile(expansion, proxyPort, listenPort, serviceGrants, ownFiles, Optional.of(socketDirectory),
        new SeatbeltTerminal(request.terminalMode(), request.ownPtyReadingUsersTerminalsAllowed()));
  }

  static SpellingExpansion expansionOf(SandboxLaunchRequest request) {
    List<FilesystemRule> rules = new ArrayList<>(request.filesystemRules());
    if (request.terminalMode() == TerminalMode.NONE) {
      Path log = ResolvedDenySpellings.asTheKernelNamesIt(request.logFile()
          .toPath()
          .toAbsolutePath());
      rules.add(0, FilesystemRule.allow(RulePath.literal(log), "inherited log metadata", AccessKind.EXTERNAL_DIRECTORY));
    }
    return expansionOf(rules);
  }

  private static SpellingExpansion expansionOf(List<FilesystemRule> rules) {
    return ResolvedDenySpellings.withEverySpellingThisMachinePresents(
        List.copyOf(Preconditions.nonNull(rules, "filesystemRules"))
    );
  }

  private static String generateProfile(
      SpellingExpansion expansion,
      int proxyPort,
      Optional<Integer> listenPort,
      SeatbeltServiceGrants serviceGrants,
      SeatbeltFilePlace ownFiles,
      Optional<Path> socketDirectory,
      SeatbeltTerminal terminal
  ) {
    Preconditions.nonNull(serviceGrants, "serviceGrants");
    Preconditions.nonNull(ownFiles, "ownFiles");
    return expansion.generated(spellings ->
        profileOver(spellings, proxyPort, listenPort, serviceGrants, ownFiles, socketDirectory, terminal));
  }

  private static String profileOver(
      SpellingExpansion expansion,
      int proxyPort,
      Optional<Integer> listenPort,
      SeatbeltServiceGrants serviceGrants,
      SeatbeltFilePlace ownFiles,
      Optional<Path> socketDirectory,
      SeatbeltTerminal terminal
  ) {
    List<FilesystemRule> requiredRules = expansion.all();
    requireEveryDenyMediatesSomething(requiredRules);
    final Map<Boolean, List<AncestorLock>> locks = AncestorLock.of(expansion)
        .stream()
        .collect(Collectors.partitioningBy(AncestorLock::isAboveAnException));
    StringBuilder profile = new StringBuilder(PROFILE_HEADER);
    profile.append('\n')
        .append(BOOTSTRAP_ALLOWANCES);
    socketDirectory.ifPresent(directory -> profile.append(SessionSocketDirectory.filesystemGrant(directory)));
    appendServiceClauses(profile, serviceGrants);
    profile.append('\n');
    appendReadClauses(profile, requiredRules);
    profile.append('\n');
    appendReadDenyUnlinkClauses(profile, expansion);
    profile.append('\n');
    appendAncestorLockClauses(profile, locks.get(false));
    profile.append('\n');
    appendFilesystemClauses(profile, requiredRules, AccessKind.WRITE, WRITE_OPERATION);
    profile.append('\n');
    appendFilesystemClauses(profile, requiredRules, AccessKind.EXECUTE, "process-exec");
    appendAncestorLockClauses(profile, locks.get(true));
    profile.append('\n')
        .append(ownFiles.deny());
    int requiredProxyPort = requirePositivePort(proxyPort, "proxyPort");
    Optional<Integer> requiredListenPort = requireOptionalPositivePort(listenPort, "listenPort");
    profile.append('\n')
        .append(networkClauses(requiredProxyPort, requiredListenPort));
    profile.append(DEVICE_RESTRICTIONS);
    if (terminal.ownPtyAllowed()) {
      profile.append(PAYLOAD_PTY_ALLOWANCES);
    }
    if (terminal.mode() != TerminalMode.NONE) {
      profile.append(ATTACHED_TERMINAL_ALLOWANCES);
    }
    socketDirectory.ifPresent(directory -> profile.append(SessionSocketDirectory.restrictions(directory)));
    return profile.toString();
  }

  private static void appendServiceClauses(StringBuilder profile, SeatbeltServiceGrants grants) {
    profile.append("(allow signal (target ")
        .append(grants.signalTarget()
            .sbplName())
        .append("))\n");
    profile.append(switch (grants.scope()) {
      case EVERY_SERVICE -> "(allow mach-lookup)\n(allow iokit-open)\n";
      case NAMED_SERVICES -> namedLookups(grants.machServices());
    });
  }

  private static String namedLookups(List<String> services) {
    if (services.isEmpty()) {
      return "";
    }
    StringBuilder clause = new StringBuilder("(allow mach-lookup");
    for (String service : services) {
      clause.append(" (global-name \"")
          .append(service)
          .append("\")");
    }
    return clause.append(")\n")
        .toString();
  }

  private static void appendFilesystemClauses(
      StringBuilder profile,
      List<FilesystemRule> rules,
      AccessKind kind,
      String sbplOperation
  ) {
    for (FilesystemRule rule : emissionOrder(rules)) {
      if (!rule.accessKinds()
          .contains(kind)) {
        continue;
      }
      appendClause(profile, rule, sbplOperation);
      if (kind == AccessKind.WRITE) {
        appendLeafWriteClauses(profile, rule);
      }
    }
  }

  private static List<FilesystemRule> emissionOrder(List<FilesystemRule> rules) {
    List<FilesystemRule> ordered = new ArrayList<>(ordinaryAllows(rules));
    ordered.addAll(deniesThenExceptions(rules));
    return ordered;
  }

  private static List<FilesystemRule> ordinaryAllows(List<FilesystemRule> rules) {
    return rules.stream()
        .filter(rule -> rule.decision() == Decision.ALLOW)
        .toList();
  }

  private static List<FilesystemRule> deniesThenExceptions(List<FilesystemRule> rules) {
    List<FilesystemRule> later = new ArrayList<>();
    rules.stream()
        .filter(rule -> !effectiveDecisionIsAllow(rule.decision()))
        .forEach(later::add);
    rules.stream()
        .filter(rule -> rule.decision() == Decision.ALLOW_EXCEPTION)
        .forEach(later::add);
    return later;
  }

  private static void appendReadDenyUnlinkClauses(StringBuilder profile, SpellingExpansion expansion) {
    Map<String, FilesystemRule> deniedNames = new LinkedHashMap<>();
    for (FilesystemRule rule : expansion.all()) {
      if (!deniesReadingContent(rule)) {
        continue;
      }
      appendClause(profile, rule, UNLINK_OPERATION);
      appendClause(profile, rule, LINK_OPERATION);
      appendRegexClause(
          profile, rule, CREATE_OPERATION, SeatbeltGlobTranslator.toRegex(rule.target()),
          vnodeTypesCreationIsRefusedFor(rule)
      );
    }
    for (FilesystemRule rule : expansion.asTheCallerWrote()) {
      if (!deniesReadingContent(rule)) {
        continue;
      }
      lastSegmentOf(rule)
          .ifPresent(segment -> deniedNames.putIfAbsent(segment, rule));
    }
    deniedNames.forEach((regex, rule) -> {
      appendRegexClause(profile, rule, CREATE_OPERATION, regex, ONLY_SYMBOLIC_LINK);
      appendRegexClause(profile, rule, LINK_OPERATION, regex, false);
    });
  }

  private static String vnodeTypesCreationIsRefusedFor(FilesystemRule rule) {
    return rule.target()
        .namesOneExactPath() ? ANYTHING_BUT_DIRECTORY : ONLY_SYMBOLIC_LINK;
  }

  private static boolean deniesReadingContent(FilesystemRule rule) {
    return !effectiveDecisionIsAllow(rule.decision())
        && (rule.accessKinds()
            .contains(AccessKind.READ)
            || rule.accessKinds()
                .contains(AccessKind.EXTERNAL_DIRECTORY));
  }

  private static Optional<String> lastSegmentOf(FilesystemRule rule) {
    if (!rule.target()
        .namesOneExactPath()) {
      return Optional.empty();
    }
    return Optional.ofNullable(rule.target()
            .onlyPathNamed()
            .getFileName())
        .map(name -> SeatbeltGlobTranslator.toTrailingSegmentRegex(name.toString()));
  }

  private static void requireEveryDenyMediatesSomething(List<FilesystemRule> rules) {
    for (FilesystemRule rule : rules) {
      if (effectiveDecisionIsAllow(rule.decision()) || mediatesAnythingHere(rule)) {
        continue;
      }
      String pattern = rule.target()
          .pattern();
      String message = "A supplied " + rule.decision() + " rule names only access kinds macOS cannot"
          + " mediate, so it would be carried into the profile as nothing at all. "
          + rule.accessKinds() + " is expressed through the file descriptor here rather than through"
          + " a path, so the same rule enforces on Linux and vanishes on macOS. Name a kind this"
          + " platform can refuse, or guard the rule by platform. Offending rule: pattern="
          + pattern + ", reason=" + rule.reason();
      throw new SandboxRuleRejectedException(message, pattern, SandboxRuleRejectedReason.UNSUPPORTED_ON_THIS_PLATFORM);
    }
  }

  private static void appendAncestorLockClauses(StringBuilder profile, List<AncestorLock> locks) {
    Map<String, FilesystemRule> pinned = new LinkedHashMap<>();
    Map<String, FilesystemRule> pinnedExactly = new LinkedHashMap<>();
    for (AncestorLock lock : locks) {
      String regex = SeatbeltGlobTranslator.toRegex(lock.directory());
      pinned.putIfAbsent(regex, lock.refusal());
      if (lock.directory()
          .namesOneExactPath()) {
        pinnedExactly.putIfAbsent(regex, lock.refusal());
      }
    }
    pinned.forEach((regex, rule) -> {
      appendRegexClause(profile, rule, UNLINK_OPERATION, regex, true);
      appendRegexClause(profile, rule, CLONE_OPERATION, regex, true);
    });
    pinnedExactly.forEach((regex, rule) ->
        appendRegexClause(profile, rule, CREATE_OPERATION, regex, EVERY_VNODE_TYPE));
  }

  private static void appendAddressClauses(StringBuilder profile, FilesystemRule rule) {
    appendClause(profile, rule, externalDirectoryReadOperation(rule.decision()));
    appendLeafReadClauses(profile, rule);
  }

  private static boolean mediatesAnythingHere(FilesystemRule rule) {
    return rule.accessKinds()
        .stream()
        .anyMatch(kind -> kind != AccessKind.LOCK);
  }

  private static void appendReadClauses(StringBuilder profile, List<FilesystemRule> rules) {
    List<FilesystemRule> ordinaryAllows = ordinaryAllows(rules);
    ordinaryAllows.forEach(rule -> appendReadClause(profile, rule));
    appendTreeRootReadClauses(profile, ordinaryAllows);
    appendDirectoriesOnTheWayClauses(profile, ordinaryAllows);
    deniesThenExceptions(rules)
        .forEach(rule -> appendReadClause(profile, rule));
  }

  private static void appendReadClause(StringBuilder profile, FilesystemRule rule) {
    Set<AccessKind> kinds = rule.accessKinds();
    if (kinds.contains(AccessKind.READ)) {
      appendClause(profile, rule, READ_OPERATION);
      appendLeafReadClauses(profile, rule);
    } else if (kinds.contains(AccessKind.EXTERNAL_DIRECTORY)) {
      appendAddressClauses(profile, rule);
    }
  }

  private static void appendTreeRootReadClauses(StringBuilder profile, List<FilesystemRule> ordinaryAllows) {
    Set<RulePath> containers = new LinkedHashSet<>();
    for (FilesystemRule rule : ordinaryAllows) {
      if (rule.accessKinds()
          .contains(AccessKind.READ)) {
        rule.target()
            .subtreeContainer()
            .ifPresent(containers::add);
      }
    }
    for (RulePath container : containers) {
      appendDirectoryAllow(profile, READ_OPERATION, SeatbeltGlobTranslator.toRegex(container), TREE_ROOT_REASON);
    }
  }

  private static void appendDirectoriesOnTheWayClauses(StringBuilder profile, List<FilesystemRule> ordinaryAllows) {
    Set<Path> directories = new LinkedHashSet<>();
    for (FilesystemRule rule : ordinaryAllows) {
      if (!mediatesAnythingHere(rule)) {
        continue;
      }
      for (Path directory = firstDirectoryOnTheWay(rule); directory != null; directory = directory.getParent()) {
        directories.add(directory);
      }
    }
    for (Path directory : directories) {
      appendDirectoryAllow(profile, METADATA_OPERATION, SeatbeltGlobTranslator.toRegex(RulePath.literal(directory)), WAY_TO_GRANT_REASON);
    }
  }

  private static Path firstDirectoryOnTheWay(FilesystemRule rule) {
    Path prefix = rule.target()
        .pathPrefixSpelledLiterally();
    boolean readsItsOwnMetadata = rule.target()
        .namesOneExactPath() && rule.accessKinds()
        .contains(AccessKind.READ) && spelledAsItsNormalisedPath(rule.target());
    return readsItsOwnMetadata ? prefix.getParent() : prefix;
  }

  private static boolean spelledAsItsNormalisedPath(RulePath exactPath) {
    return ExactPathSpelling.of(exactPath)
        .equals(exactPath.onlyPathNamed()
            .toString());
  }

  private static void appendDirectoryAllow(StringBuilder profile, String sbplOperation, String regex, String reason) {
    profile.append("(allow ")
        .append(sbplOperation)
        .append(" (require-all (regex #\"")
        .append(regex)
        .append("\") ")
        .append(DIRECTORY_ONLY)
        .append(")) ; ")
        .append(reason)
        .append('\n');
  }

  private static void appendLeafReadClauses(StringBuilder profile, FilesystemRule rule) {
    if (rule.decision() == Decision.ALLOW) {
      return;
    }
    for (String leaf : LEAF_READ_OPERATIONS) {
      appendClause(profile, rule, leaf);
    }
  }

  private static void appendLeafWriteClauses(StringBuilder profile, FilesystemRule rule) {
    if (rule.decision() != Decision.ALLOW_EXCEPTION) {
      return;
    }
    for (String leaf : LEAF_WRITE_OPERATIONS) {
      appendClause(profile, rule, leaf);
    }
  }

  private static String externalDirectoryReadOperation(Decision decision) {
    return effectiveDecisionIsAllow(decision) ? METADATA_OPERATION : READ_OPERATION;
  }

  private static void appendClause(StringBuilder profile, FilesystemRule rule, String sbplOperation) {
    appendRegexClause(profile, rule, sbplOperation, SeatbeltGlobTranslator.toRegex(rule.target()), false);
    if (effectiveDecisionIsAllow(rule.decision())) {
      return;
    }
    appendContainerClause(profile, rule, sbplOperation, rule.target());
    for (RulePath form : rule.target()
        .zeroSegmentForms()) {
      appendRegexClause(profile, rule, sbplOperation, SeatbeltGlobTranslator.toRegex(form), false);
      appendContainerClause(profile, rule, sbplOperation, form);
    }
  }

  private static void appendContainerClause(
      StringBuilder profile,
      FilesystemRule rule,
      String sbplOperation,
      RulePath reading
  ) {
    reading.subtreeContainer()
        .ifPresent(container ->
            appendRegexClause(profile, rule, sbplOperation, SeatbeltGlobTranslator.toRegex(container), true));
  }

  private static void appendRegexClause(
      StringBuilder profile,
      FilesystemRule rule,
      String sbplOperation,
      String regex,
      boolean namesTheContainer
  ) {
    appendRegexClause(profile, rule, sbplOperation, regex, namesTheContainer ? DIRECTORY_ONLY : "");
  }

  private static void appendRegexClause(
      StringBuilder profile,
      FilesystemRule rule,
      String sbplOperation,
      String regex,
      String vnodeQualifier
  ) {
    String reason = requireSingleLineReason(rule.reason());
    String clauseVerb = effectiveDecisionIsAllow(rule.decision()) ? "allow" : "deny";
    String pathFilter = "(regex #\"" + regex + "\")";
    String qualifier = rule.decision() == Decision.ALLOW_EXCEPTION
        ? ANYTHING_BUT_DIRECTORY
        : vnodeQualifier;
    String filter = qualifier.isEmpty()
        ? pathFilter
        : "(require-all " + pathFilter + " " + qualifier + ")";
    profile.append('(')
        .append(clauseVerb)
        .append(' ')
        .append(sbplOperation)
        .append(' ')
        .append(filter)
        .append(") ; ")
        .append(reason)
        .append('\n');
  }

  private static boolean effectiveDecisionIsAllow(Decision decision) {
    return decision.permitsAccess();
  }

  private static String requireSingleLineReason(String reason) {
    if (reason.indexOf('\n') >= 0 || reason.indexOf('\r') >= 0) {
      throw new SandboxRuleRejectedException("Sandbox rule reason must not contain a line break: " + reason, reason,
          SandboxRuleRejectedReason.UNSUPPORTED_RULE);
    }
    return reason;
  }

  private static String networkClauses(int proxyPort, Optional<Integer> listenPort) {
    StringBuilder clauses = new StringBuilder();
    clauses.append("(deny network*)\n")
        .append("(allow network-outbound (remote tcp \"localhost:")
        .append(proxyPort)
        .append("\"))\n");
    listenPort.ifPresent(
        port -> {
          clauses.append("(allow network-bind (local tcp \"localhost:")
              .append(port)
              .append("\"))\n");
          clauses.append("(allow network-inbound (local tcp \"localhost:")
              .append(port)
              .append("\"))\n");
        }
    );
    return clauses.toString();
  }

  private static int requirePositivePort(int port, String field) {
    Preconditions.positiveOrZero(port, field);
    if (port <= 0) {
      throw new IllegalArgumentException(field + " must be positive");
    }
    return port;
  }

  private static Optional<Integer> requireOptionalPositivePort(Optional<Integer> port, String field) {
    Preconditions.nonNull(port, field)
        .ifPresent(value -> requirePositivePort(value, field));
    return port;
  }
}
