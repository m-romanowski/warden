package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

final class AppArmorProfileGenerator {

  private static final String INCLUDE_KEYWORD = "include";
  private static final String TUNABLES_INCLUDE = "#include <tunables/global>\n\n";
  private static final int EXCEPTION_PRIORITY = 1;
  private static final int ANCESTOR_PRIORITY = EXCEPTION_PRIORITY + 1;

  static final String BWRAP_BRIDGE_DIRECTORY = "/tmp/warden-sandbox-bridge";

  private static final String SOCKET_MODE = "rw";

  private static final char DIRECTORY_LISTING_MODE = 'r';
  private static final String TREE_ROOT_REASON = "the root of a granted tree";

  static final String BOOTSTRAP_DENY_MODE = "rwlmx";
  static final List<String> BOOTSTRAP_DENIES = List.of(
      "/home/*/.Private/",
      "/home/*/.Private/**",
      "/root/.Private/",
      "/root/.Private/**",
      "/home/.ecryptfs/*/.Private/",
      "/home/.ecryptfs/*/.Private/**"
  );

  static final List<BootstrapGrant> BOOTSTRAP_GRANTS = List.of(
      new BootstrapGrant("/bin", "rix"),
      new BootstrapGrant("/usr/bin", "rix"),
      new BootstrapGrant("/usr/lib", "mrix"),
      new BootstrapGrant("/lib", "mrix"),
      new BootstrapGrant("/lib64", "mrix"),
      new BootstrapGrant("/usr/lib64", "mrix"),
      new BootstrapGrant("/usr/share", "r")
  );

  static final String BOOTSTRAP_ALLOWANCES =
      """
      #include <abstractions/base>
      #include <abstractions/ssl_certs>
      """
          + denyLines(BOOTSTRAP_DENIES)
          + "network,\n"
          + clauseLines(BOOTSTRAP_GRANTS);

  private AppArmorProfileGenerator() {
  }

  static String generate(String profileName, List<FilesystemRule> filesystemRules) {
    return generate(
        profileName, filesystemRules, Optional.empty(), Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    );
  }

  static String generate(
      String profileName,
      List<FilesystemRule> filesystemRules,
      Optional<BwrapSessionPaths> sessionPaths,
      Optional<String> stackedLabel,
      Set<Path> namespaceMountPoints
  ) {
    return TUNABLES_INCLUDE + profileBlock(
        profileName, filesystemRules, sessionPaths, stackedLabel, namespaceMountPoints
    );
  }

  static String profileBlock(
      String profileName,
      List<FilesystemRule> filesystemRules,
      Optional<BwrapSessionPaths> sessionPaths,
      Optional<String> stackedLabel,
      Set<Path> namespaceMountPoints
  ) {
    return "profile " + Preconditions.nonBlank(profileName, "profileName") + " flags=(attach_disconnected) {\n"
        + sessionProfileBody(
            profileName, filesystemRules, sessionPaths, stackedLabel, namespaceMountPoints
        )
        + "}\n";
  }

  static String sessionProfileBody(
      String profileName,
      List<FilesystemRule> filesystemRules,
      Optional<BwrapSessionPaths> sessionPaths,
      Optional<String> stackedLabel,
      Set<Path> namespaceMountPoints
  ) {
    return sessionProfileBody(profileName, ResolvedDenySpellings.withEverySpellingTheKernelMayPresent(
        List.copyOf(Preconditions.nonNull(filesystemRules, "filesystemRules")),
        Preconditions.nonNull(namespaceMountPoints, "namespaceMountPoints")
    ), sessionPaths, stackedLabel, namespaceMountPoints);
  }

  static String sessionProfileBody(
      String profileName,
      SpellingExpansion expansion,
      Optional<BwrapSessionPaths> sessionPaths,
      Optional<String> stackedLabel,
      Set<Path> namespaceMountPoints
  ) {
    final String requiredName = Preconditions.nonBlank(profileName, "profileName");
    Optional<BwrapSessionPaths> requiredSessionPaths = Preconditions.nonNull(sessionPaths, "sessionPaths");
    List<FilesystemRule> requiredRules = expansion.all();
    requireNoAllowWardensOwnDeniesSubtractFrom(requiredRules);
    List<AncestorLock> locks = AncestorLock.of(expansion);
    requireNoDenyOverReservedPaths(requiredRules, locks, requiredSessionPaths);
    if (requiredSessionPaths.isPresent()) {
      requireEveryExceptionNamesSomethingThisLaunchBinds(requiredRules, namespaceMountPoints);
    }
    StringBuilder profile = new StringBuilder();
    profile.append(indent(BOOTSTRAP_ALLOWANCES))
        .append(indent(sameProfileSignalAllowances(requiredName, stackedLabel)));
    requiredSessionPaths.ifPresent(paths -> appendReservedClauses(profile, paths));
    for (FilesystemRule rule : requiredRules) {
      appendRuleClause(profile, rule);
    }
    appendTreeRootListingClauses(profile, requiredRules);
    appendPinnedAncestorClauses(profile, locks);
    appendDeniedNameWriteClauses(profile, requiredRules);
    return profile.toString();
  }

  private static void requireEveryExceptionNamesSomethingThisLaunchBinds(
      List<FilesystemRule> rules,
      Set<Path> namespaceMountPoints
  ) {
    for (FilesystemRule rule : rules) {
      if (rule.decision() != Decision.ALLOW_EXCEPTION) {
        continue;
      }
      Path named = rule.target()
          .onlyPathNamed();
      boolean backedByTheCallersOwnContent =
          BwrapArgvGenerator.bindsTheCallersContentAt(named, namespaceMountPoints);
      if (backedByTheCallersOwnContent) {
        continue;
      }
      boolean theKernelFillsThisName = BwrapArgvGenerator.pathsTheKernelFills()
          .stream()
          .anyMatch(named::startsWith);
      boolean runsWhateverEndsUpThere = rule.accessKinds()
          .contains(AccessKind.EXECUTE);
      if (!runsWhateverEndsUpThere
          && (theKernelFillsThisName || someAllowOfTheCallersMayFill(named, rules))) {
        continue;
      }
      String pattern = rule.target()
          .pattern();
      String anchors = BwrapArgvGenerator.anchorsItOffers(namespaceMountPoints);
      String refusal;
      if (theKernelFillsThisName) {
        refusal = "A supplied " + rule.decision() + " rule names " + named + " with EXECUTE. What"
            + " stands at that name inside the sandbox is the kernel's rather than a file of yours -"
            + " \"/proc\" is a fresh procfs and \"/dev\" holds the nodes the namespace creates -"
            + " so running it is meaningless where a node is, and where none is the rule would let"
            + " the confined process run bytes placed at that name, out-ranking every deny. Drop"
            + " EXECUTE to carve the name back for the other kinds.";
      } else if (runsWhateverEndsUpThere) {
        refusal = "A supplied " + rule.decision() + " rule names " + named + " with EXECUTE, which"
            + " this launch binds nothing over and the namespace puts nothing at, so there is no"
            + " file of yours to run there and the rule would instead let the confined process run"
            + " bytes placed at that name, out-ranking every deny. Drop EXECUTE to carve the name"
            + " back for the other kinds, or name a path under one of the names this launch really"
            + " binds: " + anchors;
      } else {
        refusal = "A supplied " + rule.decision() + " rule names " + named + ", which this launch"
            + " binds nothing over, the namespace puts nothing at, and no ALLOW of yours names with"
            + " WRITE - so the clause can never match a file, whoever puts one there. Grant WRITE"
            + " over the contents of the directory the confined process will create it in, spelled"
            + " RulePath.tree(<directory>), or over that one path with RulePath.literal("
            + named + "). A declared mount makes the name addressable and grants nothing, so it"
            + " needs one of those beside it. The names this launch already binds are: " + anchors;
      }
      String offendingRule = " Offending rule: pattern=" + pattern + ", reason=" + rule.reason();
      throw new SandboxRuleRejectedException(refusal + offendingRule, pattern);
    }
  }

  private static boolean someAllowOfTheCallersMayFill(Path named, List<FilesystemRule> rules) {
    return rules.stream()
        .filter(candidate -> candidate.decision() == Decision.ALLOW)
        .filter(candidate -> candidate.accessKinds()
            .contains(AccessKind.WRITE))
        .anyMatch(candidate -> PatternCoverage.covers(candidate.target(), named));
  }

  private static String sameProfileSignalAllowances(String profileName, Optional<String> stackedLabel) {
    return "signal peer=" + profileName + ",\n"
        + stackedLabel.map(label -> "signal peer=" + label + ",\n")
            .orElse("");
  }

  private static void appendReservedClauses(StringBuilder profile, BwrapSessionPaths paths) {
    appendReservedClause(profile, paths.targetBinary(), "mrix");
    appendReservedClause(profile, paths.payloadShell(), "mrix");
    appendReservedClause(profile, paths.proxySocket(), SOCKET_MODE);
    paths.controlSocket()
        .ifPresent(socket -> appendReservedClause(profile, socket, SOCKET_MODE));
    appendReservedClause(profile, paths.inSandboxBridgeScript(), "r");
    appendReservedClause(profile, paths.inSandboxProxySocket(), SOCKET_MODE);
    paths.inSandboxControlSocket()
        .ifPresent(socket -> appendReservedClause(profile, socket, SOCKET_MODE));
  }

  private static void appendReservedClause(StringBuilder profile, Path path, String mode) {
    profile.append("  ")
        .append(AppArmorPathEscaping.escapeLiteralPath(path.toString()))
        .append(' ')
        .append(mode)
        .append(",\n");
  }

  static void requireNothingTheBootstrapGrantsIsBoundOverIt(
      Path sandboxRoot,
      Path resolvedSandboxRoot,
      List<PathMount> mounts
  ) {
    requireClearOfGrantedTrees(
        BindSpellings.of(Preconditions.nonNull(sandboxRoot, "sandboxRoot"), resolvedSandboxRoot),
        sandboxRoot,
        "sandbox root"
    );
    for (PathMount mount : Preconditions.nonNull(mounts, "mounts")) {
      requireClearOfGrantedTrees(BindSpellings.reachedBy(mount.path()), mount.path(), "path mount");
    }
  }

  private static void requireClearOfGrantedTrees(List<Path> spellings, Path bound, String what) {
    for (Path spelling : spellings) {
      for (BootstrapGrant grant : BOOTSTRAP_GRANTS) {
        Path tree = grant.treePath();
        if (spelling.startsWith(tree) || tree.startsWith(spelling)) {
          throw new SandboxRuleRejectedException(messageForBind(what, bound, grant), bound.toString());
        }
      }
    }
  }

  static Path requireEveryBindResolves(Path sandboxRoot, List<PathMount> mounts) {
    Path resolvedRoot = resolvedOrRefused(Preconditions.nonNull(sandboxRoot, "sandboxRoot"), "sandbox root");
    for (PathMount mount : Preconditions.nonNull(mounts, "mounts")) {
      resolvedOrRefused(mount.path(), "declared path mount");
    }
    return resolvedRoot;
  }

  static void requireEveryDeclaredMountNamedAsResolved(List<PathMount> mounts) {
    for (PathMount mount : Preconditions.nonNull(mounts, "mounts")) {
      Path declared = mount.path();
      Path resolved = resolvedOrRefused(declared, "declared path mount");
      if (!resolved.equals(declared)) {
        String message = "A declared path mount at " + declared + " is not the name this machine"
            + " resolves it to, which is " + resolved + ". Every clause warden writes for the mount"
            + " carries the spelling above while the kernel matches the resolved one, so a rule over"
            + " the mount would mediate neither reliably. Declare the mount as " + resolved + ".";
        throw new SandboxRuleRejectedException(message, declared.toString());
      }
    }
  }

  private static Path resolvedOrRefused(Path declared, String what) {
    try {
      return declared.toRealPath();
    } catch (IOException unresolvable) {
      String message = "The " + what + " at " + declared + " names nothing this machine can"
          + " resolve, so warden cannot tell which directory a rule over it would mediate. Create it"
          + " before the launch, or name one that exists: " + unresolvable.getMessage();
      throw new SandboxRuleRejectedException(message, declared.toString());
    }
  }

  private static String messageForBind(String what, Path bound, BootstrapGrant grant) {
    return "The " + what + " at " + bound + " shares a name with " + grant.tree() + ", which"
        + " warden's own bootstrap grants \"" + grant.modes() + "\" over so that the distribution's"
        + " own binaries resolve and run. That clause would cover this directory too, leaving its"
        + " content reachable with no rule naming it, and a deny there would beat the caller's own"
        + " allow. Place it clear of " + treesTheBootstrapGrants() + " instead.";
  }

  private static List<Path> treesTheBootstrapGrants() {
    return BOOTSTRAP_GRANTS.stream()
        .map(BootstrapGrant::treePath)
        .toList();
  }

  private static String denyLines(List<String> denies) {
    return denies.stream()
        .reduce(
            "",
            (accumulated, deny) -> accumulated + "deny " + deny + " " + BOOTSTRAP_DENY_MODE + ",\n",
            String::concat
        );
  }

  private static String clauseLines(List<BootstrapGrant> grants) {
    return grants.stream()
        .reduce("", (accumulated, grant) -> accumulated + grant.clause() + ",\n", String::concat);
  }

  static void requireNoAllowWardensOwnDeniesSubtractFrom(List<FilesystemRule> rules) {
    for (FilesystemRule rule : rules) {
      if (!theRegionIsWorthAskingAbout(rule)) {
        continue;
      }
      String pattern = AppArmorGlobTranslator.toAppArmorPattern(rule.target());
      String named = rule.target()
          .pathPrefixSpelledLiterally()
          .toString();
      for (String deny : BOOTSTRAP_DENIES) {
        if (deny.equals(pattern) || matches(withoutDirectoryForm(deny), named)) {
          throw new SandboxRuleRejectedException(messageForSubtractedAllow(rule, deny), rule.target()
              .pattern());
        }
      }
    }
  }

  private static String withoutDirectoryForm(String pattern) {
    return pattern.endsWith("/") ? pattern.substring(0, pattern.length() - 1) : pattern;
  }

  private static boolean theRegionIsWorthAskingAbout(FilesystemRule rule) {
    if (rule.decision() == Decision.ALLOW) {
      return true;
    }
    return rule.decision() == Decision.ALLOW_EXCEPTION && rule.accessKinds()
        .contains(AccessKind.EXECUTE);
  }

  private static String messageForSubtractedAllow(FilesystemRule rule, String deny) {
    String why = " names a path inside " + deny + ", which warden's own bootstrap denies because"
        + " the abstraction it includes grants write, mmap, exec and link there to a directory the"
        + " confined process can create.";
    if (rule.decision() == Decision.ALLOW_EXCEPTION) {
      return "A supplied " + rule.decision() + " rule over " + rule.target()
          .pattern() + why + " An exception out-ranks that deny, so EXECUTE there runs whatever"
          + " bytes end up at that name - measured, the payload authored its own program and ran it,"
          + " and it needs no WRITE of its own to do so: one inode can carry a second name that"
          + " some other rule of yours already grants WRITE over. Every other kind is still accepted"
          + " in there, so name READ, or READ with WRITE, to reach a file that is already in the"
          + " region. If you need to run that file, keep it outside this region and grant it"
          + " {READ, EXECUTE} with an ordinary ALLOW - a declared mount cannot help, since a mount"
          + " binds a path at its own name. Offending rule: reason=" + rule.reason();
    }
    return "A supplied " + rule.decision() + " rule over " + rule.target()
        .pattern() + why + " A deny beats an allow over the same path, so this rule"
        + " would be emitted and mediate nothing. Name a path outside it. Offending rule: reason="
        + rule.reason();
  }

  private static void requireNoDenyOverReservedPaths(
      List<FilesystemRule> rules,
      List<AncestorLock> locks,
      Optional<BwrapSessionPaths> sessionPaths
  ) {
    if (sessionPaths.isEmpty()) {
      return;
    }
    List<Path> reserved = sessionPaths.get()
        .all();
    Map<FilesystemRule, List<String>> locksByRule = new HashMap<>();
    for (AncestorLock lock : locks) {
      for (FilesystemRule rule : lock.pinnedBy()) {
        locksByRule.computeIfAbsent(rule, _ -> new ArrayList<>())
            .addAll(spellings(lock));
      }
    }
    for (FilesystemRule rule : rules) {
      if (!outRanksWardensOwnClauses(rule)) {
        continue;
      }
      List<String> patterns = new ArrayList<>();
      for (RulePath form : deniedForms(rule)) {
        patterns.add(AppArmorGlobTranslator.toAppArmorPattern(form));
        form.subtreeContainer()
            .map(AppArmorProfileGenerator::directoryOnlySpelling)
            .ifPresent(patterns::add);
      }
      patterns.addAll(locksByRule.getOrDefault(rule, List.of()));
      for (String pattern : patterns) {
        for (Path reservedPath : reserved) {
          if (matches(pattern, reservedPath.toString())) {
            throw reservedPathConflict(rule, reservedPath);
          }
        }
      }
    }
  }

  private static boolean outRanksWardensOwnClauses(FilesystemRule rule) {
    return rule.decision() == Decision.ALLOW_EXCEPTION || !effectiveDecisionIsAllow(rule.decision());
  }

  private static SandboxRuleRejectedException reservedPathConflict(FilesystemRule rule, Path reservedPath) {
    String pattern = rule.target()
        .pattern();
    return new SandboxRuleRejectedException(
        "A supplied " + rule.decision() + " rule covers a path warden itself needs to establish the"
            + " sandbox, so the launch is refused rather than the rule being silently overridden."
            + " A deny wins over warden's own clause for the path by set-subtraction, and an"
            + " ALLOW_EXCEPTION is emitted with \"priority=1\" and hands the confined program that"
            + " access over warden's own control plane. warden reserves"
            + " " + BWRAP_BRIDGE_DIRECTORY + " and a per-session directory under"
            + " " + BwrapSessionStore.SESSIONS_DIRECTORY + ", and reaches this path through them: " + reservedPath
            + ". Narrow the rule so it does not cover that path - a deny meant for the confined"
            + " program's reach into your own filesystem does not need to name warden's own control"
            + " plane, and warden's egress and mount behaviour are configured through network rules"
            + " and path mounts instead. Offending rule: pattern=" + pattern
            + ", kinds=" + rule.accessKinds() + ", reason=" + rule.reason(),
        pattern
    );
  }

  private static void appendRuleClause(StringBuilder profile, FilesystemRule rule) {
    boolean isAllow = effectiveDecisionIsAllow(rule.decision());
    String mode = accessMode(rule.accessKinds(), isAllow);
    String reason = requireInertReason(rule.reason());
    String qualifier = rule.decision() == Decision.ALLOW_EXCEPTION ? "priority=" + EXCEPTION_PRIORITY + " " : "";
    String clauseVerb = isAllow ? "allow" : "deny";
    for (AppArmorRuleSpelling spelling : spellings(rule, mode, isAllow)) {
      profile.append("  ")
          .append(qualifier)
          .append(clauseVerb)
          .append(' ')
          .append(spelling.pattern())
          .append(' ')
          .append(spelling.mode())
          .append(", # ")
          .append(reason)
          .append('\n');
    }
  }

  private static void appendTreeRootListingClauses(StringBuilder profile, List<FilesystemRule> rules) {
    Set<String> containers = new LinkedHashSet<>();
    for (FilesystemRule rule : rules) {
      if (rule.decision() == Decision.ALLOW && rule.accessKinds()
          .contains(AccessKind.READ)) {
        rule.target()
            .subtreeContainer()
            .ifPresent(container -> containers.add(directoryOnlySpelling(container)));
      }
    }
    containers.forEach(container -> profile.append("  allow ")
        .append(container)
        .append(' ')
        .append(DIRECTORY_LISTING_MODE)
        .append(", # ")
        .append(TREE_ROOT_REASON)
        .append('\n'));
  }

  private static void appendDeniedNameWriteClauses(StringBuilder profile, List<FilesystemRule> rules) {
    Map<String, String> emitted = new LinkedHashMap<>();
    for (FilesystemRule rule : rules) {
      if (!deniesReadingContent(rule) || !rule.target()
          .namesOneExactPath()) {
        continue;
      }
      emitted.putIfAbsent(
          AppArmorGlobTranslator.toAppArmorPattern(rule.target()), requireInertReason(rule.reason())
      );
    }
    emitted.forEach((path, reason) -> profile.append("  deny ")
        .append(path)
        .append(" w, # ")
        .append(reason)
        .append('\n'));
  }

  private static boolean deniesReadingContent(FilesystemRule rule) {
    return !effectiveDecisionIsAllow(rule.decision())
        && (rule.accessKinds()
            .contains(AccessKind.READ)
            || rule.accessKinds()
                .contains(AccessKind.EXTERNAL_DIRECTORY));
  }

  private static void appendPinnedAncestorClauses(StringBuilder profile, List<AncestorLock> locks) {
    Map<String, String> emitted = new LinkedHashMap<>();
    for (AncestorLock lock : locks) {
      String deny = lock.isAboveAnException() ? "  priority=" + ANCESTOR_PRIORITY + " deny " : "  deny ";
      String reason = requireInertReason(lock.refusal()
          .reason());
      for (String spelling : spellings(lock)) {
        emitted.putIfAbsent(deny + spelling, reason);
      }
    }
    emitted.forEach((clause, reason) -> profile.append(clause)
        .append(" w, # ")
        .append(reason)
        .append('\n'));
  }

  private static List<String> spellings(AncestorLock lock) {
    String directoryOnly = directoryOnlySpelling(lock.directory());
    return lock.directory()
        .namesOneExactPath() ? List.of(directoryOnly, AppArmorGlobTranslator.toAppArmorPattern(lock.directory())) : List.of(directoryOnly);
  }

  private static List<AppArmorRuleSpelling> spellings(FilesystemRule rule, String mode, boolean isAllow) {
    boolean grantsListing = grantsDirectoryListing(rule);
    List<RulePath> forms = isAllow
        ? List.of(rule.target())
        : deniedForms(rule);
    List<AppArmorRuleSpelling> spellings = new ArrayList<>();
    for (RulePath form : forms) {
      spellings.addAll(withDirectoryForm(AppArmorGlobTranslator.toAppArmorPattern(form), mode, isAllow, grantsListing));
      if (!isAllow) {
        form.subtreeContainer()
            .ifPresent(container -> spellings.add(deniedContainerSpelling(container, mode)));
      }
    }
    return List.copyOf(spellings);
  }

  private static List<RulePath> deniedForms(FilesystemRule rule) {
    List<RulePath> forms = new ArrayList<>();
    forms.add(rule.target());
    forms.addAll(rule.target()
        .zeroSegmentForms());
    return List.copyOf(forms);
  }

  private static AppArmorRuleSpelling deniedContainerSpelling(RulePath container, String mode) {
    return new AppArmorRuleSpelling(directoryOnlySpelling(container), mode);
  }

  private static String directoryOnlySpelling(RulePath path) {
    return AppArmorGlobTranslator.toAppArmorPattern(path) + "/";
  }

  private static boolean grantsDirectoryListing(FilesystemRule rule) {
    return rule.decision() != Decision.ALLOW_EXCEPTION
        && rule.accessKinds()
            .contains(AccessKind.READ);
  }

  private static List<AppArmorRuleSpelling> withDirectoryForm(String pattern, String mode, boolean isAllow, boolean grantsListing) {
    AppArmorRuleSpelling base = new AppArmorRuleSpelling(pattern, mode);
    if (pattern.endsWith("/") || pattern.endsWith("**")) {
      return List.of(base);
    }
    if (!isAllow) {
      return List.of(base, new AppArmorRuleSpelling(pattern + "/", mode));
    }
    if (!grantsListing || mode.indexOf(DIRECTORY_LISTING_MODE) < 0) {
      return List.of(base);
    }
    return List.of(base, new AppArmorRuleSpelling(pattern + "/", String.valueOf(DIRECTORY_LISTING_MODE)));
  }

  private static boolean matches(String appArmorPattern, String literalCandidate) {
    PathMatcher matcher = FileSystems.getDefault()
        .getPathMatcher("glob:" + AppArmorPathEscaping.toJavaGlobPattern(appArmorPattern));
    return matcher.matches(Path.of(literalCandidate));
  }

  private static String accessMode(java.util.Set<AccessKind> accessKinds, boolean isAllow) {
    StringBuilder mode = new StringBuilder();
    if (accessKinds.contains(AccessKind.READ) || accessKinds.contains(AccessKind.EXTERNAL_DIRECTORY)) {
      mode.append('r');
    }
    if (accessKinds.contains(AccessKind.WRITE)) {
      mode.append('w');
    }
    if (accessKinds.contains(AccessKind.LOCK)) {
      mode.append('k');
    }
    if (accessKinds.contains(AccessKind.EXECUTE)) {
      mode.append(isAllow ? "ix" : "x");
    }
    if (mode.isEmpty()) {
      throw new IllegalArgumentException("Unsupported access kinds for a filesystem rule: " + accessKinds);
    }
    return mode.toString();
  }

  private static boolean effectiveDecisionIsAllow(Decision decision) {
    return decision.permitsAccess();
  }

  private static String requireInertReason(String reason) {
    if (reason.indexOf('\n') >= 0 || reason.indexOf('\r') >= 0) {
      throw new SandboxRuleRejectedException("Sandbox rule reason must not contain a line break: " + reason, reason);
    }
    if (reason.indexOf('{') >= 0 || reason.indexOf('}') >= 0) {
      throw new SandboxRuleRejectedException("Sandbox rule reason must not contain a brace: " + reason, reason);
    }
    if (reason.contains(INCLUDE_KEYWORD)) {
      String message = "Sandbox rule reason must not contain \"" + INCLUDE_KEYWORD + "\", which AppArmor"
          + " honours inside a comment: " + reason;
      throw new SandboxRuleRejectedException(message, reason);
    }
    return reason;
  }

  private static String indent(String block) {
    return block.lines()
        .map(line -> line.isBlank() ? line : "  " + line)
        .reduce("", (accumulated, line) -> accumulated + line + "\n");
  }
}
