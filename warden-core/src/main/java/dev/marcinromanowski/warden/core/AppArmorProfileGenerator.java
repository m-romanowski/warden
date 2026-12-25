package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedReason;
import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

final class AppArmorProfileGenerator {

  private static final String TUNABLES_INCLUDE = "#include <tunables/global>\n\n";

  static final String BWRAP_BRIDGE_DIRECTORY = "/tmp/warden-sandbox-bridge";

  private static final String SOCKET_MODE = "rw";

  private static final String DIRECTORY_LISTING_MODE = "r";
  private static final String WRITE_MODE = "w";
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
    PolicyHalves policy = sessionPolicy(profileName, ResolvedDenySpellings.withEverySpellingTheKernelMayPresent(
        List.copyOf(Preconditions.nonNull(filesystemRules, "filesystemRules")),
        Preconditions.nonNull(namespaceMountPoints, "namespaceMountPoints")
    ), sessionPaths, stackedLabel, namespaceMountPoints);
    return policy.text();
  }

  static PolicyHalves sessionPolicy(
      String profileName,
      SpellingExpansion expansion,
      Optional<BwrapSessionPaths> sessionPaths,
      Optional<String> stackedLabel,
      Set<Path> namespaceMountPoints
  ) {
    String requiredName = Preconditions.nonBlank(profileName, "profileName");
    Optional<BwrapSessionPaths> requiredSessionPaths = Preconditions.nonNull(sessionPaths, "sessionPaths");
    return expansion.generated(spellings ->
        policyOver(spellings, requiredName, requiredSessionPaths, stackedLabel, namespaceMountPoints));
  }

  private static PolicyHalves policyOver(
      SpellingExpansion expansion,
      String requiredName,
      Optional<BwrapSessionPaths> requiredSessionPaths,
      Optional<String> stackedLabel,
      Set<Path> namespaceMountPoints
  ) {
    List<FilesystemRule> requiredRules = expansion.all();
    requireNoAllowWardensOwnDeniesSubtractFrom(requiredRules);
    List<AncestorLock> locks = AncestorLock.of(expansion);
    requireNoDenyOverReservedPaths(requiredRules, locks, requiredSessionPaths);
    if (requiredSessionPaths.isPresent()) {
      requireEveryExceptionNamesSomethingThisLaunchBinds(requiredRules, namespaceMountPoints);
    }
    PolicyHalves policy = new PolicyHalves();
    appendBootstrapClauses(policy);
    policy.signalPeer(requiredName);
    stackedLabel.ifPresent(policy::signalPeer);
    requiredSessionPaths.ifPresent(paths -> appendReservedClauses(policy, paths));
    for (FilesystemRule rule : requiredRules) {
      appendRuleClause(policy, rule);
    }
    appendTreeRootListingClauses(policy, requiredRules);
    appendPinnedAncestorClauses(policy, locks);
    appendDeniedNameWriteClauses(policy, requiredRules);
    return policy;
  }

  private static void appendBootstrapClauses(PolicyHalves policy) {
    policy.include(PolicyHalves.BASE_ABSTRACTION);
    policy.include(PolicyHalves.TRUST_STORE_ABSTRACTION);
    BOOTSTRAP_DENIES.forEach(deny -> policy.ownDeny(deny, BOOTSTRAP_DENY_MODE));
    policy.network();
    BOOTSTRAP_GRANTS.forEach(grant -> policy.ownGrant(grant.pattern(), grant.modes()));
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
      throw new SandboxRuleRejectedException(refusal + offendingRule, pattern, SandboxRuleRejectedReason.PATH_NOT_IN_THE_SANDBOX);
    }
  }

  private static boolean someAllowOfTheCallersMayFill(Path named, List<FilesystemRule> rules) {
    return rules.stream()
        .filter(candidate -> candidate.decision() == Decision.ALLOW)
        .filter(candidate -> candidate.accessKinds()
            .contains(AccessKind.WRITE))
        .anyMatch(candidate -> PatternCoverage.covers(candidate.target(), named));
  }

  private static void appendReservedClauses(PolicyHalves policy, BwrapSessionPaths paths) {
    appendReservedClause(policy, paths.targetBinary(), "mrix");
    appendReservedClause(policy, paths.payloadShell(), "mrix");
    appendReservedClause(policy, paths.proxySocket(), SOCKET_MODE);
    paths.controlSocket()
        .ifPresent(socket -> appendReservedClause(policy, socket, SOCKET_MODE));
    appendReservedClause(policy, paths.inSandboxBridgeScript(), "r");
    appendReservedClause(policy, paths.inSandboxProxySocket(), SOCKET_MODE);
    paths.inSandboxControlSocket()
        .ifPresent(socket -> appendReservedClause(policy, socket, SOCKET_MODE));
  }

  private static void appendReservedClause(PolicyHalves policy, Path path, String mode) {
    policy.ownGrant(AppArmorPathEscaping.escapeLiteralPath(path.toString()), mode);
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
          throw new SandboxRuleRejectedException(messageForBind(what, bound, grant), bound.toString(),
              SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN);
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
            + " the mount would mediate neither reliably. Look from outside the sandbox where the link"
            + " leads and who made it, and declare the mount as " + resolved + " only if it is the one you meant.";
        throw new SandboxRuleRejectedException(message, declared.toString(), SandboxRuleRejectedReason.PATH_RESOLVES_ELSEWHERE);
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
      throw new SandboxRuleRejectedException(message, declared.toString(), SandboxRuleRejectedReason.PATH_UNRESOLVABLE);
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
              .pattern(), SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN);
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
        pattern,
        SandboxRuleRejectedReason.PATH_TAKEN_BY_WARDEN
    );
  }

  private static void appendRuleClause(PolicyHalves policy, FilesystemRule rule) {
    boolean isAllow = effectiveDecisionIsAllow(rule.decision());
    String mode = accessMode(rule.accessKinds(), isAllow);
    PolicyDecision decision = policyDecision(rule.decision());
    for (AppArmorRuleSpelling spelling : spellings(rule, mode, isAllow)) {
      policy.rule(decision, spelling.pattern(), spelling.mode(), rule.reason());
    }
  }

  private static PolicyDecision policyDecision(Decision decision) {
    return switch (decision) {
      case ALLOW -> PolicyDecision.ALLOW;
      case ALLOW_EXCEPTION -> PolicyDecision.EXCEPTION;
      case DENY, ASK -> PolicyDecision.DENY;
    };
  }

  private static void appendTreeRootListingClauses(PolicyHalves policy, List<FilesystemRule> rules) {
    Set<String> containers = new LinkedHashSet<>();
    for (FilesystemRule rule : rules) {
      if (rule.decision() == Decision.ALLOW && rule.accessKinds()
          .contains(AccessKind.READ)) {
        rule.target()
            .subtreeContainer()
            .ifPresent(container -> containers.add(directoryOnlySpelling(container)));
      }
    }
    containers.forEach(container -> policy.rule(PolicyDecision.ALLOW, container, DIRECTORY_LISTING_MODE, TREE_ROOT_REASON));
  }

  private static void appendDeniedNameWriteClauses(PolicyHalves policy, List<FilesystemRule> rules) {
    Set<String> emitted = new HashSet<>();
    for (FilesystemRule rule : rules) {
      if (!deniesReadingContent(rule) || !rule.target()
          .namesOneExactPath()) {
        continue;
      }
      String path = AppArmorGlobTranslator.toAppArmorPattern(rule.target());
      if (emitted.add(path)) {
        policy.rule(PolicyDecision.DENY, path, WRITE_MODE, rule.reason());
      }
    }
  }

  private static boolean deniesReadingContent(FilesystemRule rule) {
    return !effectiveDecisionIsAllow(rule.decision())
        && (rule.accessKinds()
            .contains(AccessKind.READ)
            || rule.accessKinds()
                .contains(AccessKind.EXTERNAL_DIRECTORY));
  }

  private static void appendPinnedAncestorClauses(PolicyHalves policy, List<AncestorLock> locks) {
    Set<List<Object>> emitted = new HashSet<>();
    for (AncestorLock lock : locks) {
      PolicyDecision decision = lock.isAboveAnException() ? PolicyDecision.LOCK : PolicyDecision.DENY;
      for (String spelling : spellings(lock)) {
        if (emitted.add(List.of(decision, spelling))) {
          policy.rule(decision, spelling, WRITE_MODE, lock.refusal()
              .reason());
        }
      }
    }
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
    if (!grantsListing || !mode.contains(DIRECTORY_LISTING_MODE)) {
      return List.of(base);
    }
    return List.of(base, new AppArmorRuleSpelling(pattern + "/", DIRECTORY_LISTING_MODE));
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
}
