package dev.marcinromanowski.warden.api;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * An allow/deny rule for filesystem access, matched against a {@link RulePath}. A deny beats every
 * allow it overlaps wherever either is written, and {@code ASK} folds to it. A deny enforceable
 * only by freezing every directory below its prefix is refused.
 *
 * @param target the path or pattern this rule is matched against
 * @param accessKinds the kinds of access this rule covers, never empty
 * @param decision whether matching access is allowed or denied
 * @param reason a short, human-readable reason surfaced in generated sandbox profiles
 * @param patternDirectories whether the directories that the pattern names keep their place
 */
public record FilesystemRule(
    RulePath target,
    Set<AccessKind> accessKinds,
    Decision decision,
    String reason,
    PatternDirectories patternDirectories
) {

  private static final char SEPARATOR = '/';

  /** Validates the components above. */
  public FilesystemRule {
    target = Preconditions.nonNull(target, "target");
    accessKinds = Set.copyOf(Preconditions.nonNull(accessKinds, "accessKinds"));
    if (accessKinds.isEmpty()) {
      throw new IllegalArgumentException("accessKinds must not be empty");
    }
    decision = Preconditions.nonNull(decision, "decision");
    reason = Preconditions.nonBlank(reason, "reason");
    patternDirectories = Preconditions.nonNull(patternDirectories, "patternDirectories");
    requireRootedTarget(target);
    if (decision.foldsIntoDeny()) {
      requireDenyCoversWhatItsLastSegmentAbsorbs(target);
      requireDenyLocksOnlyNamedDirectories(target);
    }
    if (decision == Decision.ALLOW_EXCEPTION) {
      requireTargetNamesOneExactPath(target);
      requireExceptionReadsTheSameOnBothPlatforms(accessKinds, target);
    }
    if (patternDirectories == PatternDirectories.MOVABLE) {
      requireDirectoriesMayMove(target, accessKinds, decision);
    }
  }

  /** A rule that holds the directories its pattern names, see {@link PatternDirectories#HELD}. */
  public FilesystemRule(RulePath target, Set<AccessKind> accessKinds, Decision decision, String reason) {
    this(target, accessKinds, decision, reason, PatternDirectories.HELD);
  }

  private static void requireDirectoriesMayMove(RulePath target, Set<AccessKind> accessKinds, Decision decision) {
    Optional<String> why = whyItsDirectoriesStay(target, accessKinds, decision);
    if (why.isPresent()) {
      throw keepingItsDirectories(why.get(), target);
    }
  }

  private static Optional<String> whyItsDirectoriesStay(RulePath target, Set<AccessKind> accessKinds, Decision decision) {
    if (!decision.foldsIntoDeny()) {
      return Optional.of("only a deny holds the directories its pattern names, and this rule is an " + decision);
    }
    if (!accessKinds.equals(Set.of(AccessKind.WRITE))) {
      return Optional.of("it has to name WRITE alone, and this one names " + EnumSet.copyOf(accessKinds)
          + ". Behind a moved directory a file denied for READ or EXTERNAL_DIRECTORY shows what it hides, one denied for"
          + " EXECUTE runs and one denied for LOCK takes its lock");
    }
    if (!letsSomeDirectoryMove(target)) {
      return Optional.of("its pattern names no directory above what it covers other than by an exact path, so"
          + " nothing would be freed. An exact path is there to hold its place, a pattern on the filename holds no directory,"
          + " and a pattern over the contents of one directory refuses making and moving that directory itself");
    }
    return Optional.empty();
  }

  private static SandboxRuleRejectedException keepingItsDirectories(String why, RulePath target) {
    return new SandboxRuleRejectedException("Unsupported sandbox rule: it cannot let its directories move, because " + why
        + ". Leave out lettingItsDirectoriesMove() or PatternDirectories.MOVABLE. Pattern: " + target.pattern(), target.pattern(),
        SandboxRuleRejectedReason.UNSUPPORTED_RULE);
  }

  private static boolean letsSomeDirectoryMove(RulePath target) {
    List<String> refusedByTheRuleItself = new ArrayList<>();
    target.subtreeContainer()
        .map(RulePath::pattern)
        .ifPresent(refusedByTheRuleItself::add);
    for (RulePath reading : target.zeroSegmentForms()) {
      reading.subtreeContainer()
          .map(RulePath::pattern)
          .ifPresent(refusedByTheRuleItself::add);
    }
    return target.pinnedAncestorDirectories()
        .stream()
        .filter(directory -> !directory.namesOneExactPath())
        .anyMatch(directory -> !refusedByTheRuleItself.contains(directory.pattern()));
  }

  private static void requireDenyCoversWhatItsLastSegmentAbsorbs(RulePath target) {
    List<List<GlobToken>> segments = segmentsOf(target.tokens());
    List<GlobToken> last = segments.getLast();
    if (!absorbsNamesItDoesNotCover(last) || !someSegmentPinsPosition(segments.subList(0, segments.size() - 1))) {
      return;
    }
    String message = "Unsupported sandbox rule pattern: its last segment carries a \"**\" with a"
        + " name after it, so the deny reaches every directory that \"**\" absorbs while covering"
        + " none of them - measured on both platforms, moving one of those directories out of the"
        + " prefix handed back the denied bytes. Holding it would mean locking every directory below"
        + " the prefix. Anchor the deny on the filename instead, as \"**/<name>\", or name the"
        + " subtree with RulePath.tree(<dir>). Pattern: " + target.pattern();
    throw new SandboxRuleRejectedException(message, target.pattern(), SandboxRuleRejectedReason.UNSUPPORTED_RULE);
  }

  private static boolean absorbsNamesItDoesNotCover(List<GlobToken> segment) {
    int lastRecursiveGlob = segment.lastIndexOf(GlobWildcard.ANY_PATH);
    return lastRecursiveGlob >= 0 && lastRecursiveGlob < segment.size() - 1;
  }

  private static boolean someSegmentPinsPosition(List<List<GlobToken>> segments) {
    return segments.stream()
        .anyMatch(segment -> !segment.isEmpty() && !spansEveryDepth(segment));
  }

  private static boolean spansEveryDepth(List<GlobToken> segment) {
    return segment.size() == 1 && segment.getFirst() == GlobWildcard.ANY_PATH;
  }

  private static List<List<GlobToken>> segmentsOf(List<GlobToken> tokens) {
    List<List<GlobToken>> segments = new ArrayList<>();
    List<GlobToken> current = new ArrayList<>();
    for (GlobToken token : tokens) {
      if (isSeparator(token)) {
        segments.add(List.copyOf(current));
        current.clear();
        continue;
      }
      current.add(token);
    }
    segments.add(List.copyOf(current));
    return List.copyOf(segments);
  }

  private static void requireDenyLocksOnlyNamedDirectories(RulePath target) {
    List<RulePath> written = new ArrayList<>(target.pinnedAncestorDirectories());
    target.subtreeContainer()
        .ifPresent(written::add);
    for (RulePath lock : written) {
      if (!spansUnboundedDirectories(lock)) {
        continue;
      }
      String message = "Unsupported sandbox rule pattern: a DENY over it holds only while"
          + " \"" + lock.pattern() + "\" keeps its name, and that name carries a wildcard, so"
          + " warden would have to refuse writes on every directory it spans - on Linux that is"
          + " rename, rmdir and mkdir, measured to leave a granted workspace unable to create a"
          + " directory at all. Anchor the deny on the filename instead, as \"**/<name>\", which"
          + " covers every depth and locks nothing, or name the directory itself with"
          + " RulePath.tree(<dir>), whose only lock is that one name. Pattern: " + target.pattern();
      throw new SandboxRuleRejectedException(message, target.pattern(), SandboxRuleRejectedReason.UNSUPPORTED_RULE);
    }
  }

  private static boolean spansUnboundedDirectories(RulePath lock) {
    List<List<GlobToken>> segments = segmentsOf(lock.tokens());
    return segments.getLast()
        .contains(GlobWildcard.ANY_PATH)
        || segments.stream()
            .noneMatch(FilesystemRule::namesSomething);
  }

  private static boolean namesSomething(List<GlobToken> segment) {
    return segment.stream()
        .anyMatch(token -> token instanceof GlobLiteral literal && literal.codePoint() != SEPARATOR);
  }

  private static void requireTargetNamesOneExactPath(RulePath target) {
    List<GlobToken> tokens = target.tokens();
    boolean carriesWildcard = tokens.stream()
        .anyMatch(GlobWildcard.class::isInstance);
    boolean namesDirectory = isSeparator(tokens.get(tokens.size() - 1));
    if (!carriesWildcard && !namesDirectory) {
      return;
    }
    String message = "an ALLOW_EXCEPTION may not carry a wildcard or end in \"/\", because it"
        + " out-ranks every deny it overlaps. A glob's breadth does not follow from its shape -"
        + " \"**/*a*\" names one literal character and hands back every credential file whose name"
        + " holds an \"a\" - so an exception names one exact path and a reviewer of the rule list"
        + " sees what each one gives back. Write one exception per path:"
        + " RulePath.literal(\"<dir>/.env.example\")";
    throw new SandboxRuleRejectedException(message, target.pattern(), SandboxRuleRejectedReason.UNSUPPORTED_RULE);
  }

  private static void requireRootedTarget(RulePath target) {
    List<GlobToken> tokens = target.tokens();
    if (tokens.getFirst() == GlobWildcard.ANY_PATH) {
      return;
    }
    if (tokens.getFirst() instanceof GlobLiteral first && first.codePoint() == SEPARATOR) {
      return;
    }
    String message = "Unsupported sandbox rule pattern: it does not start at the filesystem root."
        + " A sandbox rule is matched against the absolute path a process opens, so a relative"
        + " pattern names nothing on macOS and is silently absent there while Linux reads it as"
        + " rooted anyway. A leading \"*\" or \"?\" is relative for the same reason - neither crosses"
        + " the first separator. Write the absolute path, or open with \"**/\" if the rule is meant to"
        + " match at any depth. Pattern: " + target.pattern();
    throw new SandboxRuleRejectedException(message, target.pattern(), SandboxRuleRejectedReason.UNSUPPORTED_RULE);
  }

  private static void requireExceptionReadsTheSameOnBothPlatforms(Set<AccessKind> kinds, RulePath target) {
    if (!kinds.contains(AccessKind.EXTERNAL_DIRECTORY) || kinds.contains(AccessKind.READ)) {
      return;
    }
    String message = "an ALLOW_EXCEPTION may not name EXTERNAL_DIRECTORY without READ. That kind"
        + " means addressable rather than readable, and only macOS has a read operation that narrow"
        + " - Linux folds it into the letter that reads contents. Since an exception out-ranks the"
        + " deny it overlaps, the same rule would hand back a denied file's bytes on Linux and its"
        + " metadata alone on macOS. Name READ if the bytes are meant, or use an ordinary ALLOW if"
        + " only addressability is.";
    throw new SandboxRuleRejectedException(message, target.pattern(), SandboxRuleRejectedReason.UNSUPPORTED_RULE);
  }

  private static boolean isSeparator(GlobToken token) {
    return token instanceof GlobLiteral literal && literal.codePoint() == SEPARATOR;
  }

  /** An {@code ALLOW} rule for the given access kinds. */
  public static FilesystemRule allow(RulePath target, String reason, AccessKind... kinds) {
    return new FilesystemRule(target, namedKinds(kinds), Decision.ALLOW, reason);
  }

  /** A {@code DENY} rule for the given access kinds. */
  public static FilesystemRule deny(RulePath target, String reason, AccessKind... kinds) {
    return new FilesystemRule(target, namedKinds(kinds), Decision.DENY, reason);
  }

  /**
   * This deny without its hold on the directories that its pattern names by a pattern, see
   * {@link PatternDirectories#MOVABLE}. A covered file can then be moved out of the rule with its
   * directory, changed and moved back. The directories that the pattern names exactly stay held.
   *
   * <p>Only a deny that names {@link AccessKind#WRITE} alone, with a pattern that names a directory
   * above what it covers, can give that hold up, which {@link #canLetItsDirectoriesMove()} answers.
   * Any other rule is refused here. Another rule that names the same directory still holds it.
   */
  public FilesystemRule lettingItsDirectoriesMove() {
    return new FilesystemRule(target, accessKinds, decision, reason, PatternDirectories.MOVABLE);
  }

  /** Whether {@link #lettingItsDirectoriesMove()} accepts this rule. */
  public boolean canLetItsDirectoriesMove() {
    return whyItsDirectoriesStay(target, accessKinds, decision)
        .isEmpty();
  }

  /**
   * This rule over another target, such as another spelling of the same place. Its directories stay
   * movable only where that target still names one that can be.
   */
  public FilesystemRule withTarget(RulePath other) {
    RulePath required = Preconditions.nonNull(other, "other");
    boolean movable = patternDirectories == PatternDirectories.MOVABLE
        && whyItsDirectoriesStay(required, accessKinds, decision)
        .isEmpty();
    return new FilesystemRule(required, accessKinds, decision, reason, movable ? PatternDirectories.MOVABLE : PatternDirectories.HELD);
  }

  /**
   * An {@code ALLOW_EXCEPTION} rule for the given access kinds - an allow that out-ranks the denies
   * it overlaps. The target names one exact path, without a wildcard or a trailing {@code "/"}.
   *
   * <p>This session cannot rename, remove, replace or create a directory above that path, even under
   * a write grant. A missing one in the caller's content is created outside the session. On Linux
   * those in a filesystem the launch creates already exist.
   *
   * <p>An exception never reaches a directory, on either platform, because a directory's read
   * discloses the paths inside it. {@link AccessKind#EXTERNAL_DIRECTORY} is the exception to that,
   * since addressing a directory is not listing it.
   */
  public static FilesystemRule exception(RulePath target, String reason, AccessKind... kinds) {
    return new FilesystemRule(target, namedKinds(kinds), Decision.ALLOW_EXCEPTION, reason);
  }

  private static Set<AccessKind> namedKinds(AccessKind... kinds) {
    EnumSet<AccessKind> named = EnumSet.noneOf(AccessKind.class);
    named.addAll(Arrays.asList(Preconditions.nonNull(kinds, "kinds")));
    return named;
  }

  /** An {@code ALLOW} rule for both {@link AccessKind#READ} and {@link AccessKind#WRITE}. */
  public static FilesystemRule allowReadWrite(RulePath target, String reason) {
    return allow(target, reason, AccessKind.READ, AccessKind.WRITE);
  }

  /** A {@code DENY} rule for {@link AccessKind#READ} only. */
  public static FilesystemRule denyRead(RulePath target, String reason) {
    return deny(target, reason, AccessKind.READ);
  }
}
