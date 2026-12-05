package dev.marcinromanowski.warden.api;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * What a {@link FilesystemRule} is matched against - a {@code java.nio.file} glob, or one exact
 * path. Which of the two a caller means is asked here because only the caller knows, and
 * {@code /home/me/My*Project/**} is a rule over four hundred directories or over one depending on
 * the answer. {@code **} spans separators, {@code *} spans a segment, {@code ?} is one character,
 * {@code \\} escapes what follows, and every other glob construct is refused rather than
 * translated.
 */
public final class RulePath {

  private static final String GLOB_METACHARACTERS = "\\*?[]{}";
  private static final String RECURSIVE_SUFFIX = "/**";
  private static final char SEPARATOR = '/';
  private static final char ESCAPE = '\\';

  private final List<GlobToken> tokens;
  private final String pattern;

  private RulePath(List<GlobToken> tokens, String pattern) {
    this.tokens = tokens;
    this.pattern = pattern;
  }

  private static RulePath derived(List<GlobToken> tokens) {
    return new RulePath(tokens, render(tokens));
  }

  /** A glob pattern, in the language this class documents. */
  public static RulePath glob(String pattern) {
    String written = Preconditions.nonBlank(pattern, "pattern");
    return new RulePath(GlobPattern.parse(written), written);
  }

  /** One exact path - every character of it literal, including {@code "*"} and {@code "?"}. */
  public static RulePath literal(String path) {
    return glob(quote(Preconditions.nonBlank(path, "path")));
  }

  /** One exact path - every character of it literal, including {@code "*"} and {@code "?"}. */
  public static RulePath literal(Path path) {
    Path required = Preconditions.nonNull(path, "path");
    return literal(required.toString());
  }

  /**
   * Everything under one exact directory. An allow carrying {@code READ} also reads the directory
   * itself, because listing it names only what the tree covers, and on macOS every allow over the
   * tree but a {@code LOCK}-only one also gives the directory's metadata. Writing, running or locking
   * the directory itself is a rule of its own - see {@link #literal}.
   */
  public static RulePath tree(String directory) {
    return glob(quote(Preconditions.nonBlank(directory, "directory")) + RECURSIVE_SUFFIX);
  }

  /** Everything under one exact directory. */
  public static RulePath tree(Path directory) {
    Path required = Preconditions.nonNull(directory, "directory");
    return tree(required.toString());
  }

  /**
   * The glob spelling of a literal fragment, for a caller composing a pattern partly of its own
   * wildcards - {@code quote(root) + "/secrets/**"}. A blacklist is anchored on the filename and
   * nothing above it: write {@code "**&#47;.env"}, not {@code quote(root) + "/**&#47;.env"}, which
   * is refused as a {@code DENY}.
   */
  public static String quote(String literalFragment) {
    String required = Preconditions.nonNull(literalFragment, "literalFragment");
    StringBuilder quoted = new StringBuilder(required.length());
    required.codePoints()
        .forEach(codePoint -> appendQuoted(quoted, codePoint));
    return quoted.toString();
  }

  private static void appendQuoted(StringBuilder quoted, int codePoint) {
    if (GLOB_METACHARACTERS.indexOf(codePoint) >= 0) {
      quoted.append(ESCAPE);
    }
    quoted.appendCodePoint(codePoint);
  }

  /**
   * The pattern, in glob syntax, escapes included - the spelling the caller passed to {@link #glob}
   * rather than a re-rendering of it, so a refusal quotes a string that can be found in the
   * caller's own source. A derived path has no caller spelling and renders from its tokens.
   */
  public String pattern() {
    return pattern;
  }

  /** This pattern as the tokens it parsed into, in order. */
  public List<GlobToken> tokens() {
    return tokens;
  }

  /** Whether every token is a literal, so this pattern names exactly one path and no other. */
  public boolean namesOneExactPath() {
    return tokens.stream()
        .allMatch(token -> token instanceof GlobLiteral);
  }

  /**
   * The one path {@link #namesOneExactPath} promises, escapes resolved back to characters, doubled
   * separators collapsed and a trailing separator dropped.
   */
  public Path onlyPathNamed() {
    if (!namesOneExactPath()) {
      throw new IllegalStateException(pattern + " carries a wildcard, so it names more than a path");
    }
    return Path.of(literalText(tokens));
  }

  /**
   * The longest prefix of this pattern that names itself, stopping at the first wildcard, with
   * escapes resolved back to characters. {@code /home/*}{@code /.ssh/**} yields {@code /home}, and a
   * pattern beginning with a wildcard yields the filesystem root. Useful for asking whether a rule
   * reaches into a region some other clause already covers, which a pattern alone cannot answer.
   */
  public Path pathPrefixSpelledLiterally() {
    List<GlobToken> literals = new ArrayList<>();
    for (GlobToken token : tokens) {
      if (!(token instanceof GlobLiteral)) {
        break;
      }
      literals.add(token);
    }
    String text = literalText(literals);
    if (literals.size() == tokens.size()) {
      return Path.of(text);
    }
    int lastSeparator = text.lastIndexOf(SEPARATOR);
    if (lastSeparator <= 0) {
      return Path.of(String.valueOf(SEPARATOR));
    }
    return Path.of(text.substring(0, lastSeparator));
  }

  private static String literalText(List<GlobToken> literals) {
    StringBuilder text = new StringBuilder(literals.size());
    for (GlobToken token : literals) {
      if (token instanceof GlobLiteral(int codePoint)) {
        text.appendCodePoint(codePoint);
      }
    }
    return text.toString();
  }

  /**
   * The directory whose contents a {@code "<directory>/**"} pattern names, or empty where the
   * pattern names no directory's contents and where that directory would be the filesystem root.
   * Both generators take it from here, so one rule list cannot mean two policies.
   */
  public Optional<RulePath> subtreeContainer() {
    int size = tokens.size();
    if (size < 2 || tokens.get(size - 1) != GlobWildcard.ANY_PATH || !isSeparator(tokens.get(size - 2))) {
      return Optional.empty();
    }
    List<GlobToken> container = List.copyOf(tokens.subList(0, size - 2));
    return namesSomething(container) ? Optional.of(derived(container)) : Optional.empty();
  }

  /**
   * The shallower readings of a leading {@code "**"} that the pattern itself misses, since the
   * separator it spells is a literal one: {@code "**&#47;.env"} is depth one or more and
   * {@code ".env"} is the reading it misses. Every leading {@code "**&#47;"} is stripped in turn.
   */
  public List<RulePath> zeroSegmentForms() {
    List<GlobToken> root = tokens.isEmpty() || !isSeparator(tokens.getFirst())
        ? List.of()
        : List.of(tokens.getFirst());
    List<GlobToken> remaining = tokens.subList(root.size(), tokens.size());
    List<RulePath> forms = new ArrayList<>();
    while (remaining.size() >= 2 && remaining.get(0) == GlobWildcard.ANY_PATH && isSeparator(remaining.get(1))) {
      remaining = remaining.subList(2, remaining.size());
      if (namesSomething(remaining)) {
        List<GlobToken> form = new ArrayList<>(root);
        form.addAll(remaining);
        forms.add(derived(List.copyOf(form)));
      }
    }
    return List.copyOf(forms);
  }

  /**
   * The directories above this path whose names this pattern pins - the ones a rename or a copy of
   * would carry this path out of the pattern's reach, for the written pattern and for each
   * shallower reading in {@link #zeroSegmentForms}. Neither the filesystem root nor the segment the
   * pattern ends on is returned.
   */
  public List<RulePath> pinnedAncestorDirectories() {
    Map<String, RulePath> ancestors = new LinkedHashMap<>();
    ownPinnedAncestorDirectories(false)
        .forEach(ancestor -> ancestors.putIfAbsent(ancestor.pattern(), ancestor));
    for (RulePath reading : zeroSegmentForms()) {
      reading.ownPinnedAncestorDirectories(true)
          .forEach(ancestor -> ancestors.putIfAbsent(ancestor.pattern(), ancestor));
    }
    return List.copyOf(ancestors.values());
  }

  private List<RulePath> ownPinnedAncestorDirectories(boolean depthAlreadyAbsorbed) {
    List<List<GlobToken>> segments = segmentsOf(tokens);
    List<RulePath> ancestors = new ArrayList<>();
    List<GlobToken> prefix = new ArrayList<>();
    for (int index = 0; index < segments.size() - 1; index++) {
      List<GlobToken> segment = segments.get(index);
      if (!prefix.isEmpty() || index > 0) {
        prefix.add(new GlobLiteral(SEPARATOR));
      }
      boolean deeperStaysCovered = depthAlreadyAbsorbed || everyNameFloatsBehindRecursiveGlob(segments);
      boolean shallowerStaysCovered = depthAlreadyAbsorbed
          || !namesSomething(prefix)
          || someSegmentBeforeSpansEveryDepth(segments, index);
      boolean coveredAtEveryDepth = namesAnyDirectory(segment)
          && everySegmentBeforeSpansEveryDepth(segments, index)
          && deeperStaysCovered
          && shallowerStaysCovered;
      prefix.addAll(segment);
      if (namesSomething(prefix) && !coveredAtEveryDepth) {
        ancestors.add(derived(List.copyOf(prefix)));
      }
    }
    return List.copyOf(ancestors);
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
    return segments;
  }

  private static boolean namesAnyDirectory(List<GlobToken> segment) {
    return spansEveryDepth(segment) || namesAnyNameAtOneDepth(segment);
  }

  private static boolean spansEveryDepth(List<GlobToken> segment) {
    return segment.size() == 1 && segment.getFirst() == GlobWildcard.ANY_PATH;
  }

  private static boolean namesAnyNameAtOneDepth(List<GlobToken> segment) {
    long demandedCharacters = segment.stream()
        .filter(token -> token == GlobWildcard.SINGLE_CHARACTER)
        .count();
    return demandedCharacters <= 1
        && segment.stream()
            .anyMatch(token -> token == GlobWildcard.ANY_SEGMENT)
        && segment.stream()
            .allMatch(RulePath::namesOneCharacterOrMore);
  }

  private static boolean namesOneCharacterOrMore(GlobToken token) {
    return token == GlobWildcard.ANY_SEGMENT || token == GlobWildcard.SINGLE_CHARACTER;
  }

  private static boolean everyNameFloatsBehindRecursiveGlob(List<List<GlobToken>> segments) {
    boolean recursiveGlobSeen = false;
    for (List<GlobToken> segment : segments) {
      if (spansEveryDepth(segment)) {
        recursiveGlobSeen = true;
        continue;
      }
      if (!recursiveGlobSeen && namesSomething(segment) && !namesAnyDirectory(segment)) {
        return false;
      }
    }
    return recursiveGlobSeen;
  }

  private static boolean everySegmentBeforeSpansEveryDepth(List<List<GlobToken>> segments, int index) {
    return segments.subList(0, index)
        .stream()
        .allMatch(segment -> segment.isEmpty() || spansEveryDepth(segment));
  }

  private static boolean someSegmentBeforeSpansEveryDepth(List<List<GlobToken>> segments, int index) {
    return segments.subList(0, index)
        .stream()
        .anyMatch(RulePath::spansEveryDepth);
  }

  private static boolean isSeparator(GlobToken token) {
    return token instanceof GlobLiteral literal && literal.codePoint() == SEPARATOR;
  }

  private static boolean namesSomething(List<GlobToken> candidate) {
    return candidate.stream()
        .anyMatch(token -> !isSeparator(token));
  }

  private static String render(List<GlobToken> tokens) {
    StringBuilder rendered = new StringBuilder();
    for (GlobToken token : tokens) {
      switch (token) {
        case GlobLiteral literal -> appendQuoted(rendered, literal.codePoint());
        case GlobWildcard.ANY_PATH -> rendered.append("**");
        case GlobWildcard.ANY_SEGMENT -> rendered.append('*');
        case GlobWildcard.SINGLE_CHARACTER -> rendered.append('?');
      }
    }
    return rendered.toString();
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof RulePath rulePath && tokens.equals(rulePath.tokens);
  }

  @Override
  public int hashCode() {
    return Objects.hashCode(tokens);
  }

  @Override
  public String toString() {
    return pattern;
  }
}
