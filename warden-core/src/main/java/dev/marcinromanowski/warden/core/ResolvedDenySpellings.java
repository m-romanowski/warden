package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.GlobLiteral;
import dev.marcinromanowski.warden.api.GlobToken;
import dev.marcinromanowski.warden.api.GlobWildcard;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedReason;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

final class ResolvedDenySpellings {

  private static final int SYMBOLIC_LINK_HOPS = 40;
  private static final Path DATA_VOLUME = Path.of("/System/Volumes/Data");
  private static final Path ROOT = Path.of("/");
  private static final int SEPARATOR = '/';
  private static final String PARENT = "..";
  private static final String SELF = ".";

  private ResolvedDenySpellings() {
  }

  static SpellingExpansion withEverySpellingThisMachinePresents(List<FilesystemRule> rules) {
    return expanded(rules, Set.of(), false);
  }

  static SpellingExpansion withEverySpellingTheKernelMayPresent(
      List<FilesystemRule> rules,
      Set<Path> namesTheNamespaceKeeps
  ) {
    return expanded(rules, namesTheNamespaceKeeps, true);
  }

  private static SpellingExpansion expanded(
      List<FilesystemRule> rules,
      Set<Path> namesTheNamespaceKeeps,
      boolean theLaunchHasItsOwnNamespace
  ) {
    Map<FilesystemRule, FilesystemRule> derived = new LinkedHashMap<>();
    Map<RulePath, FilesystemRule> otherSpellingsOfExceptions = new LinkedHashMap<>();
    Set<List<Object>> alreadyMediated = new HashSet<>();
    for (FilesystemRule rule : rules) {
      alreadyMediated.add(effectOf(rule));
    }
    for (FilesystemRule rule : rules) {
      try {
        if (rule.decision() == Decision.ALLOW_EXCEPTION) {
          requireTheExceptionIsSpelledCanonically(rule, namesTheNamespaceKeeps, theLaunchHasItsOwnNamespace);
          canonicalForms(rule, namesTheNamespaceKeeps)
              .forEach(form -> otherSpellingsOfExceptions.putIfAbsent(form, rule));
          continue;
        }
        if (!mediatesAsDeny(rule)) {
          continue;
        }
        for (RulePath form : canonicalForms(rule, namesTheNamespaceKeeps)) {
          FilesystemRule overTheForm = rule.withTarget(form);
          if (alreadyMediated.add(effectOf(overTheForm))) {
            derived.put(overTheForm, rule);
          }
        }
      } catch (UnresolvableTarget undecidable) {
        throw refusingWhatCannotBeResolved(rule, undecidable);
      } catch (SandboxRuleRejectedException refused) {
        String written = rule.target()
            .pattern();
        throw written.equals(refused.targetPattern()) ? refused : SpellingExpansion.refusedUnder(written, refused);
      }
    }
    return new SpellingExpansion(List.copyOf(rules), Collections.unmodifiableMap(derived),
        Collections.unmodifiableMap(otherSpellingsOfExceptions));
  }

  private static void requireTheExceptionIsSpelledCanonically(
      FilesystemRule rule,
      Set<Path> kept,
      boolean theLaunchHasItsOwnNamespace
  ) {
    RulePath target = rule.target();
    if (!target.namesOneExactPath()) {
      return;
    }
    Path spelled = target.onlyPathNamed();
    Path resolved = asTheKernelNamesIt(spelled, kept);
    if (resolved.equals(spelled)) {
      return;
    }
    String pattern = target.pattern();
    String refusal = "A supplied " + rule.decision() + " rule names " + spelled + ", which this"
        + " machine resolves elsewhere. An exception out-ranks every deny, so warden will not derive"
        + " one from a symbolic link, whose target the confined process may be able to choose. "
        + whatToWriteInstead(resolved, kept, theLaunchHasItsOwnNamespace) + " Offending rule: pattern="
        + pattern + ", reason="
        + rule.reason();
    throw new SandboxRuleRejectedException(refusal, pattern, SandboxRuleRejectedReason.PATH_RESOLVES_ELSEWHERE);
  }

  private static String whatToWriteInstead(Path resolved, Set<Path> kept, boolean theLaunchHasItsOwnNamespace) {
    if (!theLaunchHasItsOwnNamespace) {
      return "This machine calls it " + resolved + ". Look from outside the sandbox where the link"
          + " leads and who made it, and write that path only if it is the one you meant.";
    }
    if (BwrapArgvGenerator.pathsTheKernelFills()
        .stream()
        .anyMatch(resolved::startsWith)) {
      return "It resolves through a name the kernel presents per-process, so this machine's answer"
          + " is not the sandbox's and is left out of this message rather than prescribed: in there"
          + " bwrap's init is pid 1 and the confined process is pid 2, while \"self\" names"
          + " whichever process reads it - measured, a carve-out on pid 2 was live for the payload's"
          + " own shell and left a child of it refused. Name the pid you mean.";
    }
    if (!BwrapArgvGenerator.bindsTheCallersContentAt(resolved, kept)) {
      String anchors = BwrapArgvGenerator.anchorsItOffers(kept);
      return "This machine calls it " + resolved + ", which this launch binds nothing over either,"
          + " so no spelling of this rule reaches a file of yours. Name a path under one of the"
          + " names it does bind: " + anchors + ".";
    }
    return "This machine calls it " + resolved + ". Look from outside the sandbox where the link"
        + " leads and who made it, and write that path only if it is the one you meant.";
  }

  private static boolean mediatesAsDeny(FilesystemRule rule) {
    return rule.decision()
        .foldsIntoDeny();
  }

  private static List<Object> effectOf(FilesystemRule rule) {
    return List.of(rule.decision(), rule.accessKinds(), rule.target(), rule.patternDirectories());
  }

  private static List<RulePath> canonicalForms(FilesystemRule rule, Set<Path> namesTheNamespaceKeeps) {
    RulePath target = rule.target();
    Set<RulePath> forms = new LinkedHashSet<>();
    Set<Path> kept = Set.of();
    if (target.namesOneExactPath()) {
      Path spelled = target.onlyPathNamed();
      Path resolved = refusingTheWholeFilesystem(rule, asTheKernelNamesIt(spelled, kept));
      Optional<Path> leafUnderItsResolvedParent = theLeafUnderItsResolvedParent(spelled, kept);
      forms.add(RulePath.literal(resolved));
      leafUnderItsResolvedParent.ifPresent(form -> forms.add(RulePath.literal(form)));
      for (Path denoted : everyNameAlreadyDenoted(spelled, resolved, leafUnderItsResolvedParent)) {
        theSpellingsTheNamespacePresents(denoted, namesTheNamespaceKeeps)
            .forEach(form -> forms.add(RulePath.literal(form)));
      }
    } else {
      Optional<RulePath> resolvedPrefix = literalDirectoryPrefixResolved(rule, target, kept);
      resolvedPrefix.ifPresent(forms::add);
      forms.addAll(literalDirectoryPrefixesPresented(target, resolvedPrefix, namesTheNamespaceKeeps));
    }
    forms.remove(target);
    return List.copyOf(forms);
  }

  private static Set<Path> theSpellingsTheNamespacePresents(Path denoted, Set<Path> kept) {
    Set<Path> presented = new LinkedHashSet<>();
    Set<Path> withNothingBehindThem = BwrapArgvGenerator.pathsNothingBindsContentOver();
    for (Path member : theMembersInOrder(kept)) {
      if (withNothingBehindThem.contains(member)) {
        continue;
      }
      Path memberResolved = resolvedQuietly(member);
      if (memberResolved == null || memberResolved.equals(member)
          || !denoted.startsWith(memberResolved)) {
        continue;
      }
      presented.add(member.resolve(memberResolved.relativize(denoted)));
    }
    return presented;
  }

  private static Set<Path> everyNameAlreadyDenoted(
      Path spelled,
      Path resolved,
      Optional<Path> leafUnderItsResolvedParent
  ) {
    Set<Path> denoted = new LinkedHashSet<>();
    denoted.add(spelled);
    denoted.add(resolved);
    leafUnderItsResolvedParent.ifPresent(denoted::add);
    return denoted;
  }

  private static Set<RulePath> literalDirectoryPrefixesPresented(
      RulePath target,
      Optional<RulePath> resolvedPrefix,
      Set<Path> kept
  ) {
    List<GlobToken> tokens = target.tokens();
    int separator = lastSeparatorOfTheLiteralPrefix(tokens);
    if (separator <= 0) {
      return Set.of();
    }
    List<GlobToken> tail = tokens.subList(separator, tokens.size());
    Set<Path> denoted = new LinkedHashSet<>();
    denoted.add(Path.of(literalText(tokens.subList(0, separator))));
    resolvedPrefix.flatMap(ResolvedDenySpellings::theLiteralPrefixOf)
        .ifPresent(denoted::add);
    Set<RulePath> presented = new LinkedHashSet<>();
    for (Path prefix : denoted) {
      for (Path spelling : theSpellingsTheNamespacePresents(prefix, kept)) {
        presented.addAll(theClausesCovering(spelling, tail));
      }
      for (RegionMember member : theKeptNamesThisRegionContains(prefix, kept)) {
        presented.addAll(theClausesBeneathThatMember(member, tail));
      }
    }
    return presented;
  }

  private static Set<RulePath> theClausesCovering(Path spelling, List<GlobToken> tail) {
    StringBuilder pattern = new StringBuilder(RulePath.quote(spelling.toString()));
    tail.forEach(token -> pattern.append(rendered(token)));
    return Set.of(RulePath.glob(pattern.toString()));
  }

  private static Set<RulePath> theClausesBeneathThatMember(
      RegionMember member,
      List<GlobToken> tail
  ) {
    List<Path> slack = new ArrayList<>();
    member.slack()
        .forEach(slack::add);
    Set<List<GlobToken>> residuals = new LinkedHashSet<>();
    everyResidual(tail, slack, 0, residuals);
    Set<RulePath> clauses = new LinkedHashSet<>();
    for (List<GlobToken> residual : residuals) {
      if (residual.isEmpty()) {
        clauses.add(RulePath.literal(member.presentedAs()));
        continue;
      }
      clauses.addAll(theClausesCovering(member.presentedAs(), residual));
    }
    return clauses;
  }

  private static void everyResidual(
      List<GlobToken> tail,
      List<Path> slack,
      int spent,
      Set<List<GlobToken>> residuals
  ) {
    if (spent == slack.size()) {
      residuals.add(tail);
      return;
    }
    if (tail.isEmpty()) {
      return;
    }
    int end = theEndOfTheFirstSegment(tail);
    List<GlobToken> segment = tail.subList(1, end);
    List<GlobToken> beyond = tail.subList(end, tail.size());
    boolean spansSeparators = segment.contains(GlobWildcard.ANY_PATH);
    theContinuationBelowTheMember(segment, beyond, slack, spent)
        .ifPresent(residuals::add);
    for (int count = 1; spent + count <= slack.size(); count++) {
      if (theSegmentNames(segment, theComponents(slack, spent, spent + count))) {
        everyResidual(beyond, slack, spent + count, residuals);
      }
      if (!spansSeparators) {
        return;
      }
    }
  }

  private static Optional<List<GlobToken>> theContinuationBelowTheMember(
      List<GlobToken> segment,
      List<GlobToken> beyond,
      List<Path> slack,
      int spent
  ) {
    Path remaining = theComponents(slack, spent, slack.size());
    for (int straddle = segment.size() - 1; straddle >= 0; straddle--) {
      if (segment.get(straddle) != GlobWildcard.ANY_PATH
          || !theSegmentNames(segment.subList(0, straddle + 1), remaining)) {
        continue;
      }
      List<GlobToken> continued = new ArrayList<>();
      continued.add(new GlobLiteral(SEPARATOR));
      continued.addAll(segment.subList(straddle, segment.size()));
      continued.addAll(beyond);
      return Optional.of(List.copyOf(continued));
    }
    return Optional.empty();
  }

  private static List<Path> theMembersInOrder(Set<Path> kept) {
    return kept.stream()
        .sorted()
        .toList();
  }

  private static Path theComponents(List<Path> slack, int from, int to) {
    Path joined = slack.get(from);
    for (int index = from + 1; index < to; index++) {
      joined = joined.resolve(slack.get(index));
    }
    return joined;
  }

  private static boolean theSegmentNames(List<GlobToken> segment, Path component) {
    StringBuilder pattern = new StringBuilder();
    segment.forEach(token -> pattern.append(rendered(token)));
    return PatternCoverage.covers(
        RulePath.glob(ROOT + pattern.toString()),
        ROOT.resolve(component)
    );
  }

  private static int theEndOfTheFirstSegment(List<GlobToken> tail) {
    for (int index = 1; index < tail.size(); index++) {
      if (tail.get(index) instanceof GlobLiteral(int codePoint) && codePoint == SEPARATOR) {
        return index;
      }
    }
    return tail.size();
  }

  private static Set<RegionMember> theKeptNamesThisRegionContains(
      Path deniedPrefix,
      Set<Path> kept
  ) {
    Set<RegionMember> presented = new LinkedHashSet<>();
    Set<Path> withNothingBehindThem = BwrapArgvGenerator.pathsNothingBindsContentOver();
    for (Path member : theMembersInOrder(kept)) {
      if (withNothingBehindThem.contains(member)) {
        continue;
      }
      Path memberResolved = resolvedQuietly(member);
      if (memberResolved == null || memberResolved.equals(member)
          || memberResolved.equals(deniedPrefix) || !memberResolved.startsWith(deniedPrefix)) {
        continue;
      }
      presented.add(new RegionMember(member, deniedPrefix.relativize(memberResolved)));
    }
    return presented;
  }

  private static Optional<Path> theLiteralPrefixOf(RulePath form) {
    List<GlobToken> tokens = form.tokens();
    int separator = lastSeparatorOfTheLiteralPrefix(tokens);
    if (separator <= 0) {
      return Optional.empty();
    }
    return Optional.of(Path.of(literalText(tokens.subList(0, separator))));
  }

  private static Path resolvedQuietly(Path member) {
    try {
      return asTheKernelNamesIt(member, Set.of());
    } catch (UnresolvableTarget undecidable) {
      return null;
    }
  }

  private static Optional<Path> theLeafUnderItsResolvedParent(Path spelled, Set<Path> kept) {
    Path parent = spelled.getParent();
    Path leaf = spelled.getFileName();
    if (parent == null || leaf == null) {
      return Optional.empty();
    }
    return Optional.of(asTheKernelNamesIt(parent, kept)
        .resolve(leaf));
  }

  private static Optional<RulePath> literalDirectoryPrefixResolved(
      FilesystemRule rule,
      RulePath target,
      Set<Path> kept
  ) {
    List<GlobToken> tokens = target.tokens();
    int separator = lastSeparatorOfTheLiteralPrefix(tokens);
    if (separator <= 0) {
      return Optional.empty();
    }
    Path spelled = Path.of(literalText(tokens.subList(0, separator)));
    Path resolved = refusingTheWholeFilesystem(rule, asTheKernelNamesIt(spelled, kept));
    if (resolved.equals(spelled)) {
      return Optional.empty();
    }
    StringBuilder pattern = new StringBuilder(RulePath.quote(resolved.toString()));
    tokens.subList(separator, tokens.size())
        .forEach(token -> pattern.append(rendered(token)));
    return Optional.of(RulePath.glob(pattern.toString()));
  }

  private static Path refusingTheWholeFilesystem(
      FilesystemRule rule,
      Path resolved
  ) {
    if (!resolved.equals(ROOT)) {
      return resolved;
    }
    String pattern = rule.target()
        .pattern();
    String refusal = "A supplied " + rule.decision() + " rule names a path this machine resolves"
        + " to the filesystem root, so it would mediate every path on it and nothing would run."
        + " Some component of it is a symbolic link climbing to \"/\" - and if that component"
        + " sits inside the sandbox root, the confined process is who wrote it, so the rule may be"
        + " sound and the workspace tampered with. Offending rule: pattern="
        + pattern + ", reason=" + rule.reason();
    throw new SandboxRuleRejectedException(refusal, pattern, SandboxRuleRejectedReason.PATH_UNRESOLVABLE);
  }

  private static SandboxRuleRejectedException refusingWhatCannotBeResolved(
      FilesystemRule rule,
      UnresolvableTarget undecidable
  ) {
    String pattern = rule.target()
        .pattern();
    String refusal = "A supplied " + rule.decision() + " rule names a path whose component "
        + undecidable.component() + " this machine will not resolve: " + undecidable.getCause()
        + ". Both kernels match the one name they resolve a path to, so warden cannot tell which"
        + " name this rule has to carry, and emitting the spelling alone would leave the rule"
        + " mediating nothing - measured, the confined process read the denied bytes under the"
        + " name that was missing. A component inside the sandbox root is the confined process's"
        + " own to write, so check whether the workspace was tampered with before changing the"
        + " rule. Offending rule: pattern=" + pattern + ", reason="
        + rule.reason();
    return new SandboxRuleRejectedException(refusal, pattern, SandboxRuleRejectedReason.PATH_UNRESOLVABLE);
  }

  static Path asTheKernelNamesIt(Path path) {
    return asTheKernelNamesIt(path, Set.of());
  }

  static Path asTheKernelNamesIt(Path path, Set<Path> kept) {
    return resolvedWithin(path, kept, new int[] {SYMBOLIC_LINK_HOPS});
  }

  private static Path resolvedWithin(Path path, Set<Path> kept, int[] hops) {
    Path stripped = withoutTheDataVolumePrefix(path);
    Path resolved = stripped.getRoot();
    if (resolved == null) {
      return path;
    }
    for (Path name : stripped) {
      String segment = name.toString();
      if (SELF.equals(segment)) {
        continue;
      }
      if (PARENT.equals(segment)) {
        Path parent = resolved.getParent();
        resolved = parent == null ? resolved : parent;
        continue;
      }
      resolved = resolved.resolve(segment);
      if (!theNamespacePresentsThisAsItself(resolved, kept)) {
        resolved = followLink(resolved, kept, hops);
      }
    }
    return resolved;
  }

  private static boolean theNamespacePresentsThisAsItself(Path component, Set<Path> kept) {
    if (kept.contains(component)) {
      return true;
    }
    boolean insideOneTheHostShapes = kept.stream()
        .filter(member -> !BwrapArgvGenerator.pathsNothingBindsContentOver()
            .contains(member))
        .anyMatch(member -> component.startsWith(member) && !component.equals(member));
    if (insideOneTheHostShapes) {
      return false;
    }
    return kept.stream()
        .anyMatch(member -> member.startsWith(component) && !member.equals(component));
  }

  private static Path followLink(Path component, Set<Path> kept, int[] hops) {
    Path resolved = component;
    while (isSymbolicLink(resolved)) {
      if (hops[0] == 0) {
        throw new UnresolvableTarget(resolved, new IOException("more than " + SYMBOLIC_LINK_HOPS
            + " symbolic links to follow, which is past what this kernel will traverse"));
      }
      hops[0]--;
      Path target = readLink(resolved);
      Path parent = resolved.getParent();
      Path named = target.isAbsolute() || parent == null
          ? target
          : parent.resolve(target);
      resolved = resolvedWithin(named, kept, hops);
    }
    return resolved;
  }

  private static Path withoutTheDataVolumePrefix(Path path) {
    if (!path.startsWith(DATA_VOLUME) || !Files.isDirectory(DATA_VOLUME)) {
      return path;
    }
    return ROOT.resolve(DATA_VOLUME.relativize(path));
  }

  private static boolean isSymbolicLink(Path path) {
    try {
      return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS)
          .isSymbolicLink();
    } catch (NoSuchFileException absent) {
      return false;
    } catch (IOException undecidable) {
      throw new UnresolvableTarget(path, undecidable);
    }
  }

  private static Path readLink(Path link) {
    try {
      return Files.readSymbolicLink(link);
    } catch (IOException undecidable) {
      throw new UnresolvableTarget(link, undecidable);
    }
  }

  private static int lastSeparatorOfTheLiteralPrefix(List<GlobToken> tokens) {
    int separator = -1;
    for (int index = 0; index < tokens.size(); index++) {
      if (!(tokens.get(index) instanceof GlobLiteral(int codePoint))) {
        break;
      }
      if (codePoint == SEPARATOR) {
        separator = index;
      }
    }
    return separator;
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

  private static String rendered(GlobToken token) {
    return switch (token) {
      case GlobLiteral(int codePoint) -> RulePath.quote(Character.toString(codePoint));
      case GlobWildcard.ANY_PATH -> "**";
      case GlobWildcard.ANY_SEGMENT -> "*";
      case GlobWildcard.SINGLE_CHARACTER -> "?";
    };
  }

}