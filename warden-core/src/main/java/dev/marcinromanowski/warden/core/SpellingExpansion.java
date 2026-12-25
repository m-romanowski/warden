package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedReason;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

record SpellingExpansion(
    List<FilesystemRule> asTheCallerWrote,
    Map<FilesystemRule, FilesystemRule> derivedToTheCallersRule,
    Map<RulePath, FilesystemRule> otherSpellingsOfExceptions
) {

  List<FilesystemRule> all() {
    List<FilesystemRule> everySpelling = new ArrayList<>(asTheCallerWrote);
    everySpelling.addAll(derivedToTheCallersRule.keySet());
    return List.copyOf(everySpelling);
  }

  <T> T generated(Function<SpellingExpansion, T> generator) {
    if (derivedToTheCallersRule.isEmpty()) {
      return generator.apply(this);
    }
    generator.apply(new SpellingExpansion(asTheCallerWrote, Map.of(), otherSpellingsOfExceptions));
    try {
      return generator.apply(this);
    } catch (SandboxRuleRejectedException onlyDerivedSpellingsCauseIt) {
      throw refusedUnder(patternTheCallerWroteFor(onlyDerivedSpellingsCauseIt.targetPattern()), onlyDerivedSpellingsCauseIt);
    }
  }

  static SandboxRuleRejectedException refusedUnder(String patternOfTheCaller, SandboxRuleRejectedException refusedSpelling) {
    String refusal = "A supplied rule names a path this machine resolves to a name no rule can carry. A component of it is a"
        + " symbolic link, and if that component sits inside the sandbox root, the confined process is who wrote it, so look at"
        + " the path before changing the rule. Offending rule: pattern=" + patternOfTheCaller + ". The name it resolves to: "
        + refusedSpelling.getMessage();
    SandboxRuleRejectedException named = new SandboxRuleRejectedException(refusal, patternOfTheCaller,
        SandboxRuleRejectedReason.PATH_UNRESOLVABLE);
    named.initCause(refusedSpelling);
    return named;
  }

  private String patternTheCallerWroteFor(String refusedPattern) {
    return derivedToTheCallersRule.entrySet()
        .stream()
        .filter(entry -> entry.getKey()
            .target()
            .pattern()
            .equals(refusedPattern))
        .map(entry -> entry.getValue()
            .target()
            .pattern())
        .findFirst()
        .orElse(refusedPattern);
  }
}
