package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.function.Predicate;
import java.util.stream.Stream;

record AppArmorHalfLines(List<String> grants, List<String> denies) {

  private static final String PROFILE = "stored-text";
  private static final String BASE = "@BASE@";

  static AppArmorHalfLines ofTheSingleProfileStoredIn(String resource) throws IOException {
    String text;
    try (InputStream stored = AppArmorHalfLines.class.getResourceAsStream(resource)) {
      text = new String(stored.readAllBytes(), StandardCharsets.UTF_8);
    }
    List<String> clauses = text.lines()
        .filter(line -> line.startsWith("  "))
        .toList();
    Predicate<String> comesFromRule = line -> line.contains(", # ");
    Predicate<String> refuses = comesFromRule.and(line -> line.startsWith("  deny ") || line.startsWith("  priority=2 deny "));
    Predicate<String> carvesAnException = line -> line.startsWith("  priority=1 allow ");
    return new AppArmorHalfLines(clauses.stream()
        .filter(refuses.negate())
        .toList(), clauses.stream()
        .filter(refuses.or(carvesAnException))
        .toList());
  }

  static AppArmorHalfLines rendered(List<FilesystemRule> rules, Path base) {
    PolicyHalves policy = AppArmorProfileGenerator.sessionPolicy(PROFILE, ResolvedDenySpellings.withEverySpellingTheKernelMayPresent(rules,
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()), Optional.empty(), Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver());
    return new AppArmorHalfLines(withoutTheDirectoriesAbove(base, policy.grants()), withoutTheDirectoriesAbove(base, policy.denies()));
  }

  private static List<String> withoutTheDirectoriesAbove(Path base, String half) {
    List<String> above = Stream.iterate(base.getParent(), directory -> directory.getParent() != null, Path::getParent)
        .map(AppArmorHalfLines::spelled)
        .flatMap(directory -> Stream.of("deny " + directory + "/ w,", "deny " + directory + " w,"))
        .toList();
    return half.lines()
        .filter(line -> above.stream()
            .noneMatch(line::contains))
        .map(line -> line.replace(spelled(base), BASE))
        .toList();
  }

  private static String spelled(Path directory) {
    return AppArmorGlobTranslator.toAppArmorPattern(RulePath.literal(directory));
  }
}
