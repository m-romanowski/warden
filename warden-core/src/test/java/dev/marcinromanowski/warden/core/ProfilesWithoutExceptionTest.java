package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ProfilesWithoutExceptionTest {

  private static final String BASE = "@BASE@";

  @ParameterizedTest
  @ValueSource(strings = {"exact-paths", "patterns", "trees", "links", "every-kind"})
  void ruleSetWithoutAnyExceptionKeepsItsStoredTextOnBothPlatforms(String ruleSet, @TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    List<FilesystemRule> rules = rules(ruleSet, base);

    assertThat(AppArmorProfileGenerator.generate("stored-text", rules))
        .doesNotContain("priority=");
    assertThat(appArmor(rules, base))
        .isEqualTo(stored(ruleSet + ".apparmor"));
    assertThat(seatbelt(rules, base))
        .isEqualTo(stored(ruleSet + ".sb"));
  }

  static List<FilesystemRule> rules(String ruleSet, Path base) throws IOException {
    FilesystemRule workspace = FilesystemRule.allowReadWrite(RulePath.tree(base), "workspace");
    Path secret = base.resolve("private/keys/secret");
    String quoted = RulePath.quote(base.toString());
    return switch (ruleSet) {
      case "exact-paths" -> List.of(
          FilesystemRule.denyRead(RulePath.literal(secret), "first reason"),
          workspace,
          FilesystemRule.deny(RulePath.literal(secret.resolveSibling("token")), "second reason", AccessKind.READ, AccessKind.WRITE),
          FilesystemRule.denyRead(RulePath.literal(base.resolve("private/other")), "third reason")
      );
      case "patterns" -> List.of(
          workspace,
          FilesystemRule.denyRead(RulePath.glob("**/.env"), "env files"),
          FilesystemRule.denyRead(RulePath.glob("**/secrets/*"), "secrets anywhere"),
          FilesystemRule.denyRead(RulePath.glob(quoted + "/*/keys/key-?.pem"), "keys")
      );
      case "trees" -> List.of(
          workspace,
          FilesystemRule.denyRead(RulePath.tree(base.resolve("private")), "tree"),
          FilesystemRule.denyRead(RulePath.literal(base.resolve("private")), "the directory itself"),
          FilesystemRule.allow(RulePath.literal(base.resolve("private")), "a losing grant", AccessKind.WRITE)
      );
      case "links" -> {
        Path file = Files.writeString(base.resolve("datafile"), "bytes");
        Path directory = Files.createDirectory(base.resolve("real"));
        yield List.of(
            FilesystemRule.denyRead(RulePath.tree(Files.createSymbolicLink(base.resolve("cache"), file)), "link to a file"),
            FilesystemRule.denyRead(RulePath.literal(Files.createSymbolicLink(base.resolve("linked"), directory)
                .resolve("missing/key")), "through a link"),
            FilesystemRule.denyRead(RulePath.literal(directory.resolve("missing/other")), "written"),
            workspace
        );
      }
      case "every-kind" -> List.of(
          workspace,
          FilesystemRule.deny(RulePath.literal(base.resolve("bin/tool")), "no execution", AccessKind.EXECUTE),
          FilesystemRule.deny(RulePath.literal(base.resolve("db/lock")), "no lock", AccessKind.READ, AccessKind.LOCK),
          FilesystemRule.deny(RulePath.literal(base.resolve("far/away")), "no address", AccessKind.EXTERNAL_DIRECTORY),
          new FilesystemRule(RulePath.literal(base.resolve("asked/file")), Set.of(AccessKind.READ), Decision.ASK, "asked")
      );
      default -> throw new IllegalArgumentException(ruleSet);
    };
  }

  static String appArmor(List<FilesystemRule> rules, Path base) {
    return withoutTheDirectoriesAbove(base, AppArmorProfileGenerator.generate("stored-text", rules),
        directory -> AppArmorGlobTranslator.toAppArmorPattern(RulePath.literal(directory)));
  }

  static String seatbelt(List<FilesystemRule> rules, Path base) {
    SeatbeltFilePlace place = new SeatbeltFilePlace(Path.of("/private/var/folders/stored"), new LaunchingUser(4242, () -> "someone"));
    return withoutTheDirectoriesAbove(base, SeatbeltProfileGenerator.generate(rules, 1080, Optional.empty(),
        SeatbeltServiceGrants.DECIDED, place), ProfilesWithoutExceptionTest::regexOf);
  }

  private static String regexOf(String path) {
    String anchored = SeatbeltGlobTranslator.toRegex(RulePath.literal(path));
    return anchored.substring(1, anchored.length() - 1);
  }

  private static String withoutTheDirectoriesAbove(Path base, String profile, UnaryOperator<String> spelled) {
    List<String> above = Stream.iterate(base.getParent(), directory -> directory.getParent() != null, Path::getParent)
        .map(directory -> spelled.apply(directory.toString()))
        .flatMap(directory -> Stream.of("deny " + directory + "/ w,", "deny " + directory + " w,", "\"^" + directory + "$\""))
        .toList();
    return profile.lines()
        .filter(line -> above.stream()
            .noneMatch(line::contains))
        .collect(Collectors.joining("\n", "", "\n"))
        .replace(spelled.apply(base.toString()), BASE);
  }

  private static String stored(String name) throws IOException {
    try (InputStream text = ProfilesWithoutExceptionTest.class.getResourceAsStream("/profiles-without-exception/" + name)) {
      return new String(text.readAllBytes(), StandardCharsets.UTF_8);
    }
  }
}
