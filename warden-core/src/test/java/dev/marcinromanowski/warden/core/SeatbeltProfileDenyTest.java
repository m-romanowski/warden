package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

class SeatbeltProfileDenyTest {

  private static final Path PLACE = Path.of("/private/var/folders/ab/cd");
  private static final Path TEMPORARY = PLACE.resolve("T");
  private static final String REASON = "the caller's rule";
  private static final SeatbeltServiceGrants EVERY_SERVICE = new SeatbeltServiceGrants(SeatbeltServiceScope.EVERY_SERVICE, List.of(),
      SeatbeltSignalTarget.SAME_SANDBOX);

  @TempDir
  private Path scratch;

  static Stream<List<FilesystemRule>> shapes() {
    Path profile = PLACE.resolve(".warden-seatbelt-profile-1-2-3-" + "0".repeat(32) + ".sb");
    return Stream.of(
        List.of(),
        List.of(FilesystemRule.allow(RulePath.tree(PLACE), REASON, AccessKind.READ)),
        List.of(FilesystemRule.allow(RulePath.tree(PLACE), REASON, AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE)),
        List.of(FilesystemRule.allow(RulePath.tree(TEMPORARY), REASON, AccessKind.EXTERNAL_DIRECTORY)),
        List.of(FilesystemRule.deny(RulePath.tree(PLACE), REASON, AccessKind.READ),
            FilesystemRule.exception(RulePath.literal(profile), REASON, AccessKind.READ)),
        List.of(FilesystemRule.deny(RulePath.tree(PLACE), REASON, AccessKind.READ, AccessKind.WRITE),
            FilesystemRule.exception(RulePath.literal(profile), REASON, AccessKind.READ, AccessKind.WRITE)),
        List.of(FilesystemRule.allow(RulePath.tree(PLACE), REASON, AccessKind.READ, AccessKind.WRITE),
            FilesystemRule.exception(RulePath.literal(profile), REASON, AccessKind.READ, AccessKind.WRITE)),
        List.of(FilesystemRule.allow(RulePath.tree(PLACE), REASON, AccessKind.READ, AccessKind.WRITE),
            FilesystemRule.exception(RulePath.literal(profile), REASON, AccessKind.READ, AccessKind.WRITE),
            FilesystemRule.deny(RulePath.literal(PLACE.resolve("control")), REASON, AccessKind.READ, AccessKind.WRITE),
            FilesystemRule.exception(RulePath.literal(PLACE.resolve("control")), REASON, AccessKind.READ, AccessKind.WRITE)),
        List.of(FilesystemRule.deny(RulePath.glob("**/secret"), REASON, AccessKind.READ, AccessKind.EXTERNAL_DIRECTORY)),
        List.of(FilesystemRule.allow(RulePath.glob(PLACE + "/**/*.sb"), REASON, AccessKind.READ, AccessKind.WRITE)),
        List.of(FilesystemRule.deny(RulePath.literal(TEMPORARY), REASON, AccessKind.WRITE))
    );
  }

  @ParameterizedTest
  @MethodSource("shapes")
  void everyProfileDeniesTheProfileNameAfterEveryClauseOfTheCaller(List<FilesystemRule> rules) throws IOException {
    String regex = "(regex #\"/\\.warden-seatbelt-profile-" + uid() + "-[^/]*$\")";
    String place = SeatbeltGlobTranslator.toRegex(RulePath.literal(UserTemporaryDirectories.ofThisUser()
        .getParent()
        .toRealPath()));
    List<String> expected = List.of("(deny file-write* file-write-acl file-write-create file-write-data file-write-flags"
        + " file-write-mode file-write-mount file-write-owner file-write-setugid file-write-times file-write-unlink"
        + " file-write-unmount file-write-xattr file-link file-clone " + regex + " (regex #\"/\\.warden-uid-probe-[^/]*$\"))",
        "(deny file-read-data file-read-xattr (require-all (vnode-type REGULAR-FILE) " + regex + "))",
        "(deny file-write-acl file-write-flags file-write-mode file-write-owner file-write-setugid (regex #\"" + place + "\"))");

    for (SeatbeltServiceGrants grants : List.of(SeatbeltServiceGrants.DECIDED, EVERY_SERVICE)) {
      List<String> lines = SeatbeltProfiles.generate(rules, 9, Optional.of(10), grants)
          .lines()
          .toList();
      List<Integer> denies = expected.stream()
          .map(lines::indexOf)
          .toList();
      List<Integer> callers = IntStream.range(0, lines.size())
          .filter(line -> lines.get(line)
              .endsWith("; " + REASON))
          .boxed()
          .toList();

      assertThat(denies)
          .doesNotContain(-1);
      assertThat(lines.stream()
          .filter(expected::contains))
          .hasSize(3);
      assertThat(callers.isEmpty())
          .isEqualTo(rules.isEmpty());
      assertThat(callers)
          .allSatisfy(caller -> assertThat(caller)
              .isLessThan(denies.getFirst()));
      assertThat(denies)
          .containsExactly(denies.getFirst(), denies.getFirst() + 1, denies.getFirst() + 2);
    }
  }

  @ParameterizedTest
  @MethodSource("shapes")
  void noProfileShapeAllowsMountOrEveryFileOperationAndTheMountLeafComesOnlyInsideFileWriteStar(List<FilesystemRule> rules) {
    for (SeatbeltServiceGrants grants : List.of(SeatbeltServiceGrants.DECIDED, EVERY_SERVICE)) {
      List<String> allowed = new ArrayList<>();
      SeatbeltProfiles.generate(rules, 9, Optional.of(10), grants)
          .lines()
          .filter(line -> line.startsWith("(allow "))
          .forEach(line -> allowed.addAll(operationsOf(line)));

      assertThat(allowed)
          .contains("file-read*", "process-exec", "network-outbound")
          .noneMatch(operation -> operation.startsWith("file-mount") || operation.equals("file-write-mount") || operation.equals("file*")
              || operation.equals("default"));
      assertThat(allowed)
          .filteredOn(operation -> operation.startsWith("file-write"))
          .isNotEmpty()
          .allMatch(operation -> operation.equals("file-write*") || operation.equals("file-write-create") || operation.equals(
              "file-write-unlink"));
    }
  }

  @Test
  void operationsAreReadUpToTheFirstFilter() {
    assertThat(operationsOf("(allow file-read* file-write* (literal \"/dev/null\") (subpath \"/dev/tty\"))"))
        .containsExactly("file-read*", "file-write*");
    assertThat(operationsOf("(allow mach-lookup)"))
        .containsExactly("mach-lookup");
  }

  private static List<String> operationsOf(String line) {
    String inner = line.substring("(allow ".length());
    int filter = inner.indexOf('(');
    int end = inner.indexOf(')');
    String operations = inner.substring(0, filter >= 0 && filter < end ? filter : end);
    return List.of(operations.strip()
        .split(" +"));
  }

  private int uid() throws IOException {
    return (int) Files.getAttribute(Files.createFile(scratch.resolve("owned")), "unix:uid", LinkOption.NOFOLLOW_LINKS);
  }
}
