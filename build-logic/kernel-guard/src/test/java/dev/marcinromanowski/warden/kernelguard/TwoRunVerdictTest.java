package dev.marcinromanowski.warden.kernelguard;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.io.IOException;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import javax.tools.JavaCompiler;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class TwoRunVerdictTest {

  private static final String RAN = "";
  private static final String SKIPPED = "<skipped/>";
  private static final String FAILED = "<failure message=\"x\"/>";
  private static final String IMPORTS = """
      package a;

      import dev.marcinromanowski.warden.kernelguard.KernelTest;
      import java.lang.annotation.Retention;
      import java.lang.annotation.RetentionPolicy;
      import java.util.List;
      import org.junit.jupiter.api.DynamicTest;
      import org.junit.jupiter.api.Nested;
      import org.junit.jupiter.api.RepeatedTest;
      import org.junit.jupiter.api.Tag;
      import org.junit.jupiter.api.Test;
      import org.junit.jupiter.api.TestFactory;
      import org.junit.jupiter.api.TestTemplate;
      import org.junit.jupiter.params.ParameterizedClass;
      import org.junit.jupiter.params.ParameterizedTest;
      import org.junit.jupiter.params.provider.CsvSource;
      import org.junit.jupiter.params.provider.EnumSource;
      import org.junit.jupiter.params.provider.MethodSource;
      import org.junit.jupiter.params.provider.NullSource;
      import org.junit.jupiter.params.provider.ValueSource;

      """;
  private static final String ROW = """
      @KernelTest
      @Tag("own-address-setup")
      class O {
        @ParameterizedTest(name = "{displayName} [{index}] {arguments}")
        @ValueSource(strings = {"192.0.2.10", "2001:db8::10"})
        void own(String target) {
        }

        @ParameterizedTest(name = "{displayName} [{index}] {arguments}")
        @CsvSource(delimiter = '|', value = {"x | 1", "y | 2", "z | 3"})
        void dual(String name, int leg) {
        }

        @Test
        void withTheRule() {
        }
      }
      """;

  @TempDir
  Path tree;

  private Path first() {
    return tree.resolve("runs/first");
  }

  private Path second() {
    return tree.resolve("runs/second");
  }

  private void compile(String... declarations) throws IOException {
    List<File> sources = new ArrayList<>();
    for (String declaration : declarations) {
      String name = declaration.replaceAll("(?s).*?(?:class|interface) (\\w+).*", "$1");
      boolean ownPackage = declaration.startsWith("package ");
      String packagePath = ownPackage ? declaration.substring("package ".length(), declaration.indexOf(';'))
          .replace('.', '/') : "a";
      Path source = tree.resolve("sources/" + packagePath + "/" + name + ".java");
      Files.createDirectories(source.getParent());
      Files.writeString(source, ownPackage ? declaration : IMPORTS + declaration);
      sources.add(source.toFile());
    }
    Path classes = tree.resolve("core/build/classes/java/test");
    JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
    StringWriter diagnostics = new StringWriter();
    try (StandardJavaFileManager files = javac.getStandardFileManager(null, null, StandardCharsets.UTF_8)) {
      boolean compiled = javac.getTask(diagnostics, files, null, List.of("-d", classes.toString(), "-classpath",
          System.getProperty("java.class.path") + File.pathSeparator + classes, "-proc:none", "-nowarn", "-parameters"), null,
          files.getJavaFileObjectsFromFiles(sources)).call();
      if (!compiled) {
        throw new IllegalStateException(diagnostics.toString());
      }
    }
  }

  private static void report(Path run, String suite, String... cases) throws IOException {
    StringBuilder text = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuite name=\"" + suite + "\">\n");
    for (int index = 0; index < cases.length; index += 2) {
      text.append("<testcase classname=\"")
          .append(suite)
          .append("\" name=\"")
          .append(cases[index])
          .append("\">")
          .append(cases[index + 1])
          .append("</testcase>\n");
    }
    text.append("</testsuite>\n");
    Files.createDirectories(run);
    Files.writeString(run.resolve("TEST-" + suite + ".xml"), text.toString());
  }

  private void everyLegOnceWith(String... secondRun) throws IOException {
    compile(ROW);
    report(first(), "a.O", "own(String) [1] 192.0.2.10", RAN, "own(String) [2] 2001:db8::10", RAN, "dual(String, int) [1] x, 1", RAN,
        "dual(String, int) [2] y, 2", RAN, "dual(String, int) [3] z, 3", RAN, "withTheRule()", SKIPPED);
    report(second(), "a.O", secondRun);
  }

  @Test
  void passesWhenEveryDeclaredLegRanInExactlyOneOfTheTwoRuns() throws IOException {
    everyLegOnceWith("withTheRule()", RAN);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isZero();
    assertThat(verdict.lines()).containsExactly("6 declared legs, each of which must run in exactly one of the two runs");
  }

  @Test
  void failsWhenaDeclaredLegIsMissingFromBothRuns() throws IOException {
    compile(ROW);
    report(first(), "a.O", "own(String) [1] 192.0.2.10", RAN, "own(String) [2] 2001:db8::10", RAN, "dual(String, int) [1] x, 1", RAN,
        "dual(String, int) [2] y, 2", RAN, "withTheRule()", SKIPPED);
    report(second(), "a.O", "withTheRule()", RAN);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("  RAN IN NEITHER RUN a.O#dual(String, int)[3]");
  }

  @Test
  void keepsTheLegsOfTwoOverloadsApartAndFailsTheOneThatRanInNeitherRun() throws IOException {
    compile("""
        @KernelTest
        @Tag("own-address-setup")
        class O {
          @ParameterizedTest(name = "{displayName} [{index}] {arguments}")
          @ValueSource(strings = {"a"})
          void leg(String text) {
          }

          @ParameterizedTest(name = "{displayName} [{index}] {arguments}")
          @ValueSource(ints = {1})
          void leg(int number) {
          }
        }
        """);
    report(first(), "a.O", "leg(String) [1] a", RAN);
    report(second(), "a.O", "leg(String) [1] a", SKIPPED);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("  RAN IN NEITHER RUN a.O#leg(int)[1]");
  }

  @Test
  void failsaLegOfaMethodInheritedFromaSuperclassThatRanInNeitherRun() throws IOException {
    compile("""
        abstract class Base {
          @ParameterizedTest(name = "{displayName} [{index}] {arguments}")
          @ValueSource(strings = {"a", "b"})
          void inherited(String text) {
          }
        }
        """, """
        @KernelTest
        @Tag("own-address-setup")
        class O extends Base {
        }
        """);
    report(first(), "a.O", "inherited(String) [1] a", RAN);
    report(second(), "a.O", "inherited(String) [1] a", SKIPPED);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("  RAN IN NEITHER RUN a.O#inherited(String)[2]");
  }

  @Test
  void failsaLegOfanInterfacesDefaultMethodThatRanInNeitherRun() throws IOException {
    compile("""
        interface Legs {
          @ParameterizedTest(name = "{displayName} [{index}] {arguments}")
          @ValueSource(strings = {"a", "b"})
          default void fromTheInterface(String text) {
          }
        }
        """, """
        @KernelTest
        @Tag("own-address-setup")
        class O implements Legs {
        }
        """);
    report(first(), "a.O", "fromTheInterface(String) [1] a", RAN);
    report(second(), "a.O", "fromTheInterface(String) [1] a", SKIPPED);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("  RAN IN NEITHER RUN a.O#fromTheInterface(String)[2]");
  }

  @Test
  void failsaLegOfaNestedClassThatRanInNeitherRun() throws IOException {
    compile("""
        @KernelTest
        @Tag("own-address-setup")
        class O {
          @Test
          void outer() {
          }

          @Nested
          class Inner {
            @ParameterizedTest(name = "{displayName} [{index}] {arguments}")
            @ValueSource(strings = {"a", "b"})
            void nested(String text) {
            }
          }
        }
        """);
    report(first(), "a.O", "outer()", RAN);
    report(first().resolve("inner"), "a.O$Inner", "nested(String) [1] a", RAN);
    report(second(), "a.O", "outer()", SKIPPED);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("  RAN IN NEITHER RUN a.O$Inner#nested(String)[2]");
  }

  @Test
  void failsaMethodWhoseLegsTheClassFileDoesNotDeclare() throws IOException {
    compile("""
        @KernelTest
        @Tag("own-address-setup")
        class O {
          static java.util.stream.Stream<String> texts() {
            return java.util.stream.Stream.of("a");
          }

          @ParameterizedTest(name = "{displayName} [{index}] {arguments}")
          @MethodSource("texts")
          void fromaMethod(String text) {
          }
        }
        """);
    report(first(), "a.O", "fromaMethod(String) [1] a", RAN);
    report(second(), "a.O", "fromaMethod(String) [1] a", SKIPPED);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains(
        "  UNDECLARED LEGS a.O#fromaMethod(String), whose source org.junit.jupiter.params.provider.MethodSource the verdict cannot key");
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {
      "@RepeatedTest(2) void shape() {}",
      "@TestFactory List<DynamicTest> shape() { return List.of(); }",
      "@TestTemplate void shape() {}",
      "@ParameterizedTest @CsvSource(textBlock = \"\"\"\n a\n b\n \"\"\") void shape(String text) {}",
      "@ParameterizedTest @CsvSource(useHeadersInDisplayName = true, value = {\"h\", \"a\"}) void shape(String text) {}",
      "@ParameterizedTest @EnumSource(RetentionPolicy.class) void shape(RetentionPolicy policy) {}",
      "@ParameterizedTest void shape() {}",
      "@Mark void shape() {}"
  })
  void failsaTestShapeItCannotKeyThatRanInNeitherRun(String shape) throws IOException {
    compile("""
        @Retention(RetentionPolicy.RUNTIME)
        @Test
        @interface Mark {
        }
        """, """
        @KernelTest
        @Tag("own-address-setup")
        class O {
          @Test
          void keyed() {
          }

          %s
        }
        """.formatted(shape));
    report(first(), "a.O", "keyed()", RAN);
    report(second(), "a.O", "keyed()", SKIPPED);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).anyMatch(line -> line.startsWith("  UNDECLARED LEGS a.O#shape("));
  }

  @Test
  void failsaTestWhoseAnnotationItCannotRead() throws IOException {
    compile("""
        @Retention(RetentionPolicy.RUNTIME)
        @Test
        @interface Mark {
        }
        """, """
        @KernelTest
        @Tag("own-address-setup")
        class O {
          @Test
          void keyed() {
          }

          @Mark
          void marked() {
          }
        }
        """);
    Files.delete(tree.resolve("core/build/classes/java/test/a/Mark.class"));
    report(first(), "a.O", "keyed()", RAN);
    report(second(), "a.O", "keyed()", SKIPPED);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("  UNDECLARED LEGS a.O#marked(), whose annotation a.Mark the verdict cannot read");
  }

  @Test
  void failsaClassWhoseAnnotationItCannotRead() throws IOException {
    compile("""
        @Retention(RetentionPolicy.RUNTIME)
        @interface Marked {
        }
        """, """
        @KernelTest
        @Tag("own-address-setup")
        @Marked
        class O {
          @Test
          void keyed() {
          }
        }
        """);
    Files.delete(tree.resolve("core/build/classes/java/test/a/Marked.class"));
    report(first(), "a.O", "keyed()", RAN);
    report(second(), "a.O", "keyed()", SKIPPED);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("  UNDECLARED LEGS a.O, whose class a.O carries the annotation a.Marked the verdict cannot read");
  }

  @Test
  void failsaKeyedSourceMixedWithaSourceItCannotKey() throws IOException {
    compile("""
        @KernelTest
        @Tag("own-address-setup")
        class O {
          @ParameterizedTest(name = "{displayName} [{index}] {arguments}")
          @ValueSource(strings = {"a"})
          @NullSource
          void mixed(String text) {
          }
        }
        """);
    report(first(), "a.O", "mixed(String) [1] a", RAN);
    report(second(), "a.O", "mixed(String) [2] null", RAN);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains(
        "  UNDECLARED LEGS a.O#mixed(String), whose source org.junit.jupiter.params.provider.NullSource the verdict cannot key");
  }

  @Test
  void failsaKeyMoreThanOneTestcaseOfaRunNames() throws IOException {
    compile("""
        @KernelTest
        @Tag("own-address-setup")
        class O {
          @Test
          void keyed() {
          }
        }
        """);
    report(first(), "a.O", "keyed()", RAN, "keyed()", RAN);
    report(second(), "a.O", "keyed()", SKIPPED);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("  AMBIGUOUS KEY a.O#keyed() in the first run, which 2 testcases name");
  }

  @Test
  void failsaFailedLegWhoseKeyMoreThanOneTestcaseNamesAsFailedAndNamesTheAmbiguity() throws IOException {
    compile("""
        @KernelTest
        @Tag("own-address-setup")
        class O {
          @Test
          void keyed() {
          }
        }
        """);
    report(first(), "a.O", "keyed()", FAILED, "keyed()", RAN);
    report(second(), "a.O", "keyed()", SKIPPED);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(1);
    assertThat(verdict.lines()).contains("  FAILED a.O#keyed() in the first run",
        "  AMBIGUOUS KEY a.O#keyed() in the first run, which 2 testcases name");
  }

  @Test
  void failsaMethodWhoseKernelGuardAnnotationOtherThanKernelTestItCannotRead() throws IOException {
    compile("""
        package dev.marcinromanowski.warden.kernelguard;

        import java.lang.annotation.Retention;
        import java.lang.annotation.RetentionPolicy;

        @Retention(RetentionPolicy.RUNTIME)
        public @interface Fixture {
        }
        """, """
        @KernelTest
        @Tag("own-address-setup")
        class O {
          @Test
          void keyed() {
          }

          @dev.marcinromanowski.warden.kernelguard.Fixture
          void marked() {
          }
        }
        """);
    Files.delete(tree.resolve("core/build/classes/java/test/dev/marcinromanowski/warden/kernelguard/Fixture.class"));
    report(first(), "a.O", "keyed()", RAN);
    report(second(), "a.O", "keyed()", SKIPPED);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains(
        "  UNDECLARED LEGS a.O#marked(), whose annotation dev.marcinromanowski.warden.kernelguard.Fixture the verdict cannot read");
  }

  @Test
  void failsaClassTemplateThatRanInNeitherRun() throws IOException {
    compile("""
        @KernelTest
        @Tag("own-address-setup")
        @ParameterizedClass
        @ValueSource(ints = {1, 2})
        class O {
          O(int number) {
          }

          @Test
          void keyed() {
          }
        }
        """);
    report(first(), "a.O", "keyed()", RAN);
    report(second(), "a.O", "keyed()", SKIPPED);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).anyMatch(line -> line.startsWith("  UNDECLARED LEGS a.O, whose class a.O is a class template"));
  }

  @Test
  void passesTwoLevelsOfNestedClassesWhoseEveryLegRanOnce() throws IOException {
    compileTwoLevelsOfNesting();
    report(first(), "a.O", "outer()", RAN);
    report(first().resolve("inner"), "a.O$Inner", "inner()", RAN);
    report(first().resolve("deeper"), "a.O$Inner$Deeper", "deeper(String) [1] a", RAN);
    report(second(), "a.O", "outer()", SKIPPED);
    report(second().resolve("deeper"), "a.O$Inner$Deeper", "deeper(String) [2] b", RAN);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isZero();
    assertThat(verdict.lines()).containsExactly("4 declared legs, each of which must run in exactly one of the two runs");
  }

  @Test
  void failsaLegTwoLevelsOfNestingDownThatRanInNeitherRun() throws IOException {
    compileTwoLevelsOfNesting();
    report(first(), "a.O", "outer()", RAN);
    report(first().resolve("inner"), "a.O$Inner", "inner()", RAN);
    report(first().resolve("deeper"), "a.O$Inner$Deeper", "deeper(String) [1] a", RAN);
    report(second(), "a.O", "outer()", SKIPPED);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).containsExactly("  RAN IN NEITHER RUN a.O$Inner$Deeper#deeper(String)[2]",
        "4 declared legs, each of which must run in exactly one of the two runs");
  }

  private void compileTwoLevelsOfNesting() throws IOException {
    compile("""
        @KernelTest
        @Tag("own-address-setup")
        class O {
          @Test
          void outer() {
          }

          @Nested
          class Inner {
            @Test
            void inner() {
            }

            @Nested
            class Deeper {
              @ParameterizedTest(name = "{displayName} [{index}] {arguments}")
              @ValueSource(strings = {"a", "b"})
              void deeper(String text) {
              }
            }
          }
        }
        """);
  }

  @Test
  void failsWhenaLegRanInNeitherRun() throws IOException {
    everyLegOnceWith("withTheRule()", SKIPPED);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("  RAN IN NEITHER RUN a.O#withTheRule()");
  }

  @Test
  void failsWhenaLegRanInBothRuns() throws IOException {
    everyLegOnceWith("withTheRule()", RAN, "own(String) [1] 192.0.2.10", RAN);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("  RAN IN BOTH RUNS a.O#own(String)[1]");
  }

  @Test
  void failsaReportedLegNoDeclaredLegNames() throws IOException {
    everyLegOnceWith("withTheRule()", RAN, "[1] target = 192.0.2.10", RAN);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).anyMatch(line -> line.startsWith("  UNDECLARED a.O#[1] target"));
  }

  @Test
  void failsWhenaRunReportedNothing() throws IOException {
    everyLegOnceWith();
    Files.delete(second().resolve("TEST-a.O.xml"));

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).contains("NO REPORT from the second run", "  RAN IN NEITHER RUN a.O#withTheRule()");
  }

  @Test
  void failsaLegThatFailedThoughItRanOnce() throws IOException {
    everyLegOnceWith("withTheRule()", FAILED);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(1);
    assertThat(verdict.lines()).contains("  FAILED a.O#withTheRule() in the second run");
  }

  @Test
  void failsaReportItCannotRead() throws IOException {
    everyLegOnceWith("withTheRule()", RAN);
    Files.writeString(first().resolve("TEST-a.P.xml"), "<testsuite");

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree);

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).anyMatch(line -> line.startsWith("  FAILED TEST-a.P.xml unreadable: "));
  }

  @Test
  void failsWhenTheTreeHoldsNoClassTheSetupGateRuns() throws IOException {
    everyLegOnceWith("withTheRule()", RAN);

    TwoRunVerdict.Verdict verdict = TwoRunVerdict.judge(first(), second(), tree.resolve("runs"));

    assertThat(verdict.code()).isEqualTo(3);
    assertThat(verdict.lines()).anyMatch(line -> line.startsWith("NO SETUP-GATED CLASS under "));
  }

  @Test
  void answersUsageForAnyOtherNumberOfArguments() {
    assertThat(TwoRunVerdict.fromArguments(new String[] {"one", "two"}).code()).isEqualTo(2);
  }
}
