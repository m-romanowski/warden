package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.charset.Charset
import java.nio.file.Path

class CommentPolicyTest {

  private fun violations(source: String, exported: Int = 8, implementation: Int = 0) =
      CommentPolicy.violationsIn(CommentScanner.commentsIn(source), exported, implementation, "A.java")

  @Test
  fun `refuses a comment of one line, since a budget is gameable by splitting one`() {
    val source = "public final class A {\n  // a claim\n  int a;\n}"

    assertThat(violations(source)).singleElement()
        .satisfies({ violation ->
          assertThat(violation.lineCount).isEqualTo(1)
          assertThat(violation.why).contains("belongs in a test")
          assertThat(violation.why)
              .doesNotContain("docs/")
        })
  }

  @Test
  fun `carries exported javadoc within its own larger budget`() {
    val source = "public final class A {\n  /**\n   * one\n   * two\n   */\n  public int a;\n}"

    assertThat(violations(source))
        .isEmpty()
  }

  @Test
  fun `counts the prose of exported javadoc and not its required tags`() {
    val source = """
        public record A(int a, int b, int c, int d) {
          /**
           * one line of prose.
           *
           * @param a the first
           * @param b the second
           * @param c the third
           * @param d the fourth
           */
          public A {}
        }
        """.trimIndent()

    assertThat(violations(source, exported = 2))
        .isEmpty()
  }

  @Test
  fun `folds a wrapped tag line into its tag rather than counting it as prose`() {
    val source = """
        public record A(int a) {
          /**
           * one line of prose.
           *
           * @param a a description long enough that it wraps
           *     onto a second line and then onto a third
           */
          public A {}
        }
        """.trimIndent()

    assertThat(violations(source, exported = 1))
        .isEmpty()
  }

  @Test
  fun `refuses exported javadoc over its budget and names the budget`() {
    val source = "public final class A {\n  /**\n   * 1\n   * 2\n   * 3\n   * 4\n   */\n  public int a;\n}"

    assertThat(violations(source, exported = 3)).singleElement()
        .satisfies({ violation -> assertThat(violation.why).contains("3 line budget") })
  }

  @Test
  fun `refuses javadoc that reaches no caller, whatever its length`() {
    val source = "public final class A {\n  /** short. */\n  private int a;\n}"

    assertThat(violations(source))
        .singleElement()
        .satisfies({ violation -> assertThat(violation.why).contains("belongs in a test") })
  }

  @Test
  fun `reads an approved fingerprint and ignores a comment and a blank line in the ledger`(
      @TempDir directory: Path,
  ) {
    val ledger = File(directory.toFile(), "approved.txt")
    ledger.writeText(
        """
        # a header the ledger explains itself with
        abc123def456  a reason for keeping this one

        """.trimIndent()
    )

    assertThat(CommentPolicy.approvedFingerprints(ledger)).containsExactly("abc123def456")
  }

  @Test
  fun `treats an absent ledger as approving nothing`() {
    assertThat(CommentPolicy.approvedFingerprints(null)).isEmpty()
    assertThat(CommentPolicy.approvedFingerprints(File("/nonexistent/approved.txt"))).isEmpty()
  }

  private fun report(
      source: String,
      approved: Set<String> = emptySet(),
      unreadSources: List<String> = emptyList(),
  ) = CommentPolicy.reportOn(
      sources = listOf(SourceText("A.java", source)),
      exportedJavadocBudget = 8,
      implementationBudget = 0,
      approved = approved,
      pageNames = setOf("limits.md"),
      unreadSources = unreadSources,
  )

  @Test
  fun `still reports the reference in a comment the ledger approves`() {
    val source = "public final class A {\n  // kept, see docs/limits.md\n  int a;\n}"
    val fingerprint = CommentScanner.commentsIn(source)
        .single()
        .fingerprint

    val report = report(source, approved = setOf(fingerprint))

    assertThat(report.violations).isEmpty()
    assertThat(report.references).singleElement()
        .satisfies({ reference -> assertThat(reference.location).isEqualTo("A.java:2") })
  }

  @Test
  fun `passes a source with neither a comment over budget nor a reference`() {
    val report = report("public final class A {\n  /** the contract. */\n  public int a;\n}")

    assertThat(CommentPolicy.failureMessage(report, "approved.txt")).isNull()
  }

  @Test
  fun `says why a reference fails and what to write instead, and offers no ledger`() {
    val message = CommentPolicy.failureMessage(report("class A {\n  String a = \"see limits.md\";\n}"), "approved.txt")

    assertThat(message).isNotNull()
        .contains("A.java:2", "limits.md")
        .contains("drifts when the page changes, and nothing fails")
        .contains("what the test measures", "the contract")
        .contains("no ledger entry keeps a reference")
  }

  @Test
  fun `says a claim belongs in a test and that a page cites the test, never the reverse`() {
    val message = CommentPolicy.failureMessage(report("class A {\n  // a claim\n  int a;\n}"), "approved.txt")

    assertThat(message).isNotNull()
        .contains("belongs in a test")
        .contains("cites the test, never the reverse")
        .doesNotContain("split by bounded context")
  }

  @Test
  fun `fails on a file the scanner does not read and names where a resource belongs`() {
    val unread = listOf("warden-core/src/main/kotlin/A.kt")

    val message = CommentPolicy.failureMessage(report("class A {}", unreadSources = unread), "approved.txt")

    assertThat(message).isNotNull()
        .contains("warden-core/src/main/kotlin/A.kt")
        .contains("move it to the source set's resources directory")
  }

  @Test
  fun `reads a source in the encoding its compile task declares, and in the default one when it declares none`() {
    assertThat(CommentPolicy.sourceCharset("UTF-16")).isEqualTo(Charsets.UTF_16)
    assertThat(CommentPolicy.sourceCharset(null)).isEqualTo(Charset.defaultCharset())
  }

  @Test
  fun `names every java file the compile task compiles that the scan missed, sorted`() {
    val unscanned = CommentPolicy.unscanned(
        compiled = listOf("m/src/main/java/a/b/Z.java", "m/src/main/java/a/A.java", "m/src/main/java/a/b/C.java"),
        scanned = listOf("m/src/main/java/a/A.java"),
    )

    assertThat(unscanned).containsExactly("m/src/main/java/a/b/C.java", "m/src/main/java/a/b/Z.java")
  }

  @Test
  fun `counts a path under the build directory as generated and a sibling sharing its prefix as authored`() {
    assertThat(CommentPolicy.isGenerated("m/build/gen/a/A.java", "m/build")).isTrue()
    assertThat(CommentPolicy.isGenerated("m/buildSrc/a/A.java", "m/build")).isFalse()
    assertThat(CommentPolicy.isGenerated("m/src/main/java/a/A.java", "m/build")).isFalse()
  }

  @Test
  fun `fails when the scan missed a java file the compile task compiles`() {
    val report = CommentPolicy.reportOn(
        sources = emptyList(),
        exportedJavadocBudget = 8,
        implementationBudget = 0,
        approved = emptySet(),
        pageNames = emptySet(),
        unreadSources = emptyList(),
        unscannedJava = listOf("m/src/main/java/a/b/C.java"),
    )

    assertThat(CommentPolicy.failureMessage(report, "approved.txt")).isNotNull()
        .contains("1 Java files the compile task compiles and the comment policy did not read")
        .contains("m/src/main/java/a/b/C.java")
        .contains("belongs in one of those directories")
  }

  @Test
  fun `finds a resources directory that is, holds or sits inside a java source directory`() {
    val overlaps = CommentPolicy.overlapping(
        javaDirectories = listOf("/r/src/main/java", "/r/gen"),
        resourceDirectories = listOf("/r/src/main/java", "/r/gen/res", "/r", "/r/src/main/resources", "/r/generated"),
    )

    assertThat(overlaps).containsExactly(
        "/r/src/main/java" to "/r/src/main/java",
        "/r/gen/res" to "/r/gen",
        "/r" to "/r/src/main/java",
        "/r" to "/r/gen",
    )
  }

  @Test
  fun `refuses an overlapping resources directory and names the remedy`() {
    val report = CommentPolicy.reportOn(
        sources = emptyList(),
        exportedJavadocBudget = 8,
        implementationBudget = 0,
        approved = emptySet(),
        pageNames = emptySet(),
        unreadSources = emptyList(),
        overlappingDirectories = listOf("m/src/main/java" to "m/src/main/java"),
    )

    assertThat(CommentPolicy.failureMessage(report, "approved.txt")).isNotNull()
        .contains("resources directory m/src/main/java overlaps the Java source directory m/src/main/java")
        .contains("give the resources a directory of their own")
  }

  @Test
  fun `lists two references on one line from two sites, each once`() {
    val source = "class A {\n  String a = \"see the README\"; // and the README\n}"

    val report = report(source)

    assertThat(report.references.map { reference -> reference.location to reference.site })
        .containsExactly("A.java:2" to ReferenceSite.LINE_COMMENT, "A.java:2" to ReferenceSite.STRING)
  }

  @Test
  fun `offers the ledger for a comment over budget and never for a reference`() {
    val message = CommentPolicy.failureMessage(report("class A {\n  String a = \"see limits.md\";\n}"), "approved.txt")

    assertThat(message).isNotNull().doesNotContain("To keep one")
  }
}
