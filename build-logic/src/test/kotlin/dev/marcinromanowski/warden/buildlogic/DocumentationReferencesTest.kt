package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource

class DocumentationReferencesTest {

  private val pages = setOf("README.md", "limits.md", "rule-model.md")

  private fun references(source: String, pageNames: Set<String> = pages) =
      DocumentationReferences.referencesIn(source, "A.java", pageNames)

  private fun cited(source: String, pageNames: Set<String> = pages) =
      references(source, pageNames).flatMap { reference -> reference.cited }

  private fun inLineComment(text: String) = "class A {\n  // $text\n  int a;\n}"

  private fun inLiteral(value: String) = "class A {\n  String a = \"$value\";\n}"

  @Test
  fun `finds a reference in every kind of comment and literal`() {
    val delimiter = "\"\"\""
    val source = """
        class A {
          // see the README
          /* see the README */
          /** see the README */
          public String a = "see the README";
          public String b = $delimiter
              see the README
              $delimiter;
        }
        """.trimIndent()

    assertThat(references(source).map { reference -> reference.site to reference.location })
        .containsExactly(
            ReferenceSite.LINE_COMMENT to "A.java:2",
            ReferenceSite.BLOCK_COMMENT to "A.java:3",
            ReferenceSite.JAVADOC to "A.java:4",
            ReferenceSite.STRING to "A.java:5",
            ReferenceSite.TEXT_BLOCK to "A.java:7",
        )
  }

  @ParameterizedTest
  @ValueSource(strings = ["see the README", "the readme says so", "as README.md says", "the READMEs agree", "see README.md."])
  fun `cites the readme in any case as a word`(text: String) {
    assertThat(cited(inLineComment(text))).hasSize(1)
  }

  @ParameterizedTest
  @ValueSource(strings = ["README", "README.md", "readme.MD"])
  fun `cites the readme in a literal without whitespace too`(value: String) {
    assertThat(cited(inLiteral(value))).isNotEmpty()
  }

  @Test
  fun `cites the readme in mixed case`() {
    assertThat(cited(inLineComment("the Readme says so"))).containsExactly("Readme")
  }

  @ParameterizedTest
  @ValueSource(strings = ["https://example.com/mydocs", "https://example.com/userdocs/x"])
  fun `reads a url segment that only ends in docs as no citation`(value: String) {
    assertThat(cited(inLiteral(value))).isEmpty()
  }

  @ParameterizedTest
  @ValueSource(strings = ["the file a.docs here", "see docs.gradle.org for it"])
  fun `reads the word docs as part of a dotted name as no citation`(text: String) {
    assertThat(cited(inLineComment(text))).isEmpty()
  }

  @ParameterizedTest
  @ValueSource(strings = ["see\\tdocs", "see\\ndocs", "see\\rdocs", "see\u00a0docs", "see\u2003docs"])
  fun `makes a literal prose on any whitespace character`(value: String) {
    assertThat(cited(inLiteral(value))).containsExactly("docs")
  }

  @Test
  fun `reports a url citation at the line it sits on`() {
    val source = "public final class A {\n  /**\n   * a\n   * b\n   * c\n   * d\n   * see x.io/a, then\n" +
        "   * https://x.io/docs\n   */\n  public int a;\n}"

    assertThat(references(source)).singleElement()
        .satisfies({ reference ->
          assertThat(reference.location).isEqualTo("A.java:8")
          assertThat(reference.cited).containsExactly("docs")
        })
  }

  @ParameterizedTest
  @ValueSource(strings = ["readme.txt", "/usr/share/doc/README.Debian", "README.md5", "README.md.bak"])
  fun `reads a file named readme with another extension as data`(value: String) {
    assertThat(cited(inLiteral(value))).isEmpty()
    assertThat(cited(inLineComment("writes $value"))).isEmpty()
  }

  @ParameterizedTest
  @ValueSource(strings = ["docs/guidelines.md", "see docs/ for it", "Docs/x.MD"])
  fun `cites docs slash where a token starts`(value: String) {
    assertThat(cited(inLiteral(value)).map { token -> token.lowercase() }).containsExactly("docs/")
  }

  @ParameterizedTest
  @ValueSource(strings = ["/w/docs/**", "**/docs/x", "a.docs/x", "my_docs/x", "my-docs/x", "../docs/x", "/w/*docs/x"])
  fun `reads docs slash inside another path as data`(value: String) {
    assertThat(cited(inLiteral(value))).isEmpty()
  }

  @ParameterizedTest
  @ValueSource(strings = ["./docs/x.md", "see ./docs/ for it"])
  fun `cites docs slash behind a leading dot segment`(value: String) {
    assertThat(cited(inLiteral(value))).containsExactly("./docs/")
    assertThat(cited(inLineComment(value))).containsExactly("./docs/")
  }

  @ParameterizedTest
  @ValueSource(strings = ["docs/**", "classpath:docs/x", "docs/x", "./docs/x", "docs/x.md.bak", "docs/x.mdx"])
  fun `reads docs slash in a literal without whitespace as data unless the path names a page`(value: String) {
    assertThat(cited(inLiteral(value))).isEmpty()
  }

  @ParameterizedTest
  @ValueSource(strings = ["docs/x.md", "./docs/a/b.MD", "classpath:docs/x.md", "docs/x.md#part"])
  fun `cites a page path under docs in a literal without whitespace`(value: String) {
    assertThat(cited(inLiteral(value))).hasSize(1)
  }

  @Test
  fun `cites docs slash in a comment whatever the path names`() {
    assertThat(cited(inLineComment("docs/x"))).containsExactly("docs/")
  }

  @ParameterizedTest
  @ValueSource(strings = ["ftp://x.io/docs", "file:///docs/x", "git+ssh://x.io/o/docs/x", "s3://bucket/docs"])
  fun `cites a url of any scheme whose path segment is named docs`(value: String) {
    assertThat(cited(inLiteral(value))).containsExactly("docs")
  }

  @ParameterizedTest
  @ValueSource(strings = ["1https://x.io/docs", ".https://x.io/docs", "-https://x.io/docs", "+https://x.io/docs", "1.https://x.io/docs"])
  fun `cites a url whatever character is glued before its scheme`(value: String) {
    assertThat(cited(inLiteral(value))).containsExactly("docs")
  }

  @Test
  fun `cites the readme word before a full stop when no page is named README md`() {
    assertThat(cited(inLineComment("see README.md."), pageNames = emptySet())).hasSize(1)
  }

  @ParameterizedTest
  @ValueSource(strings = ["https://x.io/%64ocs", "https://x.io/%64%6F%63%73/x", "https://x.io/d%6fcs?a=1", "https://x.io/%44%4F%43%53"])
  fun `cites a url path segment that names docs through percent escapes`(value: String) {
    assertThat(cited(inLiteral(value)).map { token -> token.lowercase() }).containsExactly("docs")
  }

  @ParameterizedTest
  @ValueSource(strings = ["https://x.io/docs%2Fx", "https://x.io/docs%2e", "https://x.io/docs%20x"])
  fun `reads a url segment whose escapes make it longer than docs as no citation`(value: String) {
    assertThat(cited(inLiteral(value))).isEmpty()
  }

  @ParameterizedTest
  @ValueSource(
      strings = [
        "https://github.com/o/warden/tree/main/docs",
        "https://github.com/o/warden/tree/main/docs#section",
        "https://github.com/o/warden/tree/main/docs?plain=1",
      ]
  )
  fun `cites a url that ends on a docs directory`(value: String) {
    assertThat(cited(inLiteral(value))).containsExactly("docs")
  }

  @ParameterizedTest
  @ValueSource(strings = [".", ",", "!", ";", ":", "?", "..", "?!", ".,", ".!", "*", "`", "|", "\\\\", ";x", "&x=1", ",https://y", "#a", "?a=1"])
  fun `cites a url whose path segment is named docs, whatever ends the segment`(after: String) {
    assertThat(cited(inLiteral("https://github.com/o/warden/tree/main/docs$after"))).containsExactly("docs")
  }

  @ParameterizedTest
  @ValueSource(strings = ["docs.md", "docs-old", "docs_v2", "docs~1", "docs%20x", "mydocs"])
  fun `reads a url segment that is longer than docs as no citation`(segment: String) {
    assertThat(cited(inLiteral("https://github.com/o/warden/tree/main/$segment"))).isEmpty()
  }

  @Test
  fun `cites a url that ends on a docs directory inside a code span or before the end of a comment`() {
    assertThat(cited(inLineComment("see `https://github.com/o/warden/tree/main/docs` for it"))).containsExactly("docs")
    assertThat(cited("class A {\n  /** https://github.com/o/warden/tree/main/docs*/\n  public int a;\n}"))
        .containsExactly("docs")
  }

  @ParameterizedTest
  @ValueSource(strings = ["https://github.com/o/warden/blob/main/docs/guide", "http://example.com/x/docs/"])
  fun `cites docs slash anywhere inside a url`(value: String) {
    assertThat(cited(inLiteral(value))).containsExactly("docs")
  }

  @ParameterizedTest
  @ValueSource(strings = ["https://docs.gradle.org/9.4.0/userguide/", "https://docs/x", "https://docs:8080/x", "ftp://u@docs"])
  fun `reads a url that only names a docs host as no citation`(value: String) {
    assertThat(cited(inLiteral(value))).isEmpty()
  }

  @ParameterizedTest
  @ValueSource(strings = ["the docs say", "see the docs.", "as the Docs put it"])
  fun `cites the bare word docs in a comment and in a literal holding whitespace`(text: String) {
    assertThat(cited(inLineComment(text))).hasSize(1)
    assertThat(cited(inLiteral(text))).hasSize(1)
  }

  @ParameterizedTest
  @ValueSource(strings = ["docs", "build|chore|docs|feat"])
  fun `reads the bare word docs in a literal without whitespace as data`(value: String) {
    assertThat(cited(inLiteral(value))).isEmpty()
  }

  @Test
  fun `reads a word that merely contains docs as no citation`() {
    assertThat(cited(inLineComment("javadocs, a documented idiom, and the docstring"))).isEmpty()
  }

  @Test
  fun `cites the file name of a page it is given and of no other`() {
    assertThat(cited(inLiteral("limits.md"))).containsExactly("limits.md")
    assertThat(cited(inLineComment("see LIMITS.md, then rule-model.md."))).containsExactly("LIMITS.md", "rule-model.md")
    assertThat(cited(inLiteral("notes.md"))).isEmpty()
    assertThat(cited(inLiteral("notes.md"), pageNames = setOf("notes.md")))
        .containsExactly("notes.md")
  }

  @Test
  fun `cites the longer of two page names where one is the other with a suffix`() {
    assertThat(cited(inLiteral("notes.md.md"), pageNames = setOf("notes.md", "notes.md.md")))
        .containsExactly("notes.md.md")
  }

  @Test
  fun `reads a page name that is only the tail of another name as data`() {
    assertThat(cited(inLiteral("sub-limits.md"))).isEmpty()
    assertThat(cited(inLiteral("limits.mdx"))).isEmpty()
    assertThat(cited(inLiteral("limits.md.bak"))).isEmpty()
  }

  @Test
  fun `decodes escapes before it matches`() {
    assertThat(cited(inLiteral("see the READ\\115E"))).containsExactly("README")
    assertThat(cited(inLiteral("see\\tthe docs"))).containsExactly("docs")
  }

  @Test
  fun `reports the line of the match rather than where the comment starts`() {
    val source = """
        public final class A {
          /**
           * one.
           * two.
           * see docs/limits.md.
           */
          public int a;
        }
        """.trimIndent()

    assertThat(references(source)).singleElement()
        .satisfies({ reference ->
          assertThat(reference.location).isEqualTo("A.java:5")
          assertThat(reference.cited).containsExactly("docs/", "limits.md")
        })
  }

  @Test
  fun `reports the line of the match rather than where the text block starts`() {
    val delimiter = "\"\"\""
    val source = """
        class A {
          String a = $delimiter
              one
              two
              three
              the README
              $delimiter;
        }
        """.trimIndent()

    assertThat(references(source).map { reference -> reference.location }).containsExactly("A.java:6")
  }

  @Test
  fun `reports a reference on its own line in a file ending lines with a carriage return alone`() {
    val source = "public final class A {\r  /**\r   * one.\r   * see the README.\r   */\r  public int a;\r" +
        "  String b = \"x\"; // and docs/x\r}"

    assertThat(references(source).map { reference -> reference.location })
        .containsExactly("A.java:4", "A.java:7")
  }

  @ParameterizedTest
  @ValueSource(
      strings = [
        "class A {\n  //docs/x\n}",
        "class A {\n  //docs say so\n}",
        "class A {\n  /*docs/x */\n}",
        "class A {\n  /**docs/x */\n  public int a;\n}",
        "class A {\n  /**\n   *docs/x\n   */\n  public int a;\n}",
        "class A {\n  /*\n   **docs say so\n   */\n}",
        "class A {\n  ///docs/x\n  int a;\n}",
        "class A {\n  // one\n  ///docs/x\n  int a;\n}",
        "class A {\n  //*docs/x\n  int a;\n}",
        "class A {\n  /***docs/x */\n}",
        "class A {\n  /*\n\t*docs/x\n   */\n}",
        "class A {\n  /*\n \t\u000c ***docs/x\n   */\n}",
        "class A {\n  /**\n   **docs/x\n   */\n  public int a;\n}",
      ]
  )
  fun `cites docs straight after a comment delimiter`(source: String) {
    assertThat(cited(source)).hasSize(1)
  }

  @Test
  fun `reports a reference in the second of two grouped line comments on its own line, with crlf`() {
    assertThat(references("class A {\r\n  // one\r\n  // see docs/x\r\n  int a;\r\n}").map { reference -> reference.location })
        .containsExactly("A.java:3")
  }

  @Test
  fun `reports a reference below an empty javadoc line on its own line`() {
    val source = "public final class A {\n  /**\n   * one.\n\n   * see docs/x\n   */\n  public int a;\n}"

    assertThat(references(source).map { reference -> reference.location }).containsExactly("A.java:5")
  }

  @Test
  fun `reports a reference below a javadoc line of whitespace alone on its own line`() {
    val source = "public final class A {\n  /**\n   * one.\n   \t\n   **docs/x\n   */\n  public int a;\n}"

    assertThat(references(source).map { reference -> reference.location }).containsExactly("A.java:5")
  }

  @Test
  fun `cites readme only as a whole word`() {
    assertThat(cited(inLineComment("see theREADME and README_FILE"))).isEmpty()
  }

  @Test
  fun `cites readme dot md without any page name given`() {
    assertThat(cited(inLiteral("README.md"), pageNames = emptySet())).containsExactly("README")
  }

  @ParameterizedTest
  @ValueSource(strings = ["see a/docs here", "the x.limits.md file", "the limits.md-old file"])
  fun `reads docs or a page name inside a longer path or name as no citation`(text: String) {
    assertThat(cited(inLineComment(text))).isEmpty()
  }

  @Test
  fun `reports references in line order and each token once per line`() {
    val source = "class A {\n  String a = \"see the README and the README\";\n  // docs/x\n}"

    assertThat(references(source).map { reference -> reference.location to reference.cited })
        .containsExactly("A.java:2" to listOf("README"), "A.java:3" to listOf("docs/"))
  }

  @Test
  fun `reports a unicode escape as a violation of its own`() {
    val source = "class A {\n  /** see \\u0064ocs/x */\n  int a;\n}"

    assertThat(references(source)).singleElement()
        .satisfies({ reference ->
          assertThat(reference.site).isEqualTo(ReferenceSite.UNICODE_ESCAPE)
          assertThat(reference.location).isEqualTo("A.java:2")
        })
  }

  @ParameterizedTest
  @ValueSource(
      strings = [
        "class A {\n  String a = \"see the READ\" + \"ME\";\n}",
        "class A {\n  String a = \"see the READ\"\n      + \"ME\";\n}",
        "class A {\n  String a = \"see the %sME\".formatted(\"READ\");\n}",
        "class A {\n  String a = String.format(\"see the %sME\", \"READ\");\n}",
        "class A {\n  String a = new String(new char[] {'d', 'o', 'c', 's', '/'});\n}",
        "class A {\n  /** see the READ&#77;E. */\n  public int a;\n}",
        "class A {\n  /** see the READ<b></b>ME. */\n  public int a;\n}",
        "class A {\n  /** see the READ{@code ME}. */\n  public int a;\n}",
        "class A {\n  // see ../docs/ for it\n  int a;\n}",
        "class A {\n  // as the documented credential blacklist idiom says\n  int a;\n}",
      ]
  )
  fun `does not see a reference split across tokens, spelled in markup or made by meaning`(source: String) {
    assertThat(references(source))
        .isEmpty()
  }

  @ParameterizedTest
  @ValueSource(
      strings = [
        "class A {\n  // see d\u043ecs/x\n  int a;\n}",
        "class A {\n  // see the R\u0415ADME\n  int a;\n}",
        "class A {\n  // see do\u200bcs/x\n  int a;\n}",
        "class A {\n  // see _docs_ for it\n  int a;\n}",
        "class A {\n  // see github.com/o/warden/tree/main/docs\n  int a;\n}",
      ]
  )
  fun `does not see a homoglyph, an invisible character, a word inside underscores or a url without a scheme`(
      source: String,
  ) {
    assertThat(references(source))
        .isEmpty()
  }
}
