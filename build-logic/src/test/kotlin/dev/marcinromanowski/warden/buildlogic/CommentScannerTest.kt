package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class CommentScannerTest {

  @Test
  fun `reads a line comment as one block and counts its lines`() {
    val comments = CommentScanner.commentsIn(
        """
        class A {
          // one
          // two
          int a = 1;
        }
        """.trimIndent()
    )

    assertThat(comments).singleElement()
        .satisfies({ comment ->
          assertThat(comment.kind).isEqualTo(CommentKind.LINE)
          assertThat(comment.startLine).isEqualTo(2)
          assertThat(comment.lineCount).isEqualTo(2)
        })
  }

  @Test
  fun `separates two line comments that are not adjacent`() {
    val comments = CommentScanner.commentsIn(
        """
        class A {
          // one
          int a = 1;
          // two
          int b = 2;
        }
        """.trimIndent()
    )

    assertThat(comments).hasSize(2)
    assertThat(comments.map { comment -> comment.lineCount }).containsExactly(1, 1)
  }

  @Test
  fun `tells javadoc from a plain block comment`() {
    val comments = CommentScanner.commentsIn(
        """
        class A {
          /** doc */
          public int a() { return 1; }
          /* plain */
          private int b() { return 2; }
        }
        """.trimIndent()
    )

    assertThat(comments.map { comment -> comment.kind })
        .containsExactly(CommentKind.JAVADOC, CommentKind.BLOCK)
  }

  @Test
  fun `knows whether the next declaration is reachable by a caller`() {
    val comments = CommentScanner.commentsIn(
        """
        public final class A {
          /** exported */
          @Override
          public int a() { return 1; }
          /** internal */
          int b() { return 2; }
        }
        """.trimIndent()
    )

    assertThat(comments.map { comment -> comment.precedesExportedDeclaration })
        .containsExactly(true, false)
  }

  @Test
  fun `counts an interface member as reachable by a caller`() {
    val comments = CommentScanner.commentsIn(
        """
        public interface A {
          /** what a caller calls. */
          int a();
        }
        """.trimIndent()
    )

    assertThat(comments).singleElement()
        .satisfies({ comment -> assertThat(comment.precedesExportedDeclaration).isTrue() })
  }

  @Test
  fun `counts an enum constant as reachable by a caller`() {
    val comments = CommentScanner.commentsIn(
        """
        public enum A {
          /** the first. */
          FIRST,
          /** the second. */
          SECOND;
        }
        """.trimIndent()
    )

    assertThat(comments.map { comment -> comment.precedesExportedDeclaration })
        .containsExactly(true, true)
  }

  @Test
  fun `counts the last enum constant as reachable, it carries no trailing separator`() {
    val comments = CommentScanner.commentsIn(
        """
        public enum A implements B {
          /** the first. */
          FIRST,
          /** the last. */
          LAST
        }
        """.trimIndent()
    )

    assertThat(comments.map { comment -> comment.precedesExportedDeclaration })
        .containsExactly(true, true)
  }

  @Test
  fun `counts an annotated functional interface and its method as reachable`() {
    val comments = CommentScanner.commentsIn(
        """
        package a;

        /** the type. */
        @FunctionalInterface
        public interface A {

          /** what a caller calls. */
          int a() throws B;
        }
        """.trimIndent()
    )

    assertThat(comments.map { comment -> comment.precedesExportedDeclaration })
        .containsExactly(true, true)
  }

  @Test
  fun `counts a public member of a package private class as unreachable`() {
    val comments = CommentScanner.commentsIn(
        """
        final class A {
          /** public here reaches no caller, the type is package private. */
          public int a() { return 1; }
        }
        """.trimIndent()
    )

    assertThat(comments).singleElement()
        .satisfies({ comment -> assertThat(comment.precedesExportedDeclaration).isFalse() })
  }

  @Test
  fun `counts nothing in a package private type as reachable`() {
    val comments = CommentScanner.commentsIn(
        """
        interface A {
          /** nobody outside the package calls this. */
          int a();
        }
        """.trimIndent()
    )

    assertThat(comments).singleElement()
        .satisfies({ comment -> assertThat(comment.precedesExportedDeclaration).isFalse() })
  }

  @Test
  fun `counts a private member of a public class as unreachable`() {
    val comments = CommentScanner.commentsIn(
        """
        public final class A {
          /** an implementation note wearing a jacket. */
          private int a() { return 1; }
          /** the caller's own method. */
          public int b() { return 2; }
        }
        """.trimIndent()
    )

    assertThat(comments.map { comment -> comment.precedesExportedDeclaration })
        .containsExactly(false, true)
  }

  @Test
  fun `counts the javadoc on a public type as reachable and on a package private type as not`() {
    val exported = CommentScanner.commentsIn(
        """
        /** the type. */
        public final class A {
        }
        """.trimIndent()
    )
    val internal = CommentScanner.commentsIn(
        """
        /** the type. */
        final class A {
        }
        """.trimIndent()
    )

    assertThat(exported.single().precedesExportedDeclaration).isTrue()
    assertThat(internal.single().precedesExportedDeclaration).isFalse()
  }

  @Test
  fun `counts javadoc on an unqualified record member as unreachable`() {
    val comments = CommentScanner.commentsIn(
        """
        public record A(int a) {
          /** what a caller calls. */
          int doubled() { return a * 2; }
        }
        """.trimIndent()
    )

    assertThat(comments).singleElement()
        .satisfies({ comment -> assertThat(comment.precedesExportedDeclaration).isFalse() })
  }

  @Test
  fun `reads nothing out of a string literal, a char literal or a text block`() {
    val comments = CommentScanner.commentsIn(
        """
        class A {
          String a = "// not a comment";
          String b = "/* not a comment */";
          char c = '"';
          String d = ""${'"'}
              // not a comment
              /* not a comment */
              ""${'"'};
          String e = "a \" // still the string";
        }
        """.trimIndent()
    )

    assertThat(comments)
        .isEmpty()
  }

  @Test
  fun `counts the lines of a block comment that spans several`() {
    val comments = CommentScanner.commentsIn(
        """
        class A {
          /**
           * one
           * two
           */
          public int a() { return 1; }
        }
        """.trimIndent()
    )

    assertThat(comments).singleElement()
        .satisfies({ comment -> assertThat(comment.lineCount).isEqualTo(4) })
  }

  @Test
  fun `gives one fingerprint to the same text laid out differently and another to edited text`() {
    val first = CommentScanner.commentsIn("class A {\n  /**\n   * the claim\n   */\n  public int a;\n}")
    val reflowed = CommentScanner.commentsIn("class A {\n  /** the claim */\n  public int a;\n}")
    val edited = CommentScanner.commentsIn("class A {\n  /** the claim, revised */\n  public int a;\n}")

    assertThat(first.single().fingerprint)
        .isEqualTo(reflowed.single().fingerprint)
    assertThat(edited.single().fingerprint)
        .isNotEqualTo(first.single().fingerprint)
  }

  @Test
  fun `survives an unterminated block comment`() {
    val comments = CommentScanner.commentsIn("class A {\n  /* never closed\n")

    assertThat(comments).singleElement()
        .satisfies({ comment -> assertThat(comment.kind).isEqualTo(CommentKind.BLOCK) })
  }

  @Test
  fun `groups two adjacent line comments into one whatever literal sits between them`() {
    val comments = CommentScanner.commentsIn("class A {\n  // one\n  String s = \"x\"; // two\n  int a;\n}")

    assertThat(comments).singleElement()
        .satisfies({ comment ->
          assertThat(comment.startLine).isEqualTo(2)
          assertThat(comment.lineCount).isEqualTo(2)
          assertThat(comment.fingerprint).isEqualTo("8ab63e29a4ba")
        })
  }

  @Test
  fun `reads a string literal's value the way javac decodes it`() {
    val literals = CommentScanner.literalsIn("""class A { String a = "tab\there \"quoted\" \101"; }""")

    assertThat(literals).singleElement()
        .satisfies({ literal ->
          assertThat(literal.kind).isEqualTo(LiteralKind.STRING)
          assertThat(literal.startLine).isEqualTo(1)
          assertThat(literal.value).isEqualTo("tab\there \"quoted\" A")
        })
  }

  @Test
  fun `reads a text block stripped of its indentation and joined at a line continuation`() {
    val delimiter = "\"\"\""
    val literals = CommentScanner.literalsIn(
        """
        class A {
          String a = $delimiter
              first
              see the READ\
              ME
                indented
              $delimiter;
        }
        """.trimIndent()
    )

    assertThat(literals).singleElement()
        .satisfies({ literal ->
          assertThat(literal.kind).isEqualTo(LiteralKind.TEXT_BLOCK)
          assertThat(literal.value).isEqualTo("first\nsee the README\n  indented\n")
          assertThat(literal.lineAt(literal.value.indexOf("README"))).isEqualTo(4)
          assertThat(literal.lineAt(literal.value.indexOf("indented")))
              .isEqualTo(6)
        })
  }

  @Test
  fun `places a line break after the decoded length of its line, escapes included`() {
    val delimiter = "\"\"\""
    val literals = CommentScanner.literalsIn(
        "class A {\n  String a = $delimiter\n      a\\tb\\tc\\td\n      README\n      $delimiter;\n}"
    )

    assertThat(literals).singleElement()
        .satisfies({ literal ->
          assertThat(literal.value).isEqualTo("a\tb\tc\td\nREADME\n")
          assertThat(literal.lineAt(literal.value.indexOf("README"))).isEqualTo(4)
          assertThat(literal.lineAt(literal.value.indexOf("README") - 1)).isEqualTo(3)
        })
  }

  @Test
  fun `reads no literal out of a char literal or a comment`() {
    val literals = CommentScanner.literalsIn(
        """
        class A {
          char c = '"';
          // "in a line comment"
          /* "in a block comment" */
          /** "in javadoc" */
          int a;
        }
        """.trimIndent()
    )

    assertThat(literals).isEmpty()
  }

  @Test
  fun `finds every unicode escape javac decodes and no escaped backslash before a u`() {
    val lines = CommentScanner.unicodeEscapeLines(
        """
        class A {
          /** \u0064ocs */
          String a = "C:\\users";
          String b = "\\\uuu0041";
        }
        """.trimIndent()
    )

    assertThat(lines)
        .containsExactly(2, 4)
  }

  @Test
  fun `counts a carriage return alone as the end of a line`() {
    val source = "class A {\r  int a;\r  // one\r  String b = \"x\";\r}"

    assertThat(CommentScanner.commentsIn(source)).singleElement()
        .satisfies({ comment ->
          assertThat(comment.startLine).isEqualTo(3)
          assertThat(comment.text).isEqualTo("// one")
        })
    assertThat(CommentScanner.literalsIn(source).map { literal -> literal.startLine }).containsExactly(4)
  }

  @Test
  fun `ends an unterminated string literal at a carriage return alone`() {
    val comments = CommentScanner.commentsIn("class A {\r  String a = \"open\r  // one\r}")

    assertThat(comments.map { comment -> comment.startLine to comment.text }).containsExactly(3 to "// one")
  }

  @Test
  fun `knows which declaration a javadoc precedes in a file ending lines with a carriage return alone`() {
    val source = "final class A {\r  /**\r   * a.\r   */\r  public int a;\r}\r" +
        "public final class B {\r  /** b. */\r  public int b;\r}\r"

    assertThat(CommentScanner.commentsIn(source).map { comment -> comment.precedesExportedDeclaration })
        .containsExactly(false, true)
  }

  @Test
  fun `counts each of the three line terminators once in a file that mixes them`() {
    val delimiter = "\"\"\""
    val source = "class A {\r\n  int a;\r  int b;\n  String c = $delimiter\r    one\r\n    two\n    $delimiter;\r}"

    assertThat(CommentScanner.literalsIn(source)).singleElement()
        .satisfies({ literal ->
          assertThat(literal.value).isEqualTo("one\ntwo\n")
          assertThat(literal.lineAt(literal.value.indexOf("two"))).isEqualTo(6)
        })
  }
}
