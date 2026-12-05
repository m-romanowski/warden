package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.gradle.testkit.runner.BuildResult
import org.gradle.testkit.runner.GradleRunner
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import java.io.File
import java.nio.charset.Charset

class CommentPolicyPluginFunctionalTest {

  @TempDir
  lateinit var root: File

  private fun write(path: String, text: String, charset: Charset = Charsets.UTF_8) {
    root.resolve(path)
        .apply { parentFile.mkdirs() }
        .writeText(text, charset)
  }

  private fun fixture(moduleBuildScript: String = "") {
    write("settings.gradle", "rootProject.name = 'fixture'\ninclude 'module'\n")
    write(
        "build.gradle",
        """
        plugins {
          id 'java'
          id 'dev.marcinromanowski.warden.comment-policy'
        }
        subprojects {
          apply plugin: 'java'
          apply plugin: 'dev.marcinromanowski.warden.comment-policy'
        }
        """.trimIndent(),
    )
    write("module/build.gradle", moduleBuildScript)
  }

  private fun javaClass(name: String, body: String) =
      "package a.b;\n\nfinal class $name {\n$body\n}\n"

  private fun runner(vararg arguments: String): GradleRunner = GradleRunner.create()
      .withProjectDir(root)
      .withPluginClasspath()
      .withDebug(true)
      .withArguments(*arguments, "--stacktrace")

  private fun succeeds(vararg arguments: String): BuildResult = runner(*arguments).build()

  private fun fails(vararg arguments: String): BuildResult = runner(*arguments).buildAndFail()

  @Test
  fun `reads a java source two packages deep in a subproject and in the root`() {
    fixture()
    write("module/src/main/java/a/b/A.java", javaClass("A", "  String a = \"see the README\";"))
    write("src/main/java/a/b/R.java", javaClass("R", "  String a = \"see the README\";"))

    assertThat(fails(":module:commentPolicyMain").output)
        .contains("module/src/main/java/a/b/A.java:4: string literal cites README")
    assertThat(fails(":commentPolicyMain").output)
        .contains("src/main/java/a/b/R.java:4: string literal cites README")
  }

  @Test
  fun `refuses a literal in a subproject naming a page of the root build`() {
    fixture()
    write("docs/sub/deep.md", "# deep\n")
    write("CONTRIBUTING.md", "# contributing\n")
    write(
        "module/src/main/java/a/b/A.java",
        javaClass("A", "  String a = \"see deep.md\";\n  String b = \"see CONTRIBUTING.md\";"),
    )

    assertThat(fails(":module:commentPolicyMain").output)
        .contains("module/src/main/java/a/b/A.java:4: string literal cites deep.md")
        .contains("module/src/main/java/a/b/A.java:5: string literal cites CONTRIBUTING.md")
  }

  @Test
  fun `keeps a subproject comment whose fingerprint the root ledger approves`() {
    fixture()
    val source = javaClass("A", "  // a kept claim\n  int a;")
    write("module/src/main/java/a/b/A.java", source)

    assertThat(fails(":module:commentPolicyMain").output).contains("module/src/main/java/a/b/A.java:4: line")

    val fingerprint = CommentScanner.commentsIn(source)
        .single()
        .fingerprint
    write("config/comment-policy-approved.txt", "$fingerprint  kept for this test\n")

    succeeds(":module:commentPolicyMain")
  }

  @Test
  fun `refuses exported javadoc of nine prose lines and keeps one of eight`() {
    fixture()
    val eight = (1..8).joinToString("\n") { line -> "   * line $line." }
    write("module/src/main/java/a/b/E.java", "package a.b;\n\n/**\n$eight\n */\npublic final class E {\n}\n")

    succeeds(":module:commentPolicyMain")

    write("module/src/main/java/a/b/E.java", "package a.b;\n\n/**\n$eight\n   * line 9.\n */\npublic final class E {\n}\n")

    assertThat(fails(":module:commentPolicyMain").output)
        .contains("module/src/main/java/a/b/E.java:3: javadoc, 9 lines, exported javadoc over the 8 line budget")
  }

  @Test
  fun `makes check run the policy task of every source set`() {
    fixture("sourceSets { probe }\n")

    assertThat(succeeds("check", "--dry-run").output)
        .contains(":commentPolicyMain SKIPPED")
        .contains(":module:commentPolicyMain SKIPPED")
        .contains(":module:commentPolicyTest SKIPPED")
        .contains(":module:commentPolicyProbe SKIPPED")
  }

  @Test
  fun `checks a source set added after the plugin was applied`() {
    fixture("sourceSets { probe }\n")
    write("module/src/probe/java/a/b/P.java", javaClass("P", "  String a = \"see the README\";"))

    assertThat(fails(":module:commentPolicyProbe").output)
        .contains("module/src/probe/java/a/b/P.java:4: string literal cites README")
  }

  @Test
  fun `covers a project that applies java-base and declares its own source set`() {
    write("settings.gradle", "rootProject.name = 'fixture'\n")
    write(
        "build.gradle",
        "plugins {\n  id 'java-base'\n  id 'dev.marcinromanowski.warden.comment-policy'\n}\nsourceSets { custom }\n",
    )
    write("src/custom/java/a/b/C.java", javaClass("C", "  String a = \"see the README\";"))

    assertThat(fails("commentPolicyCustom").output).contains("src/custom/java/a/b/C.java:4: string literal cites README")
  }

  @Test
  fun `reads a java source directory configured away from the convention`() {
    fixture("sourceSets.main.java.srcDirs = ['code']\n")
    write("module/code/a/b/A.java", javaClass("A", "  String a = \"see the README\";"))

    assertThat(fails(":module:commentPolicyMain").output).contains("module/code/a/b/A.java:4: string literal cites README")
  }

  @Test
  fun `refuses a source in a language the scanner does not read, wherever its directory is configured`() {
    fixture("apply plugin: 'groovy'\nsourceSets.main.groovy.srcDirs = ['elsewhere']\n")
    write("module/elsewhere/a/b/B.groovy", "package a.b\nclass B {}\n")

    assertThat(fails(":module:commentPolicyMain").output)
        .contains("1 files the comment policy does not read")
        .contains("module/elsewhere/a/b/B.groovy")
  }

  @ParameterizedTest
  @ValueSource(strings = ["kotlin/a/b/C.kt", "groovy/a/b/C.groovy", "scala/a/b/C.scala"])
  fun `refuses a source under its source set's conventional directory for another language`(path: String) {
    fixture()
    write("module/src/test/$path", "package a.b\n")

    assertThat(fails(":module:commentPolicyTest").output).contains("module/src/test/$path")
  }

  @Test
  fun `refuses a resource kept in a java source directory, even one the source set excludes`() {
    fixture("sourceSets.main.java.exclude('**/*.properties')\n")
    write("module/src/main/java/a/b/app.properties", "key=value\n")

    assertThat(fails(":module:commentPolicyMain").output)
        .contains("module/src/main/java/a/b/app.properties")
        .contains("move it to the source set's resources directory")
  }

  @Test
  fun `refuses a kotlin file inside a java source directory`() {
    fixture()
    write("module/src/main/java/a/b/K.kt", "package a.b\n\nclass K\n")

    assertThat(fails(":module:commentPolicyMain").output).contains("module/src/main/java/a/b/K.kt")
  }

  @Test
  fun `lists the files it does not read in path order`() {
    fixture("apply plugin: 'groovy'\nsourceSets.main.groovy.srcDirs = ['a-elsewhere']\n")
    write("module/src/main/java/a/b/z.txt", "z\n")
    write("module/a-elsewhere/a/b/B.groovy", "package a.b\n")

    assertThat(fails(":module:commentPolicyMain").output)
        .contains("  - module/a-elsewhere/a/b/B.groovy\n  - module/src/main/java/a/b/z.txt")
  }

  @Test
  fun `leaves a file gradle excludes by default in a java source directory unread`() {
    fixture()
    write("module/src/main/java/a/b/A.java", javaClass("A", "  int a;"))
    write("module/src/main/java/a/b/notes.txt~", "see the README\n")
    write("module/src/main/java/a/b/.gitattributes", "see the README\n")

    assertThat(succeeds(":module:commentPolicyMain").output)
        .contains("commentPolicyMain: 1 sources within the comment policy")
  }

  @Test
  fun `accepts a resource in the source set's resources directory`() {
    fixture()
    write("module/src/main/resources/a/b/app.properties", "key=value\n")

    succeeds(":module:commentPolicyMain")
  }

  @Test
  fun `refuses a resources directory that overlaps a java source directory`() {
    fixture("sourceSets.main.resources.srcDirs = ['src/main/java']\n")
    write("module/src/main/java/a/b/A.java", javaClass("A", "  int a;"))

    assertThat(fails(":module:commentPolicyMain").output)
        .contains("resources directory module/src/main/java overlaps the Java source directory module/src/main/java")
  }

  @Test
  fun `refuses a java source the compile task compiles from outside the source set's java directories`() {
    fixture("tasks.named('compileJava') { source('extra') }\n")
    write("module/src/main/java/a/b/A.java", javaClass("A", "  int a;"))
    write("module/extra/a/b/X.java", javaClass("X", "  int x;"))

    assertThat(fails(":module:commentPolicyMain").output)
        .contains("1 Java files the compile task compiles and the comment policy did not read")
        .contains("  - module/extra/a/b/X.java")
  }

  @Test
  fun `reads a package-info file like any other java source`() {
    fixture()
    write("module/src/main/java/a/b/package-info.java", "/** see the README */\npackage a.b;\n")

    assertThat(fails(":module:commentPolicyMain").output)
        .contains("module/src/main/java/a/b/package-info.java:1: javadoc cites README")
  }

  @Test
  fun `leaves a java source generated under the build directory unread`() {
    fixture(
        """
        def generate = tasks.register('generate') {
          def out = layout.buildDirectory.dir('gen-src')
          outputs.dir(out)
          doLast {
            def file = out.get().file('a/b/G.java').asFile
            file.parentFile.mkdirs()
            file.text = 'package a.b;\n\nfinal class G {\n  String a = "see the README";\n}\n'
            out.get().file('a/b/notes.txt').asFile.text = 'x'
          }
        }
        sourceSets.main.java.srcDir(generate)
        """.trimIndent(),
    )
    write("module/src/main/java/a/b/A.java", javaClass("A", "  int a;"))

    assertThat(succeeds(":module:generate", ":module:commentPolicyMain").output)
        .contains("commentPolicyMain: 1 sources within the comment policy")
  }

  @Test
  fun `reads a java source in the encoding its compile task declares`() {
    fixture("tasks.named('compileJava') { options.encoding = 'UTF-16' }\n")
    write("module/src/main/java/a/b/U.java", javaClass("U", "  String a = \"see the README\";"), Charsets.UTF_16)

    assertThat(fails(":module:commentPolicyMain").output)
        .contains("module/src/main/java/a/b/U.java:4: string literal cites README")
  }

  @Test
  fun `lists the references of two files in path order`() {
    fixture("sourceSets.main.java.srcDirs = ['z-code', 'a-code']\n")
    write("module/z-code/a/b/Z.java", javaClass("Z", "  String a = \"see the README\";"))
    write("module/a-code/a/b/A.java", javaClass("A", "  String a = \"see the README\";"))

    assertThat(fails(":module:commentPolicyMain").output)
        .contains(
            "  - module/a-code/a/b/A.java:4: string literal cites README\n" +
                "  - module/z-code/a/b/Z.java:4: string literal cites README"
        )
  }

  @Test
  fun `stores the configuration cache and reuses it`() {
    fixture()
    write("module/src/main/java/a/b/A.java", javaClass("A", "  int a;"))

    val first = succeeds("check", "--configuration-cache")
    val second = succeeds("check", "--configuration-cache")

    assertThat(first.output).contains("Configuration cache entry stored")
    assertThat(second.output).contains("Reusing configuration cache")
  }
}
