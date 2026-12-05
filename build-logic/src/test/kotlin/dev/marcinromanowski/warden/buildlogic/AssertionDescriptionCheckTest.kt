package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.io.StringWriter
import javax.tools.ToolProvider

class AssertionDescriptionCheckTest {

  @TempDir
  lateinit var root: File

  private val libraries = System.getProperty("java.class.path").split(File.pathSeparator).map(::File)

  private val described = "assertThat(1).as(\"d\").isEqualTo(1);"

  private fun compiled(into: File, statement: String = described): File {
    val source = root.resolve("src/test/java/fx/Probe.java")
        .apply { parentFile.mkdirs() }
        .apply {
          writeText(
              "package fx;\n\nimport static org.assertj.core.api.Assertions.assertThat;\n\nclass Probe {\n" +
                  "  void probe() {\n    $statement\n  }\n}\n",
          )
        }
    val javac = ToolProvider.getSystemJavaCompiler()
    val diagnostics = StringWriter()
    javac.getStandardFileManager(null, null, Charsets.UTF_8).use { manager ->
      val compiled = javac.getTask(
          diagnostics,
          manager,
          null,
          listOf("-d", into.path, "-classpath", System.getProperty("java.class.path"), "-proc:none", "-nowarn"),
          null,
          manager.getJavaFileObjectsFromFiles(listOf(source)),
      ).call()
      if (!compiled) {
        throw IllegalStateException(diagnostics.toString())
      }
    }
    return into
  }

  private fun jarOf(classes: File, jar: File): File {
    jar.parentFile.mkdirs()
    java.util.zip.ZipOutputStream(jar.outputStream()).use { zip ->
      classes.walkTopDown().filter(File::isFile).forEach { file ->
        zip.putNextEntry(java.util.zip.ZipEntry(file.relativeTo(classes).invariantSeparatorsPath))
        zip.write(file.readBytes())
      }
    }
    return jar
  }

  private fun failureFor(classes: List<File>, classpath: List<File> = libraries) =
      AssertionDescriptionCheck.failureFor(":fx:test", classes, classpath, root, listOf(root.resolve("src/test/java")))

  private fun refusalOf(site: String) =
      ":fx:test refuses 1 assertion description:\n  - $site: org.assertj.core.api.AbstractObjectAssert.as\n\n" +
          "Say what is tested in the test's name, and let the assertion carry its own evidence." +
          " Remove the description, and assert on the value whose failure shows what went wrong."

  @Test
  fun `names each site at its source file under the build root, and what to do`() {
    val classes = compiled(root.resolve("build/classes/java/test"))

    assertThat(failureFor(listOf(classes))).isEqualTo(refusalOf("src/test/java/fx/Probe.java:7"))
  }

  @Test
  fun `refuses a class that calls a type the task cannot read, and deletes it`() {
    val classes = compiled(root.resolve("build/classes/java/test"))

    assertThat(failureFor(listOf(classes), emptyList())).isEqualTo(
        ":fx:test cannot decide what these classes call, so it refuses them rather than pass them:\n" +
            "  - cannot read org/assertj/core/api/AbstractIntegerAssert, which fx/Probe calls as on\n" +
            "  - cannot read org/assertj/core/api/AbstractIntegerAssert, which fx/Probe calls isEqualTo on\n" +
            "  - cannot read org/assertj/core/api/Assertions, which fx/Probe calls assertThat on",
    )
    assertThat(classes.resolve("fx/Probe.class")).doesNotExist()
  }

  @Test
  fun `reads every class directory a compile task hands it`() {
    val main = compiled(root.resolve("build/classes/java/main"))

    assertThat(failureFor(listOf(main), libraries + main)).isEqualTo(refusalOf("src/test/java/fx/Probe.java:7"))
  }

  @Test
  fun `only looks up what the classpath holds beside the compiled classes`() {
    val jar = jarOf(compiled(root.resolve("build/classes/java/helpers")), root.resolve("build/libs/helpers.jar"))

    assertThat(failureFor(emptyList(), libraries + jar)).isNull()
  }

  @Test
  fun `names a classpath archive it cannot open, and passes over a classpath file that is none`() {
    val notes = root.resolve("build/notes.txt").apply { parentFile.mkdirs() }.apply { writeText("not an archive") }
    val looked = root.resolve("libs/notes.txt").apply { parentFile.mkdirs() }.apply { writeText("not an archive") }
    val broken = root.resolve("libs/broken.jar").apply { writeText("PK not a jar") }

    assertThat(failureFor(listOf(notes), libraries + looked + broken)).isEqualTo(
        ":fx:test cannot decide what these classes call, so it refuses them rather than pass them:\n" +
            "  - cannot read libs/broken.jar: zip END header not found",
    )
  }

  @Test
  fun `deletes each class it refuses, so a test task run without the compile cannot run it, and keeps the rest`() {
    val clean = compiled(root.resolve("build/clean"), "assertThat(1).isEqualTo(1);")
    val classes = compiled(root.resolve("build/classes/java/test"))
    clean.resolve("fx/Probe.class").copyTo(classes.resolve("fx/Kept.class"))

    assertThat(failureFor(listOf(classes))).isEqualTo(refusalOf("src/test/java/fx/Probe.java:7"))
    assertThat(classes.resolve("fx/Probe.class")).doesNotExist()
    assertThat(classes.resolve("fx/Kept.class")).isFile()
  }
}
