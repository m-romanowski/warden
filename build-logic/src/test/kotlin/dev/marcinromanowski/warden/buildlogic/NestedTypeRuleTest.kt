package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.util.concurrent.TimeUnit

class NestedTypeRuleTest {

  @TempDir
  lateinit var root: File

  private val rule = "[mainNestedTypeOwnFile]"

  private val admitted = mapOf(
      "StaticWitness" to "  static final class Witness {\n\n    private Witness() {\n    }\n  }\n",
      "InnerWitness" to "  final class Witness {\n\n    private Witness() {\n    }\n  }\n",
      "TwoPrivateConstructors" to
          "  static final class Witness {\n\n    private Witness() {\n    }\n\n    private Witness(int value) {\n    }\n  }\n",
  )

  private val refused = mapOf(
      "NotFinal" to "  static class Witness {\n\n    private Witness() {\n    }\n  }\n",
      "PackageConstructor" to "  static final class Witness {\n\n    Witness() {\n    }\n  }\n",
      "NoConstructor" to "  static final class Witness {\n\n    int value;\n  }\n",
      "OneWiderConstructor" to
          "  static final class Witness {\n\n    private Witness() {\n    }\n\n    Witness(int value) {\n    }\n  }\n",
      "Interface" to "  interface Witness {\n  }\n",
      "Enumeration" to "  enum Witness {\n    ONE\n  }\n",
      "Record" to "  record Witness(int value) {\n  }\n",
      "Annotation" to "  @interface Witness {\n  }\n",
      "LocalClass" to "  void method() {\n    class Witness {\n    }\n  }\n",
      "InsideaWitness" to
          "  static final class Witness {\n\n    private Witness() {\n    }\n\n    static class Inner {\n    }\n  }\n",
  )

  @Test
  fun `admits a nested final class whose constructors are all private`() {
    assertThat(hitsPerFixture(admitted)).containsOnlyKeys(admitted.keys).allSatisfy { _, hits -> assertThat(hits).isZero() }
  }

  @Test
  fun `refuses every other nested type`() {
    assertThat(hitsPerFixture(refused)).containsOnlyKeys(refused.keys).allSatisfy { _, hits -> assertThat(hits).isEqualTo(1) }
  }

  private fun hitsPerFixture(fixtures: Map<String, String>): Map<String, Int> {
    val sources = root.resolve("src/main/java/fx").apply { mkdirs() }
    val files = fixtures.map { (name, body) ->
      sources.resolve("Outer$name.java").apply {
        writeText("package fx;\n\nfinal class Outer$name {\n\n$body\n}\n")
      }
    }
    val output = root.resolve("checkstyle.txt")
    val java = File(System.getProperty("java.home"), "bin/java").path
    val command = listOf(java, "-cp", System.getProperty("fixture.checkstyle.libraries"), "com.puppycrawl.tools.checkstyle.Main",
        "-c", System.getProperty("fixture.checkstyle.config")) + files.map(File::getPath)
    val checkstyle = ProcessBuilder(command).redirectErrorStream(true).redirectOutput(output).start()
    check(checkstyle.waitFor(2, TimeUnit.MINUTES)) { "checkstyle did not end within two minutes" }
    val lines = output.readLines()
    check(lines.none { line -> line.startsWith("[ERROR]") || line.contains("Exception") }) { lines.joinToString("\n") }
    return fixtures.keys.associateWith { name -> lines.count { line -> line.contains("Outer$name.java:") && line.endsWith(rule) } }
  }
}
