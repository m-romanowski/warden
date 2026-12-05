package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File

class AssertionDescriptionScriptFunctionalTest {

  @TempDir
  lateinit var root: File

  private val script = File(System.getProperty("fixture.assertion.script")).invariantSeparatorsPath

  private fun quoted(paths: List<String>): String = paths.joinToString(", ") { path -> "'$path'" }

  private val libraries = quoted(System.getProperty("fixture.test.libraries").split(File.pathSeparator))

  private val scanner = quoted(
      System.getProperty("java.class.path").split(File.pathSeparator).filter { entry -> File(entry).exists() },
  )

  private fun write(path: String, text: String) {
    root.resolve(path)
        .apply { parentFile.mkdirs() }
        .writeText(text)
  }

  private fun fixture(extraBuildScript: String = "") {
    write("settings.gradle", "rootProject.name = 'fixture'\n")
    write(
        "build.gradle",
        """
        plugins {
          id 'java'
        }
        apply from: '$script'
        dependencies {
          assertionDescriptionScanner files($scanner)
          implementation files($libraries)
          testImplementation files($libraries)
        }
        tasks.withType(Test).configureEach {
          useJUnitPlatform()
        }
        """.trimIndent() + "\n" + extraBuildScript,
    )
  }

  private fun classIn(sourceSet: String, name: String, statement: String) {
    write(
        "src/$sourceSet/java/fx/$name.java",
        "package fx;\n\nimport static org.assertj.core.api.Assertions.assertThat;\n\npublic class $name {\n" +
            "  @org.junit.jupiter.api.Test public void holds() {\n    $statement\n  }\n}\n",
    )
  }

  private fun run(vararg arguments: String): GradleRunner = GradleRunner.create()
      .withProjectDir(root)
      .withArguments(*arguments, "--stacktrace")

  private fun refusedSitesIn(output: String): List<String> =
      output.lines().filter { line -> line.startsWith("  - ") && ": " in line }

  @Test
  fun `refuses a description in a test class, and passes and runs the class without one`() {
    fixture()
    classIn("test", "DescribedTest", "assertThat(1).as(\"one\").isEqualTo(1);")

    assertThat(refusedSitesIn(run("test").buildAndFail().output))
        .containsExactly("  - src/test/java/fx/DescribedTest.java:7: org.assertj.core.api.AbstractObjectAssert.as")

    classIn("test", "DescribedTest", "assertThat(1).isEqualTo(1);")

    run("test").build()
    assertThat(root.resolve("build/test-results/test/TEST-fx.DescribedTest.xml")).isFile()
  }

  @Test
  fun `refuses a source set a test task has on its classpath, and leaves one no test task uses to production`() {
    fixture(
        """
        sourceSets {
          create('helpers')
          create('release17')
        }
        dependencies {
          helpersImplementation files($libraries)
          release17Implementation files($libraries)
          testRuntimeOnly sourceSets.helpers.output
        }
        """.trimIndent(),
    )
    classIn("helpers", "Helper", "assertThat(1).as(\"one\").isEqualTo(1);")
    classIn("release17", "Release", "assertThat(1).as(\"one\").isEqualTo(1);")
    classIn("test", "PlainTest", "assertThat(1).isEqualTo(1);")

    val output = run("test", "compileRelease17Java").buildAndFail().output

    assertThat(output).contains(":compileHelpersJava refuses 1 assertion description")
    assertThat(refusedSitesIn(output)).containsExactly("  - src/helpers/java/fx/Helper.java:7: org.assertj.core.api.AbstractObjectAssert.as")

    classIn("helpers", "Helper", "assertThat(1).isEqualTo(1);")

    run("test", "compileRelease17Java").build()
    assertThat(root.resolve("build/test-results/test/TEST-fx.PlainTest.xml")).isFile()
  }

  @Test
  fun `checks a test source set again when the scanner changes`() {
    fixture()
    classIn("test", "PlainTest", "assertThat(1).isEqualTo(1);")
    assertThat(run("test").build().task(":compileTestJava")?.outcome).isEqualTo(TaskOutcome.SUCCESS)
    assertThat(run("test").build().task(":compileTestJava")?.outcome).isEqualTo(TaskOutcome.UP_TO_DATE)

    root.resolve("scanner-extra/Extra.class").apply { parentFile.mkdirs() }.writeBytes(byteArrayOf(0xca.toByte(), 0xfe.toByte()))
    root.resolve("build.gradle").appendText("\ndependencies {\n  assertionDescriptionScanner files('scanner-extra')\n}\n")

    assertThat(run("test").build().task(":compileTestJava")?.outcome).isEqualTo(TaskOutcome.SUCCESS)
  }

  @Test
  fun `checks a source set again once a test task starts to use it`() {
    fixture("sourceSets { create('helpers') }\ndependencies {\n  helpersImplementation files($libraries)\n}\n")
    classIn("helpers", "Helper", "assertThat(1).as(\"one\").isEqualTo(1);")

    assertThat(run("compileHelpersJava").build().task(":compileHelpersJava")?.outcome).isEqualTo(TaskOutcome.SUCCESS)

    root.resolve("build.gradle").appendText("\ndependencies {\n  testRuntimeOnly sourceSets.helpers.output\n}\n")

    assertThat(refusedSitesIn(run("compileHelpersJava").buildAndFail().output))
        .containsExactly("  - src/helpers/java/fx/Helper.java:7: org.assertj.core.api.AbstractObjectAssert.as")
  }

  @Test
  fun `checks at a compile task only the classes it compiled, not a sibling directory of the source set`() {
    fixture(
        """
        def otherClasses = layout.buildDirectory.dir('classes/kotlin/test')
        def copyPrebuilt = tasks.register('copyPrebuilt', Copy) {
          from 'prebuilt'
          into otherClasses
        }
        sourceSets.test.output.classesDirs.from(files(otherClasses).builtBy(copyPrebuilt))
        """.trimIndent(),
    )
    classIn("prebuiltSource", "Prebuilt", "assertThat(1).as(\"one\").isEqualTo(1);")
    classIn("test", "PlainTest", "assertThat(1).isEqualTo(1);")
    val javac = javax.tools.ToolProvider.getSystemJavaCompiler()
    javac.run(null, null, null, "-d", root.resolve("prebuilt").path, "-classpath", System.getProperty("fixture.test.libraries"),
        root.resolve("src/prebuiltSource/java/fx/Prebuilt.java").path)

    run("copyPrebuilt").build()

    assertThat(run("compileTestJava").build().task(":compileTestJava")?.outcome).isEqualTo(TaskOutcome.SUCCESS)
    assertThat(root.resolve("build/classes/kotlin/test/fx/Prebuilt.class")).isFile()
  }

  @Test
  fun `refuses test fixtures the tests depend on`() {
    fixture("apply plugin: 'java-test-fixtures'\ndependencies {\n  testFixturesImplementation files($libraries)\n}\n")
    classIn("testFixtures", "Fixture", "assertThat(1).as(\"one\").isEqualTo(1);")

    assertThat(refusedSitesIn(run("compileTestFixturesJava").buildAndFail().output))
        .containsExactly("  - src/testFixtures/java/fx/Fixture.java:7: org.assertj.core.api.AbstractObjectAssert.as")
  }
}
