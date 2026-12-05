package dev.marcinromanowski.warden.buildlogic

import dev.marcinromanowski.warden.kernelguard.KernelEnvironment
import org.assertj.core.api.Assertions.assertThat
import org.gradle.testkit.runner.BuildResult
import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.Assumptions.assumeFalse
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import java.io.File

class KernelTestsPluginFunctionalTest {

  @TempDir
  lateinit var root: File

  private val machine = mapOf("PATH" to System.getenv("PATH"))

  private val githubHostedRunner = machine + mapOf("GITHUB_ACTIONS" to "true", "RUNNER_ENVIRONMENT" to "github-hosted")

  private fun write(path: String, text: String) {
    root.resolve(path)
        .apply { parentFile.mkdirs() }
        .writeText(text)
  }

  private companion object {
    const val HELPER_BODY =
        "final class TestProcesses {\n  static Process start(String command) throws java.io.IOException {\n" +
            "    return new ProcessBuilder(command).start();\n  }\n}"
  }

  private val libraries = System.getProperty("fixture.test.libraries")
      .split(File.pathSeparator)
      .joinToString(", ") { library -> "'$library'" }

  private fun fixture(extraBuildScript: String = "") {
    write("settings.gradle", "rootProject.name = 'fixture'\n")
    write(
        "build.gradle",
        """
        plugins {
          id 'java'
          id 'dev.marcinromanowski.warden.kernel-tests'
        }
        dependencies {
          testImplementation files($libraries)
        }
        tasks.register('ideLike', JavaExec) {
          classpath = sourceSets.test.runtimeClasspath
          mainClass = 'fx.IdeLikeRunner'
        }
        """.trimIndent() + "\n" + extraBuildScript,
    )
    testClass("PlainTest", "class PlainTest {\n  @Test void plain() {\n    System.out.println(\"processStart=\" + System.getProperty(\"warden.processStart\"));\n  }\n}")
    testClass("KernelClassTest", "@KernelTest\nclass KernelClassTest {\n  @Test void kernel() {}\n}")
    testClass("TaggedBase", "@KernelTest\nabstract class TaggedBase {\n  @Test void fromBase() {}\n}")
    testClass("SubTest", "@KernelTest\nclass SubTest extends TaggedBase {}")
    testClass("KernelContract", "@KernelTest\ninterface KernelContract {\n  @Test default void fromContract() {}\n}")
    testClass("ContractTest", "@KernelTest\nclass ContractTest implements KernelContract {}")
    testClass("OuterTest", "@KernelTest\nclass OuterTest {\n  @Test void outer() {}\n  @Nested class Inner {\n    @Test void inner() {}\n  }\n}")
    testClass("SweepTest", "@KernelTest\n@Tag(\"session-sweep\")\nclass SweepTest {\n  @Test void sweeps() {}\n}")
    testClass(
        "IdeLikeRunner",
        """
        public class IdeLikeRunner {
          public static void main(String[] arguments) {
            var request = org.junit.platform.launcher.core.LauncherDiscoveryRequestBuilder.request()
                .selectors(org.junit.platform.engine.discovery.DiscoverySelectors.selectPackage("fx"))
                .build();
            try (var session = org.junit.platform.launcher.core.LauncherFactory.openSession()) {
              session.getLauncher().execute(request, new org.junit.platform.launcher.TestExecutionListener() {
                @Override
                public void executionFinished(
                    org.junit.platform.launcher.TestIdentifier test,
                    org.junit.platform.engine.TestExecutionResult result) {
                  if (test.isTest()) {
                    System.out.println("RAN " + test.getUniqueId() + " " + result.getStatus());
                  }
                }
              });
            }
          }
        }
        """.trimIndent(),
    )
  }

  private fun testClass(name: String, body: String) {
    write(
        "src/test/java/fx/$name.java",
        "package fx;\n\nimport dev.marcinromanowski.warden.kernelguard.KernelTest;\nimport org.junit.jupiter.api.*;\n\n$body\n",
    )
  }

  private fun inProcess(vararg arguments: String): GradleRunner = GradleRunner.create()
      .withProjectDir(root)
      .withPluginClasspath()
      .withDebug(true)
      .withArguments(*arguments, "--stacktrace")

  private fun forked(environment: Map<String, String>, vararg arguments: String): GradleRunner {
    if (environment["RUNNER_ENVIRONMENT"] != "github-hosted") {
      assumeFalse(File(KernelEnvironment.MARKER).exists())
    }
    return GradleRunner.create()
        .withProjectDir(root)
        .withPluginClasspath()
        .withEnvironment(environment)
        .withArguments(*arguments, "--stacktrace")
  }

  private fun integrationTestClass(name: String, body: String) {
    write(
        "src/integrationTest/java/fx/$name.java",
        "package fx;\n\nimport dev.marcinromanowski.warden.kernelguard.KernelTest;\nimport org.junit.jupiter.api.*;\n\n$body\n",
    )
  }

  private fun classesRunBy(task: String): Set<String> =
      root.resolve("build/test-results/$task")
          .listFiles { file -> file.name.startsWith("TEST-") }
          .orEmpty()
          .map { file -> file.name.removePrefix("TEST-fx.").removeSuffix(".xml") }
          .toSet()

  private fun reportOf(task: String, testClass: String): String =
      root.resolve("build/test-results/$task/TEST-fx.$testClass.xml").readText()

  @Test
  fun `leaves every kernel class out of test on a machine that is neither a guest nor a runner`() {
    fixture()

    forked(machine, "test").build()

    assertThat(classesRunBy("test")).containsExactly("PlainTest")
  }

  @Test
  fun `leaves every kernel class out of test on a github-hosted runner too`() {
    fixture()

    forked(githubHostedRunner, "test").build()

    assertThat(classesRunBy("test")).containsExactly("PlainTest")
  }

  @Test
  fun `leaves every kernel class out of a test task the build registers itself`() {
    fixture(
        """
        tasks.register('extra', Test) {
          testClassesDirs = sourceSets.test.output.classesDirs
          classpath = sourceSets.test.runtimeClasspath
        }
        """.trimIndent(),
    )

    forked(machine, "extra").build()
    assertThat(classesRunBy("extra")).containsExactly("PlainTest")

    forked(githubHostedRunner, "extra").build()
    assertThat(classesRunBy("extra")).containsExactly("PlainTest")
  }

  @Test
  fun `passes a test task whose every class is a kernel class`() {
    fixture()
    root.resolve("src/test/java/fx/PlainTest.java").delete()

    forked(machine, "test").build()

    assertThat(classesRunBy("test")).isEmpty()
  }

  @Test
  fun `runs the session sweep first, alone, and every other kernel class after it, on a github-hosted runner`() {
    fixture()

    val output = forked(githubHostedRunner, "enforcementGate").build().output

    assertThat(classesRunBy("sessionSweepEnforcementGate")).containsExactly("SweepTest")
    assertThat(classesRunBy("kernelEnforcementGate"))
        .containsExactlyInAnyOrder("KernelClassTest", "SubTest", "ContractTest", "OuterTest", "OuterTest\$Inner")
    assertThat(output.indexOf("> Task :sessionSweepEnforcementGate"))
        .isNotNegative()
        .isLessThan(output.indexOf("> Task :kernelEnforcementGate"))
  }

  @Test
  fun `passes a gate in a project that has no kernel class`() {
    fixture()
    listOf("KernelClassTest", "TaggedBase", "SubTest", "KernelContract", "ContractTest", "OuterTest", "SweepTest")
        .forEach { name -> root.resolve("src/test/java/fx/$name.java").delete() }

    forked(githubHostedRunner, "enforcementGate").build()

    assertThat(classesRunBy("kernelEnforcementGate")).isEmpty()
  }

  @Test
  fun `refuses both gates on a machine that is neither a guest nor a runner, naming the provisioning scripts`() {
    fixture()

    val sweep = forked(machine, "sessionSweepEnforcementGate").buildAndFail()
    val kernel = forked(machine, "kernelEnforcementGate").buildAndFail()

    listOf(sweep, kernel).forEach { result ->
      assertThat(result.output)
          .contains("scripts/provision-linux-vm.sh")
          .contains("scripts/provision-macos-vm.sh")
    }
    assertThat(classesRunBy("sessionSweepEnforcementGate")).isEmpty()
    assertThat(classesRunBy("kernelEnforcementGate")).isEmpty()
  }

  @Test
  fun `refuses the gate on a self-hosted runner`() {
    fixture()

    val result = forked(
        machine + mapOf("GITHUB_ACTIONS" to "true", "RUNNER_ENVIRONMENT" to "self-hosted"),
        "kernelEnforcementGate",
    ).buildAndFail()

    assertThat(result.output).contains("scripts/provision-linux-vm.sh")
  }

  @Test
  fun `runs the gate again however recently it passed, and never from the build cache`() {
    fixture()

    val first = forked(githubHostedRunner, "enforcementGate", "--build-cache").build()
    val second = forked(githubHostedRunner, "enforcementGate", "--build-cache").build()

    listOf(first, second).forEach { result ->
      assertThat(result.task(":kernelEnforcementGate")?.outcome).isEqualTo(TaskOutcome.SUCCESS)
      assertThat(result.task(":sessionSweepEnforcementGate")?.outcome).isEqualTo(TaskOutcome.SUCCESS)
    }
  }

  @Test
  fun `tells every test JVM outside a guest to refuse a process start, and leaves one on a runner alone`() {
    fixture()

    forked(machine, "test").build()
    assertThat(reportOf("test", "PlainTest")).contains("processStart=refuse")

    forked(githubHostedRunner, "test", "--rerun").build()
    assertThat(reportOf("test", "PlainTest")).contains("processStart=null")
  }

  @Test
  fun `leaves every kernel class out of a bare JUnit launcher, as an IDE runs one`() {
    fixture()

    val output = forked(machine, "ideLike").build().output

    assertThat(output)
        .contains("RAN [engine:junit-jupiter]/[class:fx.PlainTest]/[method:plain()] SUCCESSFUL")
        .contains("processStart=refuse")
        .doesNotContain("[class:fx.KernelClassTest]")
        .doesNotContain("[class:fx.SubTest]")
        .doesNotContain("[class:fx.ContractTest]")
        .doesNotContain("[class:fx.OuterTest]")
        .doesNotContain("[class:fx.SweepTest]")
  }

  @Test
  fun `refuses to launch a bare JUnit launcher whose runtime classpath lost the guard, before any test runs`() {
    fixture(
        """
        tasks.register('ideLikeWithoutTheGuard', JavaExec) {
          classpath = sourceSets.test.runtimeClasspath.filter { file -> file.name != 'kernel-guard.jar' }
          mainClass = 'fx.IdeLikeRunner'
        }
        """.trimIndent(),
    )

    val output = forked(machine, "ideLikeWithoutTheGuard").buildAndFail().output

    assertThat(output)
        .contains("ServiceConfigurationError")
        .contains("dev.marcinromanowski.warden.kernelguard")
        .doesNotContain("RAN ")
  }

  @Test
  fun `fails discovery on a kernel tag on a method of an untagged class, before its fixtures run`() {
    fixture()
    testClass(
        "MixedTest",
        "class MixedTest {\n  @BeforeAll static void setUp() {\n    System.out.println(\"MIXED-SETUP-RAN\");\n  }\n" +
            "  @Tag(\"kernel\") @Test void kernel() {}\n  @Test void plain() {}\n}",
    )

    val onMachine = forked(machine, "test").buildAndFail()
    val onRunner = forked(githubHostedRunner, "kernelEnforcementGate").buildAndFail()

    listOf(onMachine, onRunner).forEach { result ->
      assertThat(result.output)
          .contains("fx.MixedTest carries the kernel tag below its outermost class")
          .doesNotContain("MIXED-SETUP-RAN")
    }
    assertThat(classesRunBy("test")).doesNotContain("MixedTest")
  }

  @Test
  fun `fails discovery on a kernel tag on a nested class of an untagged class`() {
    fixture()
    testClass(
        "HolderTest",
        "class HolderTest {\n  @Test void plain() {}\n  @Nested @Tag(\"kernel\") class Inner {\n    @Test void inner() {}\n  }\n}",
    )

    val result = forked(machine, "test").buildAndFail()

    assertThat(result.output).contains("fx.HolderTest carries the kernel tag below its outermost class")
  }

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      value = [
        "InheritsTest|class InheritsTest extends TaggedBase {}",
        "ImplementsTest|class ImplementsTest implements KernelContract {}",
        "BareTagTest|@Tag(\"kernel\")\\nclass BareTagTest {\\n  @Test void kernel() {}\\n}",
        "ValueTagTest|@Tag(value = \"kernel\")\\nclass ValueTagTest {\\n  @Test void kernel() {}\\n}",
        "ComposedTest|@Composed\\nclass ComposedTest {\\n  @Test void kernel() {}\\n}",
        "WrappedTest|@Wrapped\\nclass WrappedTest {\\n  @Test void kernel() {}\\n}",
      ],
  )
  fun `fails discovery on a kernel class that does not declare KernelTest itself, even where kernel work is permitted`(
      name: String,
      body: String,
  ) {
    fixture()
    testClass(
        "Composed",
        "@java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)\n@Tag(\"kernel\")\n@interface Composed {}",
    )
    testClass("Wrapped", "@java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)\n@KernelTest\n@interface Wrapped {}")
    testClass(name, body.replace("\\n", "\n"))

    val output = forked(githubHostedRunner, "kernelEnforcementGate").buildAndFail().output

    assertThat(output).contains("fx.$name carries the kernel tag without declaring @KernelTest itself")
    assertThat(classesRunBy("kernelEnforcementGate")).isEmpty()
  }

  @Test
  fun `fails to compile a kernel class where the kernel guard is missing, as an IDE that lost it would`() {
    fixture(
        """
        tasks.register('compileWithoutTheGuard', JavaCompile) {
          source = fileTree('src/test/java') { include 'fx/KernelClassTest.java' }
          classpath = files($libraries)
          destinationDirectory = layout.buildDirectory.dir('without-the-guard')
        }
        """.trimIndent(),
    )

    assertThat(inProcess("compileWithoutTheGuard").buildAndFail().output)
        .contains("package dev.marcinromanowski.warden.kernelguard does not exist")
  }

  @Test
  fun `fails discovery on a kernel tag below class level in a bare JUnit launcher too`() {
    fixture()
    testClass("MethodTaggedTest", "class MethodTaggedTest {\n  @Tag(\"kernel\") @Test void kernel() {}\n}")

    val output = forked(machine, "ideLike").buildAndFail().output

    assertThat(output).contains("fx.MethodTaggedTest carries the kernel tag below its outermost class")
  }

  @Test
  fun `makes enforcementGate run the sweep gate and the kernel gate, sweep first`() {
    fixture()

    assertThat(inProcess("enforcementGate", "--dry-run").build().output)
        .contains(":sessionSweepEnforcementGate SKIPPED\n:kernelEnforcementGate SKIPPED\n:enforcementGate SKIPPED")
  }

  @Test
  fun `stores the configuration cache for the gate and reuses it`() {
    fixture()

    val first = forked(githubHostedRunner, "enforcementGate", "test", "--configuration-cache").build()
    val second = forked(githubHostedRunner, "enforcementGate", "test", "--configuration-cache").build()

    assertThat(first.output).contains("Configuration cache entry stored")
    assertThat(second.output).contains("Reusing configuration cache")
    assertThat(second.task(":kernelEnforcementGate")?.outcome).isEqualTo(TaskOutcome.SUCCESS)
  }

  @Test
  fun `refuses the gate from a reused configuration cache entry on a machine that is neither a guest nor a runner`() {
    fixture()

    forked(githubHostedRunner, "kernelEnforcementGate", "--configuration-cache").build()
    val result: BuildResult = forked(machine, "kernelEnforcementGate", "--configuration-cache").buildAndFail()

    assertThat(result.output)
        .contains("Reusing configuration cache")
        .contains("scripts/provision-linux-vm.sh")
  }

  @Test
  fun `refuses a process start in a test source outside TestProcesses, naming where`() {
    fixture()
    testClass(
        "StartsTest",
        "class StartsTest {\n  @Test void starts() throws Exception {\n    new ProcessBuilder(\"/usr/bin/true\").start();\n  }\n}",
    )

    assertThat(inProcess("processStartPolicyTest").buildAndFail().output)
        .contains("  - src/test/java/fx/StartsTest.java:8: new ProcessBuilder")
  }

  @Test
  fun `runs the process start rule before any test task, so a start outside the helper never runs`() {
    fixtureWithIntegrationTests()
    testClass(
        "StartsTest",
        "class StartsTest {\n  @Test void starts() throws Exception {\n    new ProcessBuilder(\"/usr/bin/true\").start();\n  }\n}",
    )
    integrationTestClass(
        "IntegrationStartsTest",
        "class IntegrationStartsTest {\n  @Test void starts() throws Exception {\n" +
            "    new ProcessBuilder(\"/usr/bin/true\").start();\n  }\n}",
    )

    assertThat(forked(machine, "test").buildAndFail().output)
        .contains("  - src/test/java/fx/StartsTest.java:8: new ProcessBuilder")
    assertThat(forked(machine, "integrationTest").buildAndFail().output)
        .contains("  - src/integrationTest/java/fx/IntegrationStartsTest.java:8: new ProcessBuilder")
    assertThat(classesRunBy("test")).isEmpty()
    assertThat(classesRunBy("integrationTest")).isEmpty()
  }

  @Test
  fun `accepts a process start in the helper the build declares`() {
    fixture("kernelTests { processStartHelpers.from('src/test/java/fx/TestProcesses.java') }\n")
    testClass("TestProcesses", HELPER_BODY)

    assertThat(inProcess("processStartPolicyTest").build().output)
        .contains("processStartPolicyTest: no process start outside src/test/java/fx/TestProcesses.java")
  }

  @Test
  fun `refuses a process start in a TestProcesses the build does not declare`() {
    fixture("kernelTests { processStartHelpers.from('src/test/java/fx/TestProcesses.java') }\n")
    testClass("TestProcesses", HELPER_BODY)
    write("src/test/java/fx/other/TestProcesses.java", "package fx.other;\n\n" + HELPER_BODY + "\n")

    assertThat(inProcess("processStartPolicyTest").buildAndFail().output)
        .contains("1 process starts outside src/test/java/fx/TestProcesses.java:")
        .contains("  - src/test/java/fx/other/TestProcesses.java:5: new ProcessBuilder")
  }

  @Test
  fun `refuses a TestProcesses in a build that declares no helper`() {
    fixture()
    testClass("TestProcesses", HELPER_BODY)

    assertThat(inProcess("processStartPolicyTest").buildAndFail().output)
        .contains("  - src/test/java/fx/TestProcesses.java:8: new ProcessBuilder")
  }

  @Test
  fun `refuses a declared helper that does not exist`() {
    fixture("kernelTests { processStartHelpers.from('src/test/java/fx/Gone.java') }\n")

    assertThat(inProcess("processStartPolicyTest").buildAndFail().output)
        .contains("declares a process start helper that does not exist: src/test/java/fx/Gone.java")
  }


  @Test
  fun `leaves the main sources alone and makes check run the rule over every other source set`() {
    fixture("sourceSets { probe }\n")
    write(
        "src/main/java/fx/Launcher.java",
        "package fx;\n\nfinal class Launcher {\n  Process start() throws Exception {\n" +
            "    return new ProcessBuilder(\"x\").start();\n  }\n}\n",
    )
    write(
        "src/probe/java/fx/Probe.java",
        "package fx;\n\nfinal class Probe {\n  Process start() throws Exception {\n" +
            "    return Runtime.getRuntime().exec(new String[] {\"x\"});\n  }\n}\n",
    )

    assertThat(inProcess("check", "--dry-run").build().output)
        .contains(":processStartPolicyTest SKIPPED")
        .contains(":processStartPolicyProbe SKIPPED")
        .doesNotContain("processStartPolicyMain")
    assertThat(inProcess("processStartPolicyProbe").buildAndFail().output)
        .contains("  - src/probe/java/fx/Probe.java:5: .exec(")
  }

  private fun decoyTest(name: String, vararg tools: String) = decoyTestIn("test", name, *tools)

  private fun declareProcessStartHelper(path: String) {
    root.resolve("build.gradle").appendText("\nkernelTests { processStartHelpers.from('$path') }\n")
  }

  private fun decoyTestIn(sourceSet: String, name: String, vararg tools: String) {
    declareProcessStartHelper("src/$sourceSet/java/fx/$name.java")
    val starts = tools.joinToString("\n") { tool -> "    start(directory, \"$tool\");" }
    write(
        "src/$sourceSet/java/fx/$name.java",
        "package fx;\n\nimport java.nio.file.*;\nimport java.nio.file.attribute.PosixFilePermissions;\n" +
            "import org.junit.jupiter.api.*;\nimport org.junit.jupiter.api.io.TempDir;\n\n" +
            "class $name {\n  @Test void startsDecoys(@TempDir Path directory) throws Exception {\n$starts\n  }\n\n" +
            "  private static void start(Path directory, String name) throws Exception {\n" +
            "    Path decoy = directory.resolve(name);\n" +
            "    Files.writeString(decoy, \"#!/bin/sh\\nexit 0\\n\");\n" +
            "    Files.setPosixFilePermissions(decoy, PosixFilePermissions.fromString(\"rwx------\"));\n" +
            "    new ProcessBuilder(decoy.toString()).start().waitFor();\n  }\n}\n",
    )
  }

  private fun recordingsOf(task: String): List<String> =
      root.resolve("build/process-starts/$task")
          .listFiles()
          .orEmpty()
          .map { file -> file.name }

  @Test
  fun `fails a test task that starts a decoy named like any kernel tool, naming each command`() {
    fixture()
    decoyTest("DecoyTest", "sandbox-exec", "bwrap", "aa-exec", "sudo", "apparmor_parser")

    val output = forked(machine, "test").buildAndFail().output

    listOf("sandbox-exec", "bwrap", "aa-exec", "sudo", "apparmor_parser").forEach { tool ->
      assertThat(output).containsPattern("process-start-\\d+\\.jfr started $tool: /\\S+/$tool\n")
    }
  }

  @Test
  fun `passes a test task whose processes name no kernel tool, and keeps one recording per test JVM`() {
    fixture()
    decoyTest("HarmlessTest", "sudoers", "bwrap2")

    forked(machine, "test").build()

    assertThat(recordingsOf("test")).singleElement().asString().matches("process-start-\\d+\\.jfr")
  }

  @Test
  fun `fails a test task whose JVM wrote no recording`() {
    fixture("tasks.named('test') { jvmArgumentProviders.clear() }\n")

    assertThat(forked(machine, "test").buildAndFail().output).contains(":test left no process-start recording")
  }

  @Test
  fun `fails a test task whose recordings are empty or unreadable, and forgets them on the next run`() {
    fixture()
    testClass(
        "SpoilsTest",
        "class SpoilsTest {\n  @Test void spoils() throws Exception {\n" +
            "    java.nio.file.Path recordings = java.nio.file.Path.of(\"build/process-starts/test\");\n" +
            "    java.nio.file.Files.writeString(recordings.resolve(\"process-start-1.jfr\"), \"\");\n" +
            "    java.nio.file.Files.writeString(recordings.resolve(\"process-start-2.jfr\"), \"not a recording\");\n" +
            "  }\n}",
    )

    assertThat(forked(machine, "test").buildAndFail().output)
        .contains("  - process-start-1.jfr is empty")
        .contains("  - process-start-2.jfr is unreadable")

    root.resolve("src/test/java/fx/SpoilsTest.java").delete()
    forked(machine, "test").build()
    assertThat(recordingsOf("test")).singleElement().asString().matches("process-start-\\d+\\.jfr")
  }

  @Test
  fun `records nothing in either gate, which exists to start kernel tools`() {
    fixture()
    write(
        "src/test/java/fx/KernelClassTest.java",
        "package fx;\n\nimport org.junit.jupiter.api.*;\n\n@dev.marcinromanowski.warden.kernelguard.KernelTest\nclass KernelClassTest {\n" +
            "  @Test void kernel(@org.junit.jupiter.api.io.TempDir java.nio.file.Path directory) throws Exception {\n" +
            "    java.nio.file.Path decoy = directory.resolve(\"sudo\");\n" +
            "    java.nio.file.Files.writeString(decoy, \"#!/bin/sh\\nexit 0\\n\");\n" +
            "    decoy.toFile().setExecutable(true);\n" +
            "    new ProcessBuilder(decoy.toString()).start().waitFor();\n  }\n}\n",
    )
    declareProcessStartHelper("src/test/java/fx/KernelClassTest.java")

    forked(githubHostedRunner, "enforcementGate").build()

    assertThat(classesRunBy("kernelEnforcementGate")).contains("KernelClassTest")
    assertThat(root.resolve("build/process-starts/kernelEnforcementGate")).doesNotExist()
    assertThat(root.resolve("build/process-starts/sessionSweepEnforcementGate")).doesNotExist()
  }

  private fun fixtureWithIntegrationTests(extraBuildScript: String = "") {
    fixture(
        extraBuildScript + "\n" + """
        testing { suites { integrationTest(JvmTestSuite) } }
        ['integrationTestCompileClasspath', 'integrationTestRuntimeClasspath'].each { name ->
          configurations.named(name) {
            exclude group: 'org.junit.jupiter'
            exclude group: 'org.junit.platform'
          }
        }
        dependencies {
          integrationTestImplementation files($libraries)
        }
        """.trimIndent(),
    )
    integrationTestClass(
        "IntegrationPlainTest",
        "class IntegrationPlainTest {\n  @Test void plain() {\n" +
            "    System.out.println(\"processStart=\" + System.getProperty(\"warden.processStart\"));\n  }\n}",
    )
    integrationTestClass("IntegrationKernelTest", "@KernelTest\nclass IntegrationKernelTest {\n  @Test void kernel() {}\n}")
    integrationTestClass(
        "IntegrationSweepTest",
        "@KernelTest\n@Tag(\"session-sweep\")\nclass IntegrationSweepTest {\n  @Test void sweeps() {}\n}",
    )
  }

  @Test
  fun `guards a second JVM test suite as it guards the test suite`() {
    fixtureWithIntegrationTests()

    forked(machine, "integrationTest").build()

    assertThat(classesRunBy("integrationTest")).containsExactly("IntegrationPlainTest")
    assertThat(reportOf("integrationTest", "IntegrationPlainTest")).contains("processStart=refuse")
  }

  @Test
  fun `leaves every kernel class out of a second JVM test suite on a github-hosted runner too`() {
    fixtureWithIntegrationTests()

    forked(githubHostedRunner, "integrationTest").build()

    assertThat(classesRunBy("integrationTest")).containsExactly("IntegrationPlainTest")
  }

  @Test
  fun `gives a second JVM test suite gates of its own, every sweep before every other kernel class`() {
    fixtureWithIntegrationTests()

    val output = forked(githubHostedRunner, "enforcementGate").build().output

    assertThat(classesRunBy("integrationTestSessionSweepEnforcementGate")).containsExactly("IntegrationSweepTest")
    assertThat(classesRunBy("integrationTestKernelEnforcementGate")).containsExactly("IntegrationKernelTest")
    assertThat(classesRunBy("kernelEnforcementGate")).doesNotContain("IntegrationKernelTest")
    val lastSweep = maxOf(
        output.indexOf("> Task :sessionSweepEnforcementGate"),
        output.indexOf("> Task :integrationTestSessionSweepEnforcementGate"),
    )
    val firstKernel = minOf(
        output.indexOf("> Task :kernelEnforcementGate"),
        output.indexOf("> Task :integrationTestKernelEnforcementGate"),
    )
    assertThat(lastSweep).isLessThan(firstKernel)
  }

  @Test
  fun `refuses the gates of a second JVM test suite on a machine that is neither a guest nor a runner`() {
    fixtureWithIntegrationTests()

    val result = forked(machine, "integrationTestKernelEnforcementGate").buildAndFail()

    assertThat(result.output).contains(":integrationTestKernelEnforcementGate starts real sandboxes")
  }

  @Test
  fun `fails a test task the build registers and a second suite's test task, each starting a decoy`() {
    fixtureWithIntegrationTests(
        """
        tasks.register('extra', Test) {
          testClassesDirs = sourceSets.test.output.classesDirs
          classpath = sourceSets.test.runtimeClasspath
        }
        """.trimIndent(),
    )
    decoyTest("DecoyTest", "sudo")
    decoyTestIn("integrationTest", "IntegrationDecoyTest", "bwrap")

    assertThat(forked(machine, "extra").buildAndFail().output)
        .contains(":extra started a kernel tool outside the gate")
        .containsPattern("process-start-\\d+\\.jfr started sudo: /\\S+/sudo\n")
    assertThat(forked(machine, "integrationTest").buildAndFail().output)
        .contains(":integrationTest started a kernel tool outside the gate")
        .containsPattern("process-start-\\d+\\.jfr started bwrap: /\\S+/bwrap\n")
  }

  @Test
  fun `fails a test task whose every class runs in a JVM of its own when one of them starts a decoy`() {
    fixture("tasks.named('test') { forkEvery = 1; maxParallelForks = 2 }\n")
    decoyTest("DecoyTest", "sudo")
    listOf("SlowOneTest", "SlowTwoTest", "SlowThreeTest").forEach { name ->
      testClass(name, "class $name {\n  @Test void slow() throws Exception {\n    Thread.sleep(1000);\n  }\n}")
    }

    val output = forked(machine, "test").buildAndFail().output

    assertThat(output).containsPattern("process-start-\\d+\\.jfr started sudo: /\\S+/sudo\n")
    assertThat(recordingsOf("test"))
        .hasSizeGreaterThan(1)
        .allMatch { name -> name.matches(Regex("process-start-\\d+\\.jfr")) }
  }

  @Test
  fun `fails a test task that starts a kernel tool by its bare name, found first on PATH`() {
    fixture("tasks.named('test') { environment('PATH', file('decoys').absolutePath + File.pathSeparator + System.getenv('PATH')) }\n")
    root.resolve("decoys/sudo").apply {
      parentFile.mkdirs()
      writeText("#!/bin/sh\necho decoy > \"${'$'}(dirname \"${'$'}0\")/ran\"\n")
      setExecutable(true, true)
    }
    testClass(
        "BareNameTest",
        "class BareNameTest {\n  @Test void startsSudoByName() throws Exception {\n" +
            "    java.nio.file.Path decoy = java.nio.file.Path.of(System.getenv(\"PATH\").split(java.io.File.pathSeparator)[0], \"sudo\");\n" +
            "    if (!decoy.getParent().endsWith(\"decoys\") || !java.nio.file.Files.isExecutable(decoy)) {\n" +
            "      throw new IllegalStateException(\"no decoy sudo first on PATH\");\n    }\n" +
            "    new ProcessBuilder(\"sudo\", \"-n\", \"true\").start().waitFor();\n  }\n}",
    )
    declareProcessStartHelper("src/test/java/fx/BareNameTest.java")

    val output = forked(machine, "test").buildAndFail().output

    assertThat(root.resolve("decoys/ran")).exists()
    assertThat(output).containsPattern("process-start-\\d+\\.jfr started sudo: sudo -n true\n")
  }

  @Test
  fun `guards a project that applies only java-base`() {
    write("settings.gradle", "rootProject.name = 'fixture'\n")
    write(
        "build.gradle",
        """
        plugins {
          id 'java-base'
          id 'dev.marcinromanowski.warden.kernel-tests'
        }
        sourceSets { probe }
        dependencies {
          probeImplementation files($libraries)
        }
        tasks.register('probeTest', Test) {
          testClassesDirs = sourceSets.probe.output.classesDirs
          classpath = sourceSets.probe.runtimeClasspath
          useJUnitPlatform()
        }
        """.trimIndent(),
    )
    write(
        "src/probe/java/fx/ProbeTest.java",
        "package fx;\n\nimport org.junit.jupiter.api.*;\n\nclass ProbeTest {\n  @Test void probe() {}\n}\n",
    )

    assertThat(inProcess("probeTest", "--dry-run").build().output)
        .contains(":processStartPolicyProbe SKIPPED")
    assertThat(forked(machine, "probeTest").buildAndFail().output)
        .contains(":probeTest runs tests without the kernel guard on its classpath")
    assertThat(classesRunBy("probeTest")).isEmpty()
  }

  private fun guardJar(name: String, vararg registrations: Pair<String, String>): File {
    val jar = root.resolve("guards/$name.jar").apply { parentFile.mkdirs() }
    java.util.zip.ZipOutputStream(jar.outputStream()).use { zip ->
      zip.putNextEntry(java.util.zip.ZipEntry("META-INF/MANIFEST.MF"))
      zip.write("Manifest-Version: 1.0\n".toByteArray())
      registrations.forEach { (service, provider) ->
        zip.putNextEntry(java.util.zip.ZipEntry("META-INF/services/$service"))
        zip.write("$provider\n".toByteArray())
      }
    }
    return jar
  }

  private fun guardRegistrations(): Map<String, String> =
      root.resolve("build/generated/kernel-guard-services/test/META-INF/services")
          .listFiles()
          .orEmpty()
          .associate { file -> file.name to file.readText().trim() }

  @Test
  fun `copies both of the guard's registrations into the suite's resources`() {
    fixture()

    inProcess("processTestResources").build()

    assertThat(guardRegistrations()).containsExactlyInAnyOrderEntriesOf(
        mapOf(
            "org.junit.platform.launcher.PostDiscoveryFilter" to "dev.marcinromanowski.warden.kernelguard.KernelTestFilter",
            "org.junit.platform.launcher.LauncherSessionListener" to "dev.marcinromanowski.warden.kernelguard.KernelSessionGuard",
        ),
    )
    assertThat(root.resolve("build/resources/test/META-INF/services").list()).containsExactlyInAnyOrder(
        "org.junit.platform.launcher.PostDiscoveryFilter",
        "org.junit.platform.launcher.LauncherSessionListener",
    )
  }

  @Test
  fun `refuses a guard that registers nothing, and a guard that is no jar`() {
    guardJar("empty")
    fixture("tasks.named('testKernelGuardServices') { guard.setFrom(file('guards/empty.jar')) }\n")

    assertThat(inProcess("testKernelGuardServices").buildAndFail().output)
        .contains("found no META-INF/services registration in the kernel guard")

    root.resolve("guards/classes/META-INF/services").mkdirs()
    fixture("tasks.named('testKernelGuardServices') { guard.setFrom(file('guards/classes')) }\n")

    assertThat(inProcess("testKernelGuardServices").buildAndFail().output)
        .contains("is no jar")
  }

  @Test
  fun `forgets a registration the guard no longer carries`() {
    guardJar(
        "fewer",
        "org.junit.platform.launcher.PostDiscoveryFilter" to "dev.marcinromanowski.warden.kernelguard.KernelTestFilter",
    )
    fixture()
    inProcess("testKernelGuardServices").build()
    assertThat(guardRegistrations()).hasSize(2)

    fixture("tasks.named('testKernelGuardServices') { guard.setFrom(file('guards/fewer.jar')) }\n")
    inProcess("testKernelGuardServices").build()

    assertThat(guardRegistrations()).containsOnlyKeys("org.junit.platform.launcher.PostDiscoveryFilter")
  }

  @Test
  fun `makes a test task whose classes match no source set depend on every process start rule`() {
    fixture(
        """
        sourceSets { probe }
        tasks.register('elsewhere', Test) {
          testClassesDirs = files('custom-classes')
          classpath = sourceSets.test.runtimeClasspath
        }
        """.trimIndent(),
    )

    assertThat(inProcess("elsewhere", "--dry-run").build().output)
        .contains(":processStartPolicyTest SKIPPED")
        .contains(":processStartPolicyProbe SKIPPED")
  }

  @Test
  fun `refuses a test task whose classpath does not hold the kernel guard`() {
    fixture(
        """
        tasks.register('bare', Test) {
          testClassesDirs = sourceSets.test.output.classesDirs
          classpath = sourceSets.test.output + files($libraries)
        }
        """.trimIndent(),
    )

    val result = forked(machine, "bare").buildAndFail()

    assertThat(result.output).contains(":bare runs tests without the kernel guard on its classpath")
    assertThat(classesRunBy("bare")).isEmpty()
  }
}
