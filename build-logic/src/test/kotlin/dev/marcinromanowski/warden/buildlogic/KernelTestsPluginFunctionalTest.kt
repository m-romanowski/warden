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

  private fun perUserTemporaryDirectory(directory: File): String =
      "tasks.withType(Test).configureEach { systemProperty 'java.io.tmpdir', '${directory.absolutePath}' }\n"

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

  private fun libraryJar(vararg classesAndSources: String): File {
    val sources = root.resolve("library-sources").apply { mkdirs() }
    val outputs = root.resolve("library-classes").apply { mkdirs() }
    val pairs = classesAndSources.toList().chunked(2)
    val files = pairs.map { (classFile, source) ->
      sources.resolve(classFile.removeSuffix(".class") + ".java")
          .apply {
            parentFile.mkdirs()
            writeText(source)
          }
    }
    val compiled = javax.tools.ToolProvider.getSystemJavaCompiler().run(
        null,
        null,
        null,
        *(listOf("-proc:none", "-d", outputs.absolutePath, "-cp", System.getProperty("fixture.test.libraries")) + files.map { file -> file.absolutePath })
            .toTypedArray(),
    )
    assertThat(compiled).isZero()
    val jar = root.resolve("library.jar")
    java.util.jar.JarOutputStream(jar.outputStream()).use { out ->
      pairs.forEach { (classFile, _) ->
        out.putNextEntry(java.util.jar.JarEntry(classFile))
        out.write(outputs.resolve(classFile).readBytes())
        out.closeEntry()
      }
    }
    return jar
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
  fun `runs a class tagged own-address-setup only in its own gate, which the enforcement gate leaves out`() {
    fixture()
    testClass("SetupTest", "@KernelTest\n@Tag(\"own-address-setup\")\nclass SetupTest {\n  @Test void reaches() {}\n}")

    forked(githubHostedRunner, "enforcementGate").build()
    val kernel = classesRunBy("kernelEnforcementGate")
    val beforeItsOwnGate = classesRunBy("ownAddressEnforcementGate")
    forked(githubHostedRunner, "ownAddressEnforcementGate").build()

    assertThat(kernel).doesNotContain("SetupTest").isNotEmpty()
    assertThat(beforeItsOwnGate).isEmpty()
    assertThat(classesRunBy("ownAddressEnforcementGate")).containsExactly("SetupTest")
  }

  @Test
  fun `fails the own-address gate that runs nothing of its class because the setup is absent`() {
    fixture()
    testClass(
        "SetupTest",
        "@KernelTest\n@Tag(\"own-address-setup\")\nclass SetupTest {\n" +
            "  @Test void reaches() {\n    Assumptions.assumeTrue(false, \"the setup is absent\");\n  }\n}",
    )

    val result = forked(githubHostedRunner, "ownAddressEnforcementGate").buildAndFail()

    assertThat(result.output).contains(":ownAddressEnforcementGate ran nothing of fx.SetupTest, which is due on")
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS")
  fun `fails a gate whose JVM does not read as a gate, naming the marker arguments it reported`(variable: String) {
    fixture()

    val result = forked(githubHostedRunner + (variable to "-Dwarden.enforcementGate=false"), "kernelEnforcementGate")
        .buildAndFail()

    assertThat(result.output)
        .contains(":kernelEnforcementGate ran in a JVM that does not read as a gate")
        .containsPattern("reported 2 marker arguments: \\[-Dwarden.enforcementGate=\\w+, -Dwarden.enforcementGate=\\w+\\]")
    assertThat(classesRunBy("kernelEnforcementGate")).isEmpty()
  }

  @Test
  fun `passes a gate whose JVM reads as a gate and runs its kernel classes`() {
    fixture()

    forked(githubHostedRunner, "kernelEnforcementGate").build()

    assertThat(classesRunBy("kernelEnforcementGate"))
        .containsExactlyInAnyOrder("KernelClassTest", "SubTest", "ContractTest", "OuterTest", "OuterTest\$Inner")
  }

  @Test
  fun `fails a gate that runs nothing of a kernel class due on this platform, naming the class`() {
    fixture()
    listOf("KernelClassTest", "TaggedBase", "SubTest", "KernelContract", "ContractTest", "OuterTest")
        .forEach { name -> root.resolve("src/test/java/fx/$name.java").delete() }
    testClass("IdleKernelTest", "@KernelTest\nclass IdleKernelTest {\n  @Disabled @Test void idle() {}\n}")

    val result = forked(githubHostedRunner, "kernelEnforcementGate").buildAndFail()

    assertThat(result.output).contains(":kernelEnforcementGate ran nothing of fx.IdleKernelTest, which is due on")
  }

  @Test
  fun `fails a gate whose JVM wrote its marker report somewhere else, after a run that left a report behind`() {
    fixture()
    forked(githubHostedRunner, "kernelEnforcementGate").build()
    val elsewhere = root.resolve("elsewhere")
        .apply { mkdirs() }

    val result = forked(
        githubHostedRunner + ("_JAVA_OPTIONS" to "-D${KernelEnvironment.ENFORCEMENT_GATE_REPORTS_PROPERTY}=${elsewhere.absolutePath}"),
        "kernelEnforcementGate",
    ).buildAndFail()

    assertThat(result.output).contains(":kernelEnforcementGate has no report of the marker arguments its JVM received")
  }

  @Test
  fun `fails a gate one of whose forked JVMs reports marker arguments that do not read as a gate, the first one passing`() {
    fixture("tasks.named('kernelEnforcementGate') { forkEvery = 1 }\n")
    testClass(
        "LastReportTest",
        "@KernelTest\nclass LastReportTest {\n  @Test void reports() throws Exception {\n" +
            "    java.nio.file.Files.write(java.nio.file.Path.of(System.getProperty(\"" +
            KernelEnvironment.ENFORCEMENT_GATE_REPORTS_PROPERTY + "\")).resolve(\"~last.markers\"),\n" +
            "        java.util.List.of(\"-Dwarden.enforcementGate=true\", \"-Dwarden.enforcementGate=false\"));\n  }\n}",
    )

    val result = forked(githubHostedRunner, "kernelEnforcementGate").buildAndFail()

    assertThat(result.output).contains(
        "ran in a JVM that does not read as a gate: it reported 2 marker arguments: " +
            "[-Dwarden.enforcementGate=true, -Dwarden.enforcementGate=false]",
    )
    assertThat(root.resolve("build/enforcement-gate-markers/kernelEnforcementGate")
        .list()
        .orEmpty()
        .filter { name -> name != "~last.markers" })
        .hasSizeGreaterThan(1)
  }

  @Test
  fun `fails a gate that runs nothing of a kernel class enabled only on this platform, and passes one enabled only on the other`() {
    val thisPlatform = if (System.getProperty("os.name").startsWith("Mac")) "MAC" else "LINUX"
    val otherPlatform = if (thisPlatform == "MAC") "LINUX" else "MAC"
    fixture()
    testClass(
        "ThisPlatformTest",
        "@KernelTest\n@org.junit.jupiter.api.condition.EnabledOnOs(org.junit.jupiter.api.condition.OS.$thisPlatform)\n" +
            "class ThisPlatformTest {\n  @Disabled @Test void idle() {}\n}",
    )
    testClass(
        "OtherPlatformTest",
        "@KernelTest\n@org.junit.jupiter.api.condition.EnabledOnOs(org.junit.jupiter.api.condition.OS.$otherPlatform)\n" +
            "class OtherPlatformTest {\n  @Test void elsewhere() {}\n}",
    )

    val result = forked(githubHostedRunner, "kernelEnforcementGate").buildAndFail()

    assertThat(result.output).contains(":kernelEnforcementGate ran nothing of fx.ThisPlatformTest, which is due on $thisPlatform")
  }

  @Test
  fun `passes a gate whose kernel class runs only nested tests, read through their nest host`() {
    fixture()
    listOf("KernelClassTest", "TaggedBase", "SubTest", "KernelContract", "ContractTest", "OuterTest", "SweepTest")
        .forEach { name -> root.resolve("src/test/java/fx/$name.java").delete() }
    testClass("OnlyNestedTest", "@KernelTest\nclass OnlyNestedTest {\n  @Nested class Inner {\n    @Test void inner() {}\n  }\n}")

    forked(githubHostedRunner, "kernelEnforcementGate").build()

    assertThat(classesRunBy("kernelEnforcementGate")).containsExactly("OnlyNestedTest\$Inner")
  }

  @Test
  fun `passes a gate whose only kernel class is disabled on this platform`() {
    fixture()
    listOf("KernelClassTest", "TaggedBase", "SubTest", "KernelContract", "ContractTest", "OuterTest", "SweepTest")
        .forEach { name -> root.resolve("src/test/java/fx/$name.java").delete() }
    testClass(
        "WindowsKernelTest",
        "@KernelTest\n@org.junit.jupiter.api.condition.EnabledOnOs(org.junit.jupiter.api.condition.OS.WINDOWS)\n" +
            "class WindowsKernelTest {\n  @Test void windowsOnly() {}\n}",
    )

    forked(githubHostedRunner, "enforcementGate").build()

    assertThat(classesRunBy("kernelEnforcementGate")).containsExactly("WindowsKernelTest")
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
  fun `fails a kernel class that leaves an entry in the gate's own temporary directory, naming the entry`() {
    val perUser = root.resolve("per-user").apply { mkdirs() }
    fixture(perUserTemporaryDirectory(perUser))
    testClass(
        "LeavingTest",
        "@KernelTest\nclass LeavingTest {\n  @Test void leaves() throws Exception {\n" +
            "    System.out.println(\"gateTemporary=\" + System.getProperty(\"java.io.tmpdir\"));\n" +
            "    java.nio.file.Files.createFile(java.nio.file.Path.of(System.getProperty(\"java.io.tmpdir\"), \"left-by-the-class\"));\n" +
            "  }\n}",
    )

    forked(githubHostedRunner, "kernelEnforcementGate", "--tests", "fx.LeavingTest").buildAndFail()

    val report = reportOf("kernelEnforcementGate", "LeavingTest")
    val gateTemporary = File(Regex("gateTemporary=(\\S+)").find(report)!!.groupValues[1])
    assertThat(report).contains("fx.LeavingTest left [left-by-the-class] in its temporary directory $gateTemporary")
    assertThat(gateTemporary.parentFile.toPath()).isEqualTo(GateTemporaryDirectories.ROOT.toRealPath())
    assertThat(gateTemporary.name).startsWith(GateTemporaryDirectories.PREFIX).doesNotContain(".")
    assertThat(gateTemporary.toString().toByteArray().size).isLessThanOrEqualTo(45)
    assertThat(gateTemporary).doesNotExist()
    assertThat(perUser.list()).isEmpty()
  }

  private fun entryIn(name: String) =
      "java.nio.file.Files.createFile(java.nio.file.Path.of(System.getProperty(\"java.io.tmpdir\"), \"$name\"));"

  private fun staticEntry(name: String) =
      "static {\n    try {\n      ${entryIn(name)}\n    } catch (java.io.IOException failure) {\n" +
          "      throw new java.io.UncheckedIOException(failure);\n    }\n  }\n"

  @ParameterizedTest(name = "{0}")
  @CsvSource(
      "static initializer beside a static TempDir",
      "static initializer beside a static RegisterExtension",
      "static initializer read by a condition",
      "constructor of a per-class instance",
      "static TempDir JUnit is told to keep",
      "test that also fails",
      "test JVM that halts",
  )
  fun `fails the gate naming every entry left once its test JVM ended, whatever made it and whatever became of the JVM`(shape: String) {
    fixture()
    val name = "left-by-the-shape"
    val body = when (shape) {
      "static initializer beside a static TempDir" ->
        "@KernelTest\nclass ShapeTest {\n  ${staticEntry(name)}  @org.junit.jupiter.api.io.TempDir static java.nio.file.Path own;\n  @Test void a() {}\n}"
      "static initializer beside a static RegisterExtension" ->
        "@KernelTest\nclass ShapeTest {\n  ${staticEntry(name)}  @org.junit.jupiter.api.extension.RegisterExtension " +
            "static org.junit.jupiter.api.extension.Extension none = new org.junit.jupiter.api.extension.Extension() {};\n  @Test void a() {}\n}"
      "static initializer read by a condition" ->
        "@KernelTest\n@org.junit.jupiter.api.condition.EnabledIf(\"go\")\nclass ShapeTest {\n  ${staticEntry(name)}" +
            "  static boolean go() { return true; }\n  @Test void a() {}\n}"
      "constructor of a per-class instance" ->
        "@KernelTest\n@TestInstance(TestInstance.Lifecycle.PER_CLASS)\nclass ShapeTest {\n" +
            "  ShapeTest() throws Exception { ${entryIn(name)} }\n  @Test void a() {}\n}"
      "static TempDir JUnit is told to keep" ->
        "@KernelTest\nclass ShapeTest {\n  @org.junit.jupiter.api.io.TempDir(cleanup = org.junit.jupiter.api.io.CleanupMode.NEVER, " +
            "factory = KeptDirectory.class) static java.nio.file.Path kept;\n  @Test void a() {}\n" +
            "  static final class KeptDirectory implements org.junit.jupiter.api.io.TempDirFactory {\n" +
            "    @Override public java.nio.file.Path createTempDirectory(" +
            "org.junit.jupiter.api.extension.AnnotatedElementContext element, org.junit.jupiter.api.extension.ExtensionContext context)" +
            " throws Exception {\n      return java.nio.file.Files.createDirectory(java.nio.file.Path.of(System.getProperty(\"java.io.tmpdir\"), \"$name\"));\n    }\n  }\n}"
      "test that also fails" ->
        "@KernelTest\nclass ShapeTest {\n  ${staticEntry(name)}  @org.junit.jupiter.api.io.TempDir static java.nio.file.Path own;\n" +
            "  @Test void a() { throw new IllegalStateException(\"expected\"); }\n}"
      else ->
        "@KernelTest\nclass ShapeTest {\n  @Test void a() throws Exception {\n    ${entryIn(name)}\n    Runtime.getRuntime().halt(3);\n  }\n}"
    }
    testClass("ShapeTest", body)

    val result = forked(githubHostedRunner, "kernelEnforcementGate", "--tests", "fx.ShapeTest").buildAndFail()

    assertThat(result.output).containsPattern(
        ":kernelEnforcementGate left \\[$name] in its temporary directory \\S+warden-gate-\\d+ after its test JVM ended",
    )
    assertThat(result.task(":kernelEnforcementGate")?.outcome).isEqualTo(TaskOutcome.FAILED)
    val directory = Regex("temporary directory (\\S+warden-gate-\\d+)").find(result.output)!!.groupValues[1]
    assertThat(File(directory)).doesNotExist()
  }

  @Test
  fun `keeps naming the failing tests beside the entries a failing gate left`() {
    fixture()
    testClass(
        "ShapeTest",
        "@KernelTest\nclass ShapeTest {\n  ${staticEntry("left-beside-a-failure")}" +
            "  @org.junit.jupiter.api.io.TempDir static java.nio.file.Path own;\n  @Test void a() { throw new IllegalStateException(\"expected\"); }\n}",
    )

    val result = forked(githubHostedRunner, "kernelEnforcementGate", "--tests", "fx.ShapeTest").buildAndFail()

    assertThat(result.output)
        .contains("left [left-beside-a-failure]")
        .contains("There were failing tests")
  }

  @Test
  fun `passes a gate whose BeforeAll takes a TempDir parameter, a static File TempDir and a per-class TempDir field`() {
    fixture()
    testClass(
        "ParameterTest",
        "@KernelTest\nclass ParameterTest {\n  @BeforeAll static void setUp(@org.junit.jupiter.api.io.TempDir java.nio.file.Path own) {}\n  @Test void a() {}\n}",
    )
    testClass(
        "StaticFileTest",
        "@KernelTest\nclass StaticFileTest {\n  @org.junit.jupiter.api.io.TempDir static java.io.File own;\n  @Test void a() {}\n}",
    )
    testClass(
        "PerClassFieldTest",
        "@KernelTest\n@TestInstance(TestInstance.Lifecycle.PER_CLASS)\nclass PerClassFieldTest {\n" +
            "  @org.junit.jupiter.api.io.TempDir java.nio.file.Path own;\n  @Test void a() {}\n}",
    )

    forked(githubHostedRunner, "kernelEnforcementGate", "--tests", "fx.ParameterTest", "--tests", "fx.StaticFileTest", "--tests", "fx.PerClassFieldTest").build()

    assertThat(classesRunBy("kernelEnforcementGate")).contains("ParameterTest", "StaticFileTest", "PerClassFieldTest")
  }

  @Test
  fun `blames only the class that left an entry, not the class after it`() {
    fixture()
    testClass("AaLeavingTest", "@KernelTest\nclass AaLeavingTest {\n  @Test void leaves() throws Exception {\n    ${entryIn("left-by-the-first")}\n  }\n}")
    testClass("ZzInnocentTest", "@KernelTest\nclass ZzInnocentTest {\n  @Test void innocent() {}\n}")

    forked(githubHostedRunner, "kernelEnforcementGate", "--tests", "fx.AaLeavingTest", "--tests", "fx.ZzInnocentTest").buildAndFail()

    assertThat(reportOf("kernelEnforcementGate", "AaLeavingTest")).contains("fx.AaLeavingTest left [left-by-the-first]")
    assertThat(reportOf("kernelEnforcementGate", "ZzInnocentTest")).doesNotContain("left [")
  }

  @Test
  fun `gives each gate an owner-only directory of its own`() {
    fixture()
    val mode = "java.nio.file.attribute.PosixFilePermissions.toString(java.nio.file.Files.getPosixFilePermissions(" +
        "java.nio.file.Path.of(System.getProperty(\"java.io.tmpdir\"))))"
    testClass("ModeTest", "@KernelTest\nclass ModeTest {\n  @Test void mode() throws Exception {\n    System.out.println(\"mode=\" + $mode);\n  }\n}")

    forked(githubHostedRunner, "kernelEnforcementGate", "--tests", "fx.ModeTest").build()

    assertThat(reportOf("kernelEnforcementGate", "ModeTest")).contains("mode=rwx------")
  }

  private val movedTemporaryRow = "@KernelTest\nclass MovedTest {\n  @Test void runs() {}\n}"

  @ParameterizedTest(name = "{0}")
  @CsvSource("argument provider", "a doFirst")
  fun `fails a kernel class whose build moved java io tmpdir away from the gate's directory`(shape: String) {
    val elsewhere = root.resolve("elsewhere").apply { mkdirs() }.absolutePath
    fixture()
    testClass("MovedTest", movedTemporaryRow)
    write(
        "moving.init.gradle",
        "allprojects {\n  tasks.withType(Test).configureEach { task ->\n" + when (shape) {
          "argument provider" ->
            "    task.jvmArgumentProviders.add({ ['-Djava.io.tmpdir=$elsewhere'] } as org.gradle.process.CommandLineArgumentProvider)\n"
          else -> "    task.doFirst { task.systemProperty 'java.io.tmpdir', '$elsewhere' }\n"
        } + "  }\n}\n",
    )

    forked(
        githubHostedRunner,
        "kernelEnforcementGate",
        "--tests",
        "fx.MovedTest",
        "-I",
        root.resolve("moving.init.gradle").absolutePath,
    ).buildAndFail()

    assertThat(reportOf("kernelEnforcementGate", "MovedTest"))
        .contains("fx.MovedTest runs with java.io.tmpdir $elsewhere")
        .containsPattern("not the gate's directory \\S+warden-gate-\\d+")
  }

  @Test
  fun `fails a kernel class whose JVM reads java io tmpdir from _JAVA_OPTIONS`() {
    val elsewhere = root.resolve("elsewhere").apply { mkdirs() }.absolutePath
    fixture()
    testClass("MovedTest", movedTemporaryRow)

    forked(
        githubHostedRunner + ("_JAVA_OPTIONS" to "-Djava.io.tmpdir=$elsewhere"),
        "kernelEnforcementGate",
        "--tests",
        "fx.MovedTest",
    ).buildAndFail()

    assertThat(reportOf("kernelEnforcementGate", "MovedTest")).contains("fx.MovedTest runs with java.io.tmpdir $elsewhere")
  }

  @Test
  fun `fails a kernel class that sets java io tmpdir itself, naming what it left`() {
    fixture()
    testClass(
        "MovedTest",
        "@KernelTest\nclass MovedTest {\n  @Test void moves() throws Exception {\n    ${entryIn("before-the-move")}\n" +
            "    System.setProperty(\"java.io.tmpdir\", \"${root.absolutePath}\");\n  }\n}",
    )

    val result = forked(githubHostedRunner, "kernelEnforcementGate", "--tests", "fx.MovedTest").buildAndFail()

    assertThat(reportOf("kernelEnforcementGate", "MovedTest")).contains("fx.MovedTest runs with java.io.tmpdir ${root.absolutePath}")
    assertThat(result.output).contains("left [before-the-move]")
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(
      "both properties in a doFirst",
      "the gate's property removed in a doFirst",
      "both through an argument provider",
      "both through _JAVA_OPTIONS",
  )
  fun `fails the gate when java io tmpdir moved together with the property naming the gate's directory`(shape: String) {
    val elsewhere = root.resolve("elsewhere").apply { mkdirs() }.absolutePath
    fixture()
    testClass("MovedTest", movedTemporaryRow)
    val moving = when (shape) {
      "both properties in a doFirst" ->
        "task.doFirst { task.systemProperty('java.io.tmpdir', '$elsewhere')\n" +
            "      task.systemProperty('warden.gateTemporaryDirectory', '$elsewhere') }"
      "the gate's property removed in a doFirst" ->
        "task.doFirst { task.systemProperty('java.io.tmpdir', '$elsewhere')\n" +
            "      task.systemProperties.remove('warden.gateTemporaryDirectory') }"
      "both through an argument provider" ->
        "task.jvmArgumentProviders.add({ ['-Djava.io.tmpdir=$elsewhere', '-Dwarden.gateTemporaryDirectory=$elsewhere'] }" +
            " as org.gradle.process.CommandLineArgumentProvider)"
      else -> ""
    }
    write("moving.init.gradle", "allprojects {\n  tasks.withType(Test).configureEach { task ->\n    $moving\n  }\n}\n")
    val environment = if (shape.contains("_JAVA_OPTIONS")) {
      githubHostedRunner + ("_JAVA_OPTIONS" to "-Djava.io.tmpdir=$elsewhere -Dwarden.gateTemporaryDirectory=$elsewhere")
    } else {
      githubHostedRunner
    }

    val result = forked(
        environment,
        "kernelEnforcementGate",
        "--tests",
        "fx.MovedTest",
        "-I",
        root.resolve("moving.init.gradle").absolutePath,
    ).buildAndFail()

    assertThat(result.output).containsPattern(
        ":kernelEnforcementGate ran with java.io.tmpdir \\[?$elsewhere]?, not the directory \\S+warden-gate-\\d+ it created",
    )
  }

  @Test
  fun `fails the gate naming a moved java io tmpdir when the JVM halts before its class ends`() {
    val elsewhere = root.resolve("elsewhere").apply { mkdirs() }.absolutePath
    fixture()
    testClass("HaltingTest", "@KernelTest\nclass HaltingTest {\n  @Test void halts() {\n    Runtime.getRuntime().halt(3);\n  }\n}")
    write(
        "moving.init.gradle",
        "allprojects {\n  tasks.withType(Test).configureEach { task ->\n" +
            "    task.jvmArgumentProviders.add({ ['-Djava.io.tmpdir=$elsewhere'] } as org.gradle.process.CommandLineArgumentProvider)\n  }\n}\n",
    )

    val result = forked(
        githubHostedRunner,
        "kernelEnforcementGate",
        "--tests",
        "fx.HaltingTest",
        "-I",
        root.resolve("moving.init.gradle").absolutePath,
    ).buildAndFail()

    assertThat(result.output).contains("ran with java.io.tmpdir").contains(elsewhere)
  }

  @Test
  fun `fails the gate when a class clears the property naming the gate's directory and moves java io tmpdir`() {
    val elsewhere = root.resolve("elsewhere").apply { mkdirs() }.absolutePath
    fixture()
    testClass(
        "ClearingTest",
        "@KernelTest\nclass ClearingTest {\n  @Test void clears() {\n    System.clearProperty(\"warden.gateTemporaryDirectory\");\n" +
            "    System.setProperty(\"java.io.tmpdir\", \"$elsewhere\");\n  }\n}",
    )

    val result = forked(githubHostedRunner, "kernelEnforcementGate", "--tests", "fx.ClearingTest").buildAndFail()

    assertThat(result.output).contains("ran with java.io.tmpdir").contains(elsewhere)
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource("removed", "closed to its owner")
  fun `fails the gate saying what became of its directory and keeps naming the failing test`(shape: String) {
    fixture()
    val directory = "java.nio.file.Path.of(System.getProperty(\"java.io.tmpdir\"))"
    val change = if (shape == "removed") {
      "java.nio.file.Files.delete($directory);"
    } else {
      "java.nio.file.Files.setPosixFilePermissions($directory, java.nio.file.attribute.PosixFilePermissions.fromString(\"---------\"));"
    }
    testClass("ChangingTest", "@KernelTest\nclass ChangingTest {\n  @Test void changes() throws Exception {\n    $change\n    throw new IllegalStateException(\"the real failure\");\n  }\n}")

    val result = forked(githubHostedRunner, "kernelEnforcementGate", "--tests", "fx.ChangingTest").buildAndFail()

    assertThat(result.output)
        .contains("There were failing tests")
        .containsPattern(":kernelEnforcementGate could not read its temporary directory \\S+warden-gate-\\d+ after its test JVM ended")
    assertThat(result.output).doesNotContain("could not be removed")
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(
      "@BeforeEach void helper() {}",
      "@AfterEach void helper() {}",
      "@AfterAll static void helper() {}",
      "@Deprecated void helper() {}",
      "@Timeout(5) void helper() {}",
  )
  fun `leaves a class not due when a filter excludes every test method, whatever else it annotates`(helper: String) {
    fixture(excludingFromTheBuildScript("fx.HelperTest.only"))
    testClass("HelperTest", "@KernelTest\nclass HelperTest {\n  $helper\n  @Test void only() {}\n}")

    forked(githubHostedRunner, "kernelEnforcementGate").build()

    assertThat(classesRunBy("kernelEnforcementGate"))
        .contains("KernelClassTest")
        .doesNotContain("HelperTest")
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(
      "@RepeatedTest(2) void selected() {}",
      "@org.junit.jupiter.params.ParameterizedTest @org.junit.jupiter.params.provider.ValueSource(ints = 1) void selected(int value) {}",
      "@TestFactory java.util.List<DynamicTest> selected() { return java.util.List.of(); }",
      "@Composed void selected() {}",
  )
  fun `counts every kind of test method a filter can select`(method: String) {
    fixture()
    testClass("Composed", "@java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)\n@Test\n@interface Composed {}")
    testClass("KindTest", "@KernelTest\nclass KindTest {\n  $method\n}")

    forked(githubHostedRunner, "kernelEnforcementGate", "--tests", "fx.KindTest.selected").build()

    assertThat(classesRunBy("kernelEnforcementGate")).contains("KindTest")
  }

  @Test
  fun `fails a filter naming only a setup method with the filter reason`() {
    fixture()
    testClass("SetupTest", "@KernelTest\nclass SetupTest {\n  @BeforeEach void setup() {}\n  @Test void only() {}\n}")

    val result = forked(githubHostedRunner, "kernelEnforcementGate", "--tests", "fx.SetupTest.setup").buildAndFail()

    assertThat(result.output).contains("selects no kernel class due")
  }

  @Test
  fun `reads a marker quoted in an option variable when a filter selects nothing`() {
    fixture()

    val result = forked(
        githubHostedRunner + ("JAVA_TOOL_OPTIONS" to "'-Dwarden.enforcementGate=false'"),
        "kernelEnforcementGate",
        "--tests",
        "fx.NoSuchTest",
    ).buildAndFail()

    assertThat(result.output).contains(":kernelEnforcementGate's JVM would not read as a gate")
  }

  @Test
  fun `leaves java io tmpdir with the gate when the build or the environment only tries a system property`() {
    val elsewhere = root.resolve("elsewhere").apply { mkdirs() }.absolutePath
    fixture(perUserTemporaryDirectory(root.resolve("elsewhere")))
    testClass("MovedTest", movedTemporaryRow)

    forked(
        githubHostedRunner + ("JAVA_TOOL_OPTIONS" to "-Djava.io.tmpdir=$elsewhere"),
        "kernelEnforcementGate",
        "--tests",
        "fx.MovedTest",
    ).build()

    assertThat(classesRunBy("kernelEnforcementGate")).containsExactly("MovedTest")
  }

  @Test
  fun `removes every gate's directory it can and names what it could not, after both gates`() {
    fixture()
    val locked = "java.nio.file.Path locked = java.nio.file.Path.of(System.getProperty(\"java.io.tmpdir\"), \"locked\");\n" +
        "    java.nio.file.Files.createDirectory(locked);\n    java.nio.file.Files.createFile(locked.resolve(\"held\"));\n" +
        "    java.nio.file.Files.setPosixFilePermissions(locked, java.nio.file.attribute.PosixFilePermissions.fromString(\"---------\"));\n" +
        "    System.out.println(\"lockedAt=\" + locked);"
    testClass("SweepTest", "@KernelTest\n@Tag(\"session-sweep\")\nclass SweepTest {\n  @Test void locks() throws Exception {\n    $locked\n  }\n}")
    testClass(
        "KernelClassTest",
        "@KernelTest\nclass KernelClassTest {\n  @Test void kernel() {\n    System.out.println(\"cleanAt=\" + System.getProperty(\"java.io.tmpdir\"));\n  }\n}",
    )

    val result = forked(githubHostedRunner, "sessionSweepEnforcementGate", "kernelEnforcementGate", "--continue").buildAndFail()

    val lockedEntry = File(Regex("lockedAt=(\\S+)").find(reportOf("sessionSweepEnforcementGate", "SweepTest"))!!.groupValues[1])
    val clean = File(Regex("cleanAt=(\\S+)").find(reportOf("kernelEnforcementGate", "KernelClassTest"))!!.groupValues[1])
    try {
      assertThat(clean).doesNotExist()
      assertThat(result.output)
          .contains("could not be removed")
          .contains(lockedEntry.parent)
          .contains("locked")
    } finally {
      lockedEntry.toPath().let { path ->
        java.nio.file.Files.setPosixFilePermissions(path, java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"))
        java.nio.file.Files.deleteIfExists(path.resolve("held"))
        java.nio.file.Files.deleteIfExists(path)
        java.nio.file.Files.deleteIfExists(path.parent)
      }
    }
  }

  @Test
  fun `passes a kernel class while an entry appears in the per-user temporary directory, and removes the gate's own after it`() {
    val perUser = root.resolve("per-user").apply { mkdirs() }
    fixture(perUserTemporaryDirectory(perUser))
    testClass(
        "SharingTest",
        "@KernelTest\nclass SharingTest {\n  @org.junit.jupiter.api.io.TempDir static java.nio.file.Path logs;\n" +
            "  @Test void writesBesideItsOwn() throws Exception {\n" +
            "    System.out.println(\"gateTemporary=\" + System.getProperty(\"java.io.tmpdir\"));\n" +
            "    java.nio.file.Files.writeString(logs.resolve(\"launch.log\"), \"logged\");\n" +
            "    java.nio.file.Files.createFile(java.nio.file.Path.of(\"${perUser.absolutePath}\", \"com.apple.service-cache\"));\n" +
            "  }\n}",
    )

    forked(githubHostedRunner, "kernelEnforcementGate", "--tests", "fx.SharingTest").build()

    val gateTemporary = File(Regex("gateTemporary=(\\S+)").find(reportOf("kernelEnforcementGate", "SharingTest"))!!.groupValues[1])
    assertThat(perUser.list()).containsExactly("com.apple.service-cache")
    assertThat(gateTemporary.toPath()).isNotEqualTo(perUser.toPath())
    assertThat(gateTemporary).doesNotExist()
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(
      "repeated tags",
      "tags container",
      "composed annotation",
      "composed annotations in a cycle",
      "superclass",
      "interface",
      "main sources annotation",
      "jar annotation",
      "tag with blanks JUnit strips",
  )
  fun `runs a sweep class in the sweep gate alone and passes both gates, whichever way JUnit reads its tag`(shape: String) {
    fixture("dependencies {\n  implementation files($libraries)\n}\n")
    listOf("KernelClassTest", "TaggedBase", "SubTest", "KernelContract", "ContractTest", "OuterTest", "SweepTest")
        .forEach { name -> root.resolve("src/test/java/fx/$name.java").delete() }
    testClass("PlainKernelTest", "@KernelTest\nclass PlainKernelTest {\n  @Test void plain() {}\n}")
    when (shape) {
      "repeated tags" -> testClass("SweepShapeTest", "@KernelTest\n@Tag(\"session-sweep\")\n@Tag(\"extra\")\n" +
          "class SweepShapeTest {\n  @Test void sweeps() {}\n}")
      "tags container" -> testClass("SweepShapeTest", "@KernelTest\n@Tags({@Tag(\"extra\"), @Tag(\"session-sweep\")})\n" +
          "class SweepShapeTest {\n  @Test void sweeps() {}\n}")
      "composed annotation" -> {
        testClass("Sweeping", "@java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)\n" +
            "@java.lang.annotation.Target(java.lang.annotation.ElementType.TYPE)\n@Tag(\"session-sweep\")\n@interface Sweeping {}")
        testClass("SweepShapeTest", "@KernelTest\n@Sweeping\nclass SweepShapeTest {\n  @Test void sweeps() {}\n}")
      }
      "composed annotations in a cycle" -> {
        val retained = "@java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)\n"
        testClass("Sweeping", "$retained@Tag(\"session-sweep\")\n@Other\n@interface Sweeping {}")
        testClass("Other", "$retained@Sweeping\n@interface Other {}")
        testClass("SweepShapeTest", "@KernelTest\n@Other\nclass SweepShapeTest {\n  @Test void sweeps() {}\n}")
      }
      "superclass" -> {
        testClass("SweepingBase", "@Tag(\"session-sweep\")\nabstract class SweepingBase {}")
        testClass("SweepShapeTest", "@KernelTest\nclass SweepShapeTest extends SweepingBase {\n  @Test void sweeps() {}\n}")
      }
      "interface" -> {
        testClass("SweepingContract", "@Tag(\"session-sweep\")\ninterface SweepingContract {}")
        testClass("SweepShapeTest", "@KernelTest\nclass SweepShapeTest implements SweepingContract {\n  @Test void sweeps() {}\n}")
      }
      "main sources annotation" -> {
        write(
            "src/main/java/fx/Sweeping.java",
            "package fx;\n\n@java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)\n" +
                "@java.lang.annotation.Target(java.lang.annotation.ElementType.TYPE)\n" +
                "@org.junit.jupiter.api.Tag(\"session-sweep\")\npublic @interface Sweeping {}\n",
        )
        testClass("SweepShapeTest", "@KernelTest\n@Sweeping\nclass SweepShapeTest {\n  @Test void sweeps() {}\n}")
      }
      "jar annotation" -> {
        val jar = libraryJar(
            "fx/Sweeping.class",
            "package fx;\n\n@java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)\n" +
                "@java.lang.annotation.Target(java.lang.annotation.ElementType.TYPE)\n" +
                "@org.junit.jupiter.api.Tag(\"session-sweep\")\npublic @interface Sweeping {}\n",
        )
        root.resolve("build.gradle").appendText("dependencies {\n  testImplementation files('${jar.absolutePath}')\n}\n")
        testClass("SweepShapeTest", "@KernelTest\n@Sweeping\nclass SweepShapeTest {\n  @Test void sweeps() {}\n}")
      }
      "tag with blanks JUnit strips" -> testClass(
          "SweepShapeTest",
          "@KernelTest\n@Tag(\" session-sweep \")\nclass SweepShapeTest {\n  @Test void sweeps() {}\n}",
      )
    }

    forked(githubHostedRunner, "enforcementGate").build()

    assertThat(classesRunBy("sessionSweepEnforcementGate")).containsExactly("SweepShapeTest")
    assertThat(classesRunBy("kernelEnforcementGate")).containsExactly("PlainKernelTest")
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource("sessionSweepEnforcementGate, SweepShapeTest", "kernelEnforcementGate, PlainKernelTest")
  fun `fails each gate that runs nothing of a class whose tag JUnit reads through a composed annotation`(
      gate: String,
      idle: String,
  ) {
    fixture()
    listOf("KernelClassTest", "TaggedBase", "SubTest", "KernelContract", "ContractTest", "OuterTest", "SweepTest")
        .forEach { name -> root.resolve("src/test/java/fx/$name.java").delete() }
    testClass("PlainKernelTest", "@KernelTest\nclass PlainKernelTest {\n  @Disabled @Test void plain() {}\n}")
    testClass("Sweeping", "@java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)\n" +
        "@java.lang.annotation.Target(java.lang.annotation.ElementType.TYPE)\n@Tag(\"session-sweep\")\n@interface Sweeping {}")
    testClass("SweepShapeTest", "@KernelTest\n@Sweeping\nclass SweepShapeTest {\n  @Disabled @Test void sweeps() {}\n}")

    val result = forked(githubHostedRunner, gate).buildAndFail()

    assertThat(result.output).contains(":$gate ran nothing of fx.$idle, which is due on")
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(
      "fx.KernelClassTest, KernelClassTest",
      "KernelClassTest, KernelClassTest",
      "fx.SubTest.fromBase, SubTest",
      "fx.OuterTest.inner, OuterTest\$Inner",
      "fx.ContractTest.fromContract, ContractTest",
  )
  fun `passes a gate whose test filter selects one due class and runs it, leaving the others it does not select`(
      filter: String,
      selected: String,
  ) {
    fixture()

    forked(githubHostedRunner, "kernelEnforcementGate", "--tests", filter).build()

    assertThat(classesRunBy("kernelEnforcementGate")).containsExactly(selected)
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource("fx.NoSuchTest", "fx.WindowsKernelTest", "fx.SweepTest")
  fun `fails a gate whose test filter selects no class due on this platform, naming the filter, before any test runs`(
      filter: String,
  ) {
    fixture()
    testClass(
        "WindowsKernelTest",
        "@KernelTest\n@org.junit.jupiter.api.condition.EnabledOnOs(org.junit.jupiter.api.condition.OS.WINDOWS)\n" +
            "class WindowsKernelTest {\n  @Test void windowsOnly() {}\n}",
    )

    val result = forked(githubHostedRunner, "kernelEnforcementGate", "--tests", filter).buildAndFail()

    assertThat(result.output).containsPattern(
        ":kernelEnforcementGate's test filter \\[$filter] selects no kernel class due on (MAC|LINUX), so it would prove nothing",
    )
    assertThat(classesRunBy("kernelEnforcementGate")).isEmpty()
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(
      "fx.MainInheritTest.fromMain, MainInheritTest",
      "fx.MainContractTest.fromMainContract, MainContractTest",
      "fx.JarInheritTest.fromJar, JarInheritTest",
      "fx.JarContractTest.fromJarContract, JarContractTest",
  )
  fun `passes a gate whose test filter selects a method inherited from the main sources or a jar`(
      filter: String,
      selected: String,
  ) {
    fixture("dependencies {\n  implementation files($libraries)\n}\n")
    write(
        "src/main/java/lib/MainBase.java",
        "package lib;\n\npublic abstract class MainBase {\n  @org.junit.jupiter.api.Test void fromMain() {}\n}\n",
    )
    write(
        "src/main/java/lib/MainContract.java",
        "package lib;\n\npublic interface MainContract {\n  @org.junit.jupiter.api.Test default void fromMainContract() {}\n}\n",
    )
    val jar = libraryJar(
        "jarred/JarBase.class",
        "package jarred;\n\npublic abstract class JarBase {\n  @org.junit.jupiter.api.Test void fromJar() {}\n}\n",
        "jarred/JarContract.class",
        "package jarred;\n\npublic interface JarContract {\n  @org.junit.jupiter.api.Test default void fromJarContract() {}\n}\n",
    )
    root.resolve("build.gradle").appendText("dependencies {\n  testImplementation files('${jar.absolutePath}')\n}\n")
    testClass("MainInheritTest", "@KernelTest\nclass MainInheritTest extends lib.MainBase {\n  @Test void own() {}\n}")
    testClass("MainContractTest", "@KernelTest\nclass MainContractTest implements lib.MainContract {\n  @Test void own() {}\n}")
    testClass("JarInheritTest", "@KernelTest\nclass JarInheritTest extends jarred.JarBase {\n  @Test void own() {}\n}")
    testClass("JarContractTest", "@KernelTest\nclass JarContractTest implements jarred.JarContract {\n  @Test void own() {}\n}")

    forked(githubHostedRunner, "kernelEnforcementGate", "--tests", filter).build()

    assertThat(classesRunBy("kernelEnforcementGate")).containsExactly(selected)
  }

  private fun excludingFromTheBuildScript(vararg patterns: String) =
      "tasks.named('kernelEnforcementGate') {\n" +
          patterns.joinToString("") { pattern -> "  filter.excludeTestsMatching('$pattern')\n" } + "}\n"

  @Test
  fun `leaves a class not due when a filter excludes every test method it has, its constructor and helpers counting for nothing`() {
    fixture(excludingFromTheBuildScript("fx.SingleTest.only", "fx.WithHelperTest.tested"))
    testClass("SingleTest", "@KernelTest\nclass SingleTest {\n  @Test void only() {}\n}")
    testClass("WithHelperTest", "@KernelTest\nclass WithHelperTest {\n  @Test void tested() {}\n  void helper() {}\n}")

    forked(githubHostedRunner, "kernelEnforcementGate").build()

    assertThat(classesRunBy("kernelEnforcementGate"))
        .contains("KernelClassTest")
        .doesNotContain("SingleTest", "WithHelperTest")
  }

  @Test
  fun `fails a gate whose excludes leave no class due, naming them`() {
    fixture(excludingFromTheBuildScript("*"))

    val result = forked(githubHostedRunner, "kernelEnforcementGate").buildAndFail()

    assertThat(result.output).containsPattern(
        ":kernelEnforcementGate's test filter \\[] excluding \\[\\*] selects no kernel class due on (MAC|LINUX), so it would prove nothing",
    )
    assertThat(classesRunBy("kernelEnforcementGate")).isEmpty()
  }

  @Test
  fun `reads the sweep gate's own classes when it checks a filter`() {
    fixture()

    forked(githubHostedRunner, "sessionSweepEnforcementGate", "--tests", "fx.SweepTest").build()

    assertThat(classesRunBy("sessionSweepEnforcementGate")).containsExactly("SweepTest")

    val refused = forked(githubHostedRunner, "sessionSweepEnforcementGate", "--tests", "fx.KernelClassTest").buildAndFail()

    assertThat(refused.output).containsPattern(
        ":sessionSweepEnforcementGate's test filter \\[fx.KernelClassTest] selects no kernel class due on (MAC|LINUX)",
    )
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS")
  fun `fails a filter selecting nothing with the marker reason when the JVM does not read as a gate`(variable: String) {
    fixture()

    val result = forked(
        githubHostedRunner + (variable to "-Dwarden.enforcementGate=false"),
        "kernelEnforcementGate",
        "--tests",
        "fx.NoSuchTest",
    ).buildAndFail()

    assertThat(result.output)
        .contains(":kernelEnforcementGate's JVM would not read as a gate")
        .doesNotContain("selects no kernel class due")
    assertThat(classesRunBy("kernelEnforcementGate")).isEmpty()
  }

  @Test
  fun `fails a filter selecting nothing with the marker reason when the build adds a marker to the JVM`() {
    fixture("tasks.withType(Test).configureEach {\n  jvmArgs '-Dwarden.enforcementGate=false'\n}\n")

    val result = forked(githubHostedRunner, "kernelEnforcementGate", "--tests", "fx.NoSuchTest").buildAndFail()

    assertThat(result.output)
        .contains(":kernelEnforcementGate's JVM would not read as a gate")
        .doesNotContain("selects no kernel class due")
  }

  @Test
  fun `runs a filter qualified by its project, and an unqualified one fails in a project with no kernel class`() {
    write("settings.gradle", "rootProject.name = 'fixture'\ninclude 'kernel', 'plain'\n")
    listOf("kernel", "plain").forEach { project ->
      write(
          "$project/build.gradle",
          "plugins {\n  id 'java'\n  id 'dev.marcinromanowski.warden.kernel-tests'\n}\n" +
              "dependencies {\n  testImplementation files($libraries)\n}\n",
      )
    }
    write(
        "kernel/src/test/java/fx/KernelOneTest.java",
        "package fx;\n\nimport dev.marcinromanowski.warden.kernelguard.KernelTest;\nimport org.junit.jupiter.api.*;\n\n" +
            "@KernelTest\nclass KernelOneTest {\n  @Test void one() {}\n}\n",
    )
    write(
        "plain/src/test/java/fx/PlainOneTest.java",
        "package fx;\n\nimport org.junit.jupiter.api.*;\n\nclass PlainOneTest {\n  @Test void one() {}\n}\n",
    )

    forked(githubHostedRunner, ":kernel:kernelEnforcementGate", "--tests", "fx.KernelOneTest").build()

    val unqualified = forked(githubHostedRunner, "kernelEnforcementGate", "--tests", "fx.KernelOneTest", "--continue").buildAndFail()

    assertThat(unqualified.output).contains(":plain:kernelEnforcementGate's test filter [fx.KernelOneTest] selects no kernel class due")
  }

  @Test
  fun `fails a filtered gate whose JVM does not read as a gate with the marker reason, not as a filter that matched nothing`() {
    fixture()

    val result = forked(
        githubHostedRunner + ("JAVA_TOOL_OPTIONS" to "-Dwarden.enforcementGate=false"),
        "kernelEnforcementGate",
        "--tests",
        "fx.KernelClassTest",
    ).buildAndFail()

    assertThat(result.output)
        .contains(":kernelEnforcementGate ran in a JVM that does not read as a gate")
        .doesNotContain("No tests found for given includes")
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
  fun `permits kernel tool starts in the gates' test JVMs on a runner and in no test task's JVM`() {
    fixture()
    val reads = "System.out.println(\"kernelToolStarts=\" + dev.marcinromanowski.warden.kernelguard.KernelEnvironment" +
        ".permitsKernelToolStarts());"
    testClass("ToolStartsKernelTest", "@KernelTest\nclass ToolStartsKernelTest {\n  @Test void reads() {\n    $reads\n  }\n}")
    testClass(
        "ToolStartsSweepTest",
        "@KernelTest\n@Tag(\"session-sweep\")\nclass ToolStartsSweepTest {\n  @Test void reads() {\n    $reads\n  }\n}",
    )
    testClass("ToolStartsPlainTest", "class ToolStartsPlainTest {\n  @Test void reads() {\n    $reads\n  }\n}")

    forked(githubHostedRunner, "test", "enforcementGate").build()

    assertThat(reportOf("kernelEnforcementGate", "ToolStartsKernelTest")).contains("kernelToolStarts=true")
    assertThat(reportOf("sessionSweepEnforcementGate", "ToolStartsSweepTest")).contains("kernelToolStarts=true")
    assertThat(reportOf("test", "ToolStartsPlainTest")).contains("kernelToolStarts=false")
  }

  private val readsTheGate = "System.out.println(\"kernelToolStarts=\" + dev.marcinromanowski.warden.kernelguard" +
      ".KernelEnvironment.permitsKernelToolStarts() + \" processStart=\" + System.getProperty(\"warden.processStart\"));"

  @ParameterizedTest(name = "{0}")
  @CsvSource(
      delimiter = '|',
      value = [
        "JAVA_TOOL_OPTIONS|-Dwarden.enforcementGate=true",
        "JDK_JAVA_OPTIONS|-Dwarden.enforcementGate=true",
        "JDK_JAVA_OPTIONS|@ROOT/marker.args",
        "_JAVA_OPTIONS|-Dwarden.enforcementGate=true",
      ],
  )
  fun `refuses kernel tool starts in a runner's test task whose environment adds the marker to the plugin's false`(
      variable: String,
      value: String,
  ) {
    fixture()
    write("marker.args", "-Dwarden.enforcementGate=true\n")
    testClass("MarkedPlainTest", "class MarkedPlainTest {\n  @Test void reads() {\n    $readsTheGate\n  }\n}")

    forked(githubHostedRunner + (variable to value.replace("ROOT", root.path)), "test", "--tests", "fx.MarkedPlainTest").build()

    assertThat(reportOf("test", "MarkedPlainTest")).contains("kernelToolStarts=false processStart=refuse")
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(
      delimiter = '|',
      value = [
        "@ROOT/marker.args",
        "-XX:VMOptionsFile=ROOT/marker.options",
      ],
  )
  fun `refuses kernel tool starts in a runner's test task whose build adds the marker to the plugin's false`(argument: String) {
    fixture("tasks.named('test') { jvmArgs('${argument.replace("ROOT", root.path)}') }\n")
    write("marker.args", "-Dwarden.enforcementGate=true\n")
    write("marker.options", "-Dwarden.enforcementGate=true\n")
    testClass("MarkedPlainTest", "class MarkedPlainTest {\n  @Test void reads() {\n    $readsTheGate\n  }\n}")

    forked(githubHostedRunner, "test", "--tests", "fx.MarkedPlainTest").build()

    assertThat(reportOf("test", "MarkedPlainTest")).contains("kernelToolStarts=false processStart=refuse")
  }

  @Test
  fun `reads a runner's test task as a gate when its build sets the marker itself, which replaces the plugin's false`() {
    fixture("tasks.named('test') { jvmArgs('-Dwarden.enforcementGate=true') }\n")
    testClass("MarkedPlainTest", "class MarkedPlainTest {\n  @Test void reads() {\n    $readsTheGate\n  }\n}")

    forked(githubHostedRunner, "test", "--tests", "fx.MarkedPlainTest").build()

    assertThat(reportOf("test", "MarkedPlainTest")).contains("kernelToolStarts=true processStart=null")
  }

  private fun forkingFixture() {
    fixture("kernelTests { processStartHelpers.from('src/test/java/fx/Forks.java') }\n")
    testClass(
        "Forks",
        "final class Forks {\n  static String child() throws Exception {\n" +
            "    ProcessBuilder builder = new ProcessBuilder(System.getProperty(\"java.home\") + \"/bin/java\", \"-cp\"," +
            " System.getProperty(\"java.class.path\"), \"fx.Child\").redirectErrorStream(true);\n" +
            "    builder.environment().put(\"JAVA_TOOL_OPTIONS\", \"-Dwarden.enforcementGate=true\");\n" +
            "    Process child = builder.start();\n    String output = new String(child.getInputStream().readAllBytes());\n" +
            "    child.waitFor();\n    return output;\n  }\n}",
    )
    testClass("Child", "public class Child {\n  public static void main(String[] arguments) {\n    $readsTheGate\n  }\n}")
    testClass("ForkingTest", "class ForkingTest {\n  @Test void forks() throws Exception {\n" +
        "    System.out.println(\"child: \" + Forks.child());\n  }\n}")
  }

  @Test
  fun `reads a JVM a test forks with the marker only in its environment as a gate on a runner, unrefused`() {
    forkingFixture()

    forked(githubHostedRunner, "test", "--tests", "fx.ForkingTest").build()

    assertThat(reportOf("test", "ForkingTest")).contains("Picked up JAVA_TOOL_OPTIONS: -Dwarden.enforcementGate=true\nkernelToolStarts=true processStart=null")
  }

  @Test
  fun `refuses kernel tool starts in that forked JVM on a machine that permits no kernel work`() {
    forkingFixture()

    forked(machine, "test", "--tests", "fx.ForkingTest").build()

    assertThat(reportOf("test", "ForkingTest")).contains("Picked up JAVA_TOOL_OPTIONS: -Dwarden.enforcementGate=true\nkernelToolStarts=false processStart=null")
  }

  @Test
  fun `leaves out a kernel class of a bare JUnit launcher on a runner, where every other reader refuses its starts`() {
    fixture()

    val output = forked(githubHostedRunner, "ideLike").build().output

    assertThat(output)
        .contains("RAN [engine:junit-jupiter]/[class:fx.PlainTest]/[method:plain()] SUCCESSFUL")
        .doesNotContain("[class:fx.KernelClassTest]")
        .doesNotContain("[class:fx.SweepTest]")
  }

  @Test
  fun `tells every test JVM outside a guest to refuse a process start, a runner's test task's too`() {
    fixture()

    forked(machine, "test").build()
    assertThat(reportOf("test", "PlainTest")).contains("processStart=refuse")

    forked(githubHostedRunner, "test", "--rerun").build()
    assertThat(reportOf("test", "PlainTest")).contains("processStart=refuse")
  }

  @Test
  fun `leaves a process start unrefused in both gates' test JVMs on a runner`() {
    fixture()
    val reads = "System.out.println(\"processStart=\" + System.getProperty(\"warden.processStart\"));"
    testClass("StartsKernelTest", "@KernelTest\nclass StartsKernelTest {\n  @Test void reads() {\n    $reads\n  }\n}")
    testClass(
        "StartsSweepTest",
        "@KernelTest\n@Tag(\"session-sweep\")\nclass StartsSweepTest {\n  @Test void reads() {\n    $reads\n  }\n}",
    )

    forked(githubHostedRunner, "enforcementGate").build()

    assertThat(reportOf("kernelEnforcementGate", "StartsKernelTest")).contains("processStart=null")
    assertThat(reportOf("sessionSweepEnforcementGate", "StartsSweepTest")).contains("processStart=null")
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

  private val kotlinCompiler = System.getProperty("fixture.kotlin.compiler")
      .split(File.pathSeparator)
      .joinToString(", ") { library -> "'$library'" }

  private val groovyLibraries = System.getProperty("fixture.groovy.libraries")
      .split(File.pathSeparator)
      .joinToString(", ") { library -> "'$library'" }

  private val kotlinLibraries = System.getProperty("fixture.kotlin.libraries")
      .split(File.pathSeparator)
      .joinToString(", ") { library -> "'$library'" }

  private fun describedTestIn(sourceSet: String, name: String, vararg statements: String) {
    write(
        "src/$sourceSet/java/fx/$name.java",
        "package fx;\n\nimport static org.assertj.core.api.Assertions.assertThat;\n\nclass $name {\n" +
            "  @org.junit.jupiter.api.Test void holds() {\n${statements.joinToString("\n") { statement -> "    $statement" }}\n" +
            "  }\n}\n",
    )
  }

  private fun refusedSitesIn(output: String): List<String> =
      output.lines().filter { line -> line.startsWith("  - ") && ": " in line }

  @Test
  fun `refuses an assertion description in a test class, naming each site, and passes the class without one`() {
    fixture()
    describedTestIn("test", "DescribedTest", "assertThat(1).as(\"one\").isEqualTo(1);", "assertThat(2).describedAs(\"two\").isEqualTo(2);")

    assertThat(inProcess("test").buildAndFail().output)
        .contains(
            ":compileTestJava refuses 2 assertion descriptions:\n" +
                "  - src/test/java/fx/DescribedTest.java:7: org.assertj.core.api.AbstractObjectAssert.as\n" +
                "  - src/test/java/fx/DescribedTest.java:8: org.assertj.core.api.Descriptable.describedAs\n\n" +
                "Say what is tested in the test's name, and let the assertion carry its own evidence." +
                " Remove the description, and assert on the value whose failure shows what went wrong.",
        )

    describedTestIn("test", "DescribedTest", "assertThat(1).isEqualTo(1);", "assertThat(2).describedAs(\"two\").isEqualTo(2);")

    assertThat(inProcess("test").buildAndFail().output)
        .contains(":compileTestJava refuses 1 assertion description:\n")
    assertThat(classesRunBy("test")).isEmpty()

    describedTestIn("test", "DescribedTest", "assertThat(1).isEqualTo(1);")

    forked(machine, "test").build()
    assertThat(classesRunBy("test")).contains("DescribedTest")
  }

  @Test
  fun `runs the assertion description rule before any test task, so a described test never runs`() {
    fixtureWithIntegrationTests()
    describedTestIn("test", "DescribedTest", "assertThat(1).as(\"one\").isEqualTo(1);")
    describedTestIn("integrationTest", "IntegrationDescribedTest", "assertThat(1).as(\"one\").isEqualTo(1);")

    assertThat(forked(machine, "test").buildAndFail().output)
        .contains("  - src/test/java/fx/DescribedTest.java:7: org.assertj.core.api.AbstractObjectAssert.as")
    assertThat(forked(machine, "integrationTest").buildAndFail().output)
        .contains("  - src/integrationTest/java/fx/IntegrationDescribedTest.java:7: org.assertj.core.api.AbstractObjectAssert.as")
    assertThat(classesRunBy("test")).isEmpty()
    assertThat(classesRunBy("integrationTest")).isEmpty()

    describedTestIn("test", "DescribedTest", "assertThat(1).isEqualTo(1);")
    describedTestIn("integrationTest", "IntegrationDescribedTest", "assertThat(1).isEqualTo(1);")

    forked(machine, "test", "integrationTest").build()
    assertThat(classesRunBy("test")).contains("DescribedTest")
    assertThat(classesRunBy("integrationTest")).contains("IntegrationDescribedTest")
  }

  @Test
  fun `refuses every java spelling javac compiles to a description, and passes its lookalikes`() {
    fixture()
    write(
        "src/test/java/fx/JavaShapesTest.java",
        """
        package fx;

        import static org.assertj.core.api.Assertions.assertThat;

        import java.util.function.Function;
        import org.assertj.core.api.AbstractAssert;
        import org.assertj.core.api.Condition;
        import org.assertj.core.description.Description;
        import org.junit.jupiter.api.Assertions;

        class JavaShapesTest {

          static final class Positive extends AbstractAssert<Positive, Integer> {
            Positive(Integer actual) {
              super(actual, Positive.class);
            }

            Positive isPositive() {
              describedAs("d");
              info.description("d");
              return this;
            }
          }

          @org.junit.jupiter.api.Test void shapes() {
            assertThat(1).<Object>as("d").isEqualTo(1);
            new Positive(1).isPositive();
            Function<Description, Object> describe = assertThat(1)::as;
            Assertions.assertEquals(1, 1, "d");
            assertThat(1).matches(value -> value == 1, "d");
            assertThat(1).is(new Condition<>(value -> value == 1, "d"));
            assertThat(1).\u0061s("d").isEqualTo(1);
            assertThat((Object) "1").asString().isEqualTo("1");
            String text = ".as(d) .describedAs(d)";
          }
        }
        """.trimIndent() + "\n",
    )

    assertThat(refusedSitesIn(inProcess("test").buildAndFail().output)).containsExactly(
        "  - src/test/java/fx/JavaShapesTest.java:19: org.assertj.core.api.Descriptable.describedAs",
        "  - src/test/java/fx/JavaShapesTest.java:20: org.assertj.core.api.WritableAssertionInfo.description",
        "  - src/test/java/fx/JavaShapesTest.java:26: org.assertj.core.api.AbstractObjectAssert.as",
        "  - src/test/java/fx/JavaShapesTest.java:28: org.assertj.core.api.AbstractObjectAssert.as",
        "  - src/test/java/fx/JavaShapesTest.java:29: org.junit.jupiter.api.Assertions.assertEquals",
        "  - src/test/java/fx/JavaShapesTest.java:30: org.assertj.core.api.AbstractAssert.matches",
        "  - src/test/java/fx/JavaShapesTest.java:31: new org.assertj.core.api.Condition",
        "  - src/test/java/fx/JavaShapesTest.java:32: org.assertj.core.api.AbstractObjectAssert.as",
    )
  }

  private fun kotlinFixture() = fixture(
      """
        dependencies {
          testImplementation files($kotlinLibraries)
        }
        def kotlin = objects.sourceDirectorySet('kotlin', 'kotlin')
        kotlin.srcDir('src/test/kotlin')
        sourceSets.test.allSource.source(kotlin)
        def kotlinClasses = layout.buildDirectory.dir('classes/kotlin/test')
        def kotlinSources = fileTree('src/test/kotlin')
        def compileTestKotlin = tasks.register('compileTestKotlin', JavaExec) {
          classpath = files($kotlinCompiler)
          mainClass = 'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler'
          inputs.files(kotlinSources)
          outputs.dir(kotlinClasses)
          def libraries = sourceSets.test.compileClasspath
          argumentProviders.add({
            ['-d', kotlinClasses.get().asFile.path, '-jvm-target', '17', '-no-stdlib', '-no-reflect', '-classpath', libraries.asPath] +
                kotlinSources.files*.path
          } as CommandLineArgumentProvider)
        }
        sourceSets.test.output.classesDirs.from(files(kotlinClasses).builtBy(compileTestKotlin))
      """.trimIndent(),
  )

  @Test
  fun `refuses every kotlin spelling kotlinc compiles to a description, and passes its lookalikes`() {
    kotlinFixture()
    write(
        "src/test/kotlin/fx/KotlinShapes.kt",
        """
        package fx

        import org.assertj.core.api.AbstractIntegerAssert
        import org.assertj.core.api.Assertions.assertThat

        fun AbstractIntegerAssert<*>.described(text: String): AbstractIntegerAssert<*> = `as`(text) as AbstractIntegerAssert<*>

        class KotlinShapes {
          fun trailingAs() = assertThat(1).`as` { "d" }.isEqualTo(1)
          fun trailingFailMessage() = assertThat(1).withFailMessage { "d" }.isEqualTo(1)
          fun applyBare() = assertThat(1).apply { describedAs("d") }.isEqualTo(1)
          fun withBare() = with(assertThat(1)) { `as`("d") }
          fun extension() = assertThat(1).described("d").isEqualTo(1)
          fun template() = "${'$'}{assertThat(1).`as`("d")}"
          fun rawBackslash(): String {
            val path = ""${'"'}C:\""${'"'}
            assertThat(1).`as`("d").isEqualTo(1)
            return path + ""${'"'}done""${'"'}
          }
          fun cast(value: Any) = value as String
          fun literal() = ".as(d) `as` describedAs"
        }
        """.trimIndent() + "\n",
    )

    assertThat(refusedSitesIn(inProcess("test").buildAndFail().output)).containsExactly(
        "  - src/test/kotlin/fx/KotlinShapes.kt:6: org.assertj.core.api.AbstractObjectAssert.as",
        "  - src/test/kotlin/fx/KotlinShapes.kt:9: org.assertj.core.api.Descriptable.as",
        "  - src/test/kotlin/fx/KotlinShapes.kt:10: org.assertj.core.api.AbstractAssert.withFailMessage",
        "  - src/test/kotlin/fx/KotlinShapes.kt:11: org.assertj.core.api.Descriptable.describedAs",
        "  - src/test/kotlin/fx/KotlinShapes.kt:12: org.assertj.core.api.AbstractObjectAssert.as",
        "  - src/test/kotlin/fx/KotlinShapes.kt:14: org.assertj.core.api.AbstractObjectAssert.as",
        "  - src/test/kotlin/fx/KotlinShapes.kt:17: org.assertj.core.api.AbstractObjectAssert.as",
    )
    assertThat(root.resolve("build/classes/kotlin/test/fx/KotlinShapes.class")).doesNotExist()
  }

  @Test
  fun `refuses a message to JUnit's kotlin assertions by the parameter names JUnit compiled in, and passes a constant null`() {
    kotlinFixture()
    write(
        "src/test/kotlin/fx/JUnitShapes.kt",
        """
        package fx

        import java.time.Duration
        import org.junit.jupiter.api.Assertions
        import org.junit.jupiter.api.assertAll
        import org.junit.jupiter.api.assertDoesNotThrow
        import org.junit.jupiter.api.assertInstanceOf
        import org.junit.jupiter.api.assertNotNull
        import org.junit.jupiter.api.assertThrows
        import org.junit.jupiter.api.assertTimeout
        import org.junit.jupiter.api.fail

        class JUnitShapes {
          fun equalsNoMessage() = Assertions.assertEquals(1, 1)
          fun equalsMessage() = Assertions.assertEquals(1, 1, "m")
          fun equalsLambda() = Assertions.assertEquals(1, 1) { "m" }
          fun throwsNoMessage() = assertThrows<IllegalStateException> { error("x") }
          fun throwsMessage() = assertThrows<IllegalStateException>("m") { error("x") }
          fun throwsLambda() = assertThrows<IllegalStateException>({ "m" }) { error("x") }
          fun allHeading() = assertAll("h", { }, { })
          fun allNoHeading() = assertAll({ }, { })
          fun notNullMessage() = assertNotNull(1, "m")
          fun notNullNoMessage() = assertNotNull(1)
          fun failMessage(): Nothing = fail("m")
          fun timeoutNoMessage() = assertTimeout(Duration.ofSeconds(1)) { 1 }
          fun timeoutMessage() = assertTimeout(Duration.ofSeconds(1), "m") { 1 }
          fun instanceNoMessage() = assertInstanceOf<String>("x")
          fun instanceMessage() = assertInstanceOf<String>("x", "m")
          fun doesNotThrowNoMessage() = assertDoesNotThrow { 1 }
          fun doesNotThrowMessage() = assertDoesNotThrow("m") { 1 }
        }
        """.trimIndent() + "\n",
    )

    assertThat(refusedSitesIn(inProcess("test").buildAndFail().output)).containsExactly(
        "  - src/test/kotlin/fx/JUnitShapes.kt:15: org.junit.jupiter.api.Assertions.assertEquals",
        "  - src/test/kotlin/fx/JUnitShapes.kt:16: org.junit.jupiter.api.Assertions.assertEquals",
        "  - src/test/kotlin/fx/JUnitShapes.kt:18: org.junit.jupiter.api.Assertions.assertThrows",
        "  - src/test/kotlin/fx/JUnitShapes.kt:19: org.junit.jupiter.api.Assertions.assertThrows",
        "  - src/test/kotlin/fx/JUnitShapes.kt:20: org.junit.jupiter.api.AssertionsKt.assertAll",
        "  - src/test/kotlin/fx/JUnitShapes.kt:22: org.junit.jupiter.api.AssertionsKt.assertNotNull",
        "  - src/test/kotlin/fx/JUnitShapes.kt:24: org.junit.jupiter.api.AssertionsKt.fail",
        "  - src/test/kotlin/fx/JUnitShapes.kt:26: org.junit.jupiter.api.AssertionsKt.assertTimeout",
        "  - src/test/kotlin/fx/JUnitShapes.kt:28: org.junit.jupiter.api.Assertions.assertInstanceOf",
        "  - src/test/kotlin/fx/JUnitShapes.kt:30: org.junit.jupiter.api.AssertionFailureBuilder.message",
    )
  }

  @Test
  fun `refuses kotlin's assert with a message and an AssertionError the test throws, and passes assert without one`() {
    kotlinFixture()
    write(
        "src/test/kotlin/fx/KotlinAsserts.kt",
        "package fx\n\nclass KotlinAsserts {\n  fun plain(value: Int) = assert(value == 1)\n" +
            "  fun described(value: Int) = assert(value == 1) { \"m\" }\n" +
            "  fun thrown(): Nothing = throw AssertionError(\"m\")\n}\n",
    )

    assertThat(refusedSitesIn(inProcess("test").buildAndFail().output)).containsExactly(
        "  - src/test/kotlin/fx/KotlinAsserts.kt:5: new java.lang.AssertionError",
        "  - src/test/kotlin/fx/KotlinAsserts.kt:6: new java.lang.AssertionError",
    )
  }

  @Test
  fun `passes main classes that declare no test, in the project and in another one that runs them`() {
    fixture(
        """
        dependencies {
          implementation files($libraries)
        }
        """.trimIndent(),
    )
    write("settings.gradle", "rootProject.name = 'fixture'\ninclude 'consumer'\n")
    write(
        "consumer/build.gradle",
        """
        plugins {
          id 'java'
          id 'dev.marcinromanowski.warden.kernel-tests'
        }
        dependencies {
          testImplementation project(':')
          testImplementation files($libraries)
        }
        """.trimIndent(),
    )
    write(
        "src/main/java/fx/Launcher.java",
        "package fx;\n\nimport static org.assertj.core.api.Assertions.assertThat;\n\npublic final class Launcher {\n" +
            "  public static void check(int value) {\n    if (value < 0) {\n      throw new AssertionError(\"unreachable\");\n    }\n" +
            "    assertThat(value).as(\"value\").isNotNegative();\n  }\n}\n",
    )
    testClass("LauncherTest", "class LauncherTest {\n  @Test void checks() {\n    Launcher.check(1);\n  }\n}")
    write(
        "consumer/src/test/java/fx/ConsumerTest.java",
        "package fx;\n\nclass ConsumerTest {\n  @org.junit.jupiter.api.Test void checks() {\n    Launcher.check(1);\n  }\n}\n",
    )

    forked(machine, ":test", ":consumer:test").build()

    assertThat(classesRunBy("test")).contains("LauncherTest")
    assertThat(root.resolve("consumer/build/test-results/test/TEST-fx.ConsumerTest.xml")).isFile()
  }

  @Test
  fun `refuses a description in a gate, from a reused configuration cache entry too`() {
    fixture()
    testClass(
        "DescribedKernelTest",
        "@KernelTest\nclass DescribedKernelTest {\n  @Test void kernel() {\n" +
            "    org.assertj.core.api.Assertions.assertThat(1).as(\"d\").isEqualTo(1);\n  }\n}",
    )

    val stored = forked(githubHostedRunner, "kernelEnforcementGate", "--configuration-cache").buildAndFail().output
    val reused = forked(githubHostedRunner, "kernelEnforcementGate", "--configuration-cache").buildAndFail().output

    assertThat(refusedSitesIn(stored))
        .containsExactly("  - src/test/java/fx/DescribedKernelTest.java:9: org.assertj.core.api.AbstractObjectAssert.as")
    assertThat(reused).contains("Reusing configuration cache")
    assertThat(refusedSitesIn(reused))
        .containsExactly("  - src/test/java/fx/DescribedKernelTest.java:9: org.assertj.core.api.AbstractObjectAssert.as")
    assertThat(classesRunBy("kernelEnforcementGate")).isEmpty()
  }

  @Test
  fun `leaves no task to exclude, so a test run with the other rules excluded still refuses`() {
    fixture()
    describedTestIn("test", "DescribedTest", "assertThat(1).as(\"one\").isEqualTo(1);")

    assertThat(inProcess("test", "--dry-run").build().output).doesNotContain("assertionDescription")
    assertThat(refusedSitesIn(inProcess("test", "-x", "processStartPolicyTest").buildAndFail().output))
        .containsExactly("  - src/test/java/fx/DescribedTest.java:7: org.assertj.core.api.AbstractObjectAssert.as")
  }

  private fun compiledInto(directory: String, path: String, source: String) {
    val file = root.resolve("outside-sources/$path").apply { parentFile.mkdirs() }.apply { writeText(source) }
    val javac = javax.tools.ToolProvider.getSystemJavaCompiler()
    val diagnostics = java.io.StringWriter()
    javac.getStandardFileManager(null, null, Charsets.UTF_8).use { manager ->
      val compiled = javac.getTask(
          diagnostics,
          manager,
          null,
          listOf("-d", root.resolve(directory).path, "-classpath", System.getProperty("fixture.test.libraries"), "-proc:none", "-nowarn"),
          null,
          manager.getJavaFileObjectsFromFiles(listOf(file)),
      ).call()
      if (!compiled) {
        throw IllegalStateException(diagnostics.toString())
      }
    }
  }

  @Test
  fun `refuses a groovy test source before it compiles, and leaves Groovy in main and in a source set no test uses alone`() {
    fixture(
        "apply plugin: 'groovy'\nsourceSets { create('extra') }\ndependencies {\n  testImplementation files($groovyLibraries)\n}\n" +
            "dependencies {\n  implementation files($groovyLibraries)\n  extraImplementation files($groovyLibraries)\n}\n" +
            "tasks.withType(GroovyCompile).configureEach {\n  groovyClasspath = files($groovyLibraries)\n}\n",
    )
    write("src/test/groovy/fx/GroovyProbe.groovy", "package fx\n\nclass GroovyProbe {\n}\n")
    write("src/main/groovy/fx/GroovyMain.groovy", "package fx\n\nclass GroovyMain {\n}\n")
    write("src/extra/groovy/fx/GroovyExtra.groovy", "package fx\n\nclass GroovyExtra {\n}\n")

    inProcess("compileExtraGroovy").build()

    assertThat(inProcess("test").buildAndFail().output).contains(
        ":compileTestGroovy compiles Groovy test sources, which the assertion description rule cannot read, because a" +
            " Groovy call names its target only when it runs. Write the test in Java or Kotlin.",
    )
    assertThat(root.resolve("build/classes/groovy/test").walkTopDown().filter { file -> file.extension == "class" }.toList()).isEmpty()
    assertThat(root.resolve("build/classes/groovy/main/fx/GroovyMain.class")).isFile()
    assertThat(root.resolve("build/classes/groovy/extra/fx/GroovyExtra.class")).isFile()
  }

  @Test
  fun `refuses a Scala test source before it compiles`() {
    fixture("tasks.register('compileTestScala')\n")

    assertThat(inProcess("compileTestScala").buildAndFail().output).contains(
        ":compileTestScala compiles Scala test sources, which the assertion description rule cannot read. Write the test in Java or Kotlin.",
    )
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
  fun `fails a test task on a runner that starts a decoy named like a kernel tool, as it fails one elsewhere`() {
    fixture()
    decoyTest("DecoyTest", "sudo")

    val output = forked(githubHostedRunner, "test").buildAndFail().output

    assertThat(output).containsPattern("process-start-\\d+\\.jfr started sudo: /\\S+/sudo\n")
  }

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

  private fun helperIn(path: String, name: String, body: String = "assertThat(1).as(\"one\").isEqualTo(1);") {
    val packageName = path.substringAfter("/java/").replace('/', '.')
    write(
        "$path/$name.java",
        "package $packageName;\n\nimport static org.assertj.core.api.Assertions.assertThat;\n\npublic final class $name {\n" +
            "  public static void holds() {\n    $body\n  }\n}\n",
    )
  }

  @Test
  fun `refuses test classes another project's test task runs, at the compile that made them`() {
    fixture()
    write("settings.gradle", "rootProject.name = 'fixture'\ninclude 'bare'\n")
    write(
        "bare/build.gradle",
        """
        plugins {
          id 'base'
          id 'dev.marcinromanowski.warden.kernel-tests'
        }
        evaluationDependsOn(':')
        def tests = rootProject.sourceSets.test
        tasks.register('bareTest', Test) {
          testClassesDirs = tests.output.classesDirs
          classpath = tests.runtimeClasspath
          useJUnitPlatform()
          binaryResultsDirectory = layout.buildDirectory.dir('bare-binary')
          reports.junitXml.outputLocation = layout.buildDirectory.dir('bare-xml')
          reports.html.outputLocation = layout.buildDirectory.dir('bare-html')
        }
        """.trimIndent(),
    )
    describedTestIn("test", "DescribedTest", "assertThat(1).as(\"one\").isEqualTo(1);")

    assertThat(refusedSitesIn(inProcess(":bare:bareTest").buildAndFail().output))
        .containsExactly("  - src/test/java/fx/DescribedTest.java:7: org.assertj.core.api.AbstractObjectAssert.as")
  }

  @Test
  fun `resolves no classpath to decide that a suite's own source set is test code`() {
    fixtureWithIntegrationTests()
    root.resolve("build.gradle").appendText(
        "\n" + """
        configurations {
          unrelatedRuntimeClasspath {
            canBeResolved = true
            canBeConsumed = false
          }
        }
        dependencies {
          unrelatedRuntimeClasspath 'org.example:not-in-any-repository:1.0'
          integrationTestRuntimeOnly 'org.example:not-in-any-repository:1.0'
        }
        """.trimIndent() + "\n",
    )

    forked(machine, "test").build()

    assertThat(classesRunBy("test")).contains("PlainTest")
  }

  @Test
  fun `checks a test source set whose build directory sits outside the root`(@TempDir outside: File) {
    fixture("layout.buildDirectory = file('${outside.invariantSeparatorsPath}')")
    describedTestIn("test", "DescribedTest", "assertThat(1).as(\"one\").isEqualTo(1);")

    assertThat(refusedSitesIn(inProcess("test").buildAndFail().output))
        .containsExactly("  - src/test/java/fx/DescribedTest.java:7: org.assertj.core.api.AbstractObjectAssert.as")
  }

  @Test
  fun `tracks the scanner as an input of each compile task of a test source set`() {
    fixture(
        """
        tasks.register('inputsOfTest') {
          def test = tasks.named('compileTestJava')
          doLast {
            def scanner = new File(dev.marcinromanowski.warden.buildlogic.AssertionDescriptions.protectionDomain.codeSource.location.toURI())
            println('scanner=' + test.get().inputs.files.files.contains(scanner))
          }
        }
        """.trimIndent(),
    )

    assertThat(inProcess("inputsOfTest").build().output).contains("scanner=true")
  }

  @Test
  fun `refuses test fixtures and a test-support variant the tests run, and leaves a source set no test runs to production`() {
    fixture(
        """
        apply plugin: 'java-test-fixtures'
        group = 'fixture'
        sourceSets {
          create('testSupport')
          create('release17') { java.srcDirs = sourceSets.main.java.srcDirs }
        }
        java {
          registerFeature('testSupport') { usingSourceSet(sourceSets.testSupport) }
        }
        dependencies {
          implementation files($libraries)
          testFixturesImplementation files($libraries)
          testSupportImplementation files($libraries)
          release17Implementation files($libraries)
          testImplementation(project(':')) { capabilities { requireCapability('fixture:fixture-test-support') } }
        }
        def fat = tasks.register('fatJar', Jar) {
          archiveClassifier = 'fat'
          from(sourceSets.main.output)
        }
        def multiRelease = tasks.register('multiReleaseJar', Jar) {
          archiveClassifier = 'multi-release'
          manifest { attributes('Multi-Release': 'true') }
          from(sourceSets.main.output)
          into('META-INF/versions/17') { from(sourceSets.release17.output) }
        }
        dependencies {
          testRuntimeOnly files(fat, multiRelease)
        }
        """.trimIndent(),
    )
    helperIn("src/main/java/fx", "Production", "if (System.nanoTime() < 0) throw new AssertionError(\"unreachable\");")
    helperIn("src/testFixtures/java/fx", "Fixture")
    helperIn("src/testSupport/java/fx", "Support")

    val output = inProcess("test").buildAndFail().output

    assertThat(refusedSitesIn(output)).containsExactly("  - src/testFixtures/java/fx/Fixture.java:7: org.assertj.core.api.AbstractObjectAssert.as")
    assertThat(output).contains(":compileTestFixturesJava refuses 1 assertion description")

    helperIn("src/testFixtures/java/fx", "Fixture", "assertThat(1).isEqualTo(1);")

    assertThat(refusedSitesIn(inProcess("test").buildAndFail().output))
        .containsExactly("  - src/testSupport/java/fx/Support.java:7: org.assertj.core.api.AbstractObjectAssert.as")

    helperIn("src/testSupport/java/fx", "Support", "assertThat(1).isEqualTo(1);")

    forked(machine, "test", "compileRelease17Java").build()
    assertThat(classesRunBy("test")).contains("PlainTest")
  }

  @Test
  fun `refuses a main class that declares a JUnit test, and passes one that declares none even where a test task runs it`() {
    fixture(
        """
        dependencies {
          implementation files($libraries)
        }
        tasks.register('mainTests', Test) {
          testClassesDirs = sourceSets.main.output.classesDirs
          classpath = sourceSets.test.runtimeClasspath
        }
        """.trimIndent(),
    )
    helperIn("src/main/java/fx", "Production", "if (System.nanoTime() < 0) throw new AssertionError(\"unreachable\");")
    write(
        "src/main/java/fx/MarkedTest.java",
        "package fx;\n\n@org.junit.platform.commons.annotation.Testable\n@java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)\n" +
            "public @interface MarkedTest {\n}\n",
    )
    write(
        "src/main/java/fx/MainSuite.java",
        "package fx;\n\nimport static org.assertj.core.api.Assertions.assertThat;\n\npublic class MainSuite {\n" +
            "  @org.junit.jupiter.api.Test\n  void holds() {\n    assertThat(1).as(\"one\").isEqualTo(1);\n  }\n}\n",
    )
    write(
        "src/main/java/fx/MarkedSuite.java",
        "package fx;\n\nimport static org.assertj.core.api.Assertions.assertThat;\n\npublic class MarkedSuite {\n" +
            "  @MarkedTest\n  void holds() {\n    assertThat(1).as(\"one\").isEqualTo(1);\n  }\n}\n",
    )

    val output = inProcess("mainTests").buildAndFail().output

    assertThat(output).contains(":compileJava refuses 2 assertion descriptions")
    assertThat(refusedSitesIn(output)).containsExactly(
        "  - src/main/java/fx/MainSuite.java:8: org.assertj.core.api.AbstractObjectAssert.as",
        "  - src/main/java/fx/MarkedSuite.java:8: org.assertj.core.api.AbstractObjectAssert.as",
    )

    write(
        "src/main/java/fx/MainSuite.java",
        "package fx;\n\nimport static org.assertj.core.api.Assertions.assertThat;\n\npublic class MainSuite {\n" +
            "  @org.junit.jupiter.api.Test\n  void holds() {\n    assertThat(Production.class).isNotNull();\n  }\n}\n",
    )
    root.resolve("src/main/java/fx/MarkedSuite.java").delete()

    forked(machine, "test", "mainTests").build()
  }

  private fun refusedRoutesIn(path: String): List<String> =
      root.resolve(path).readLines().mapIndexedNotNull { index, line ->
        if (Regex("// [A-Z]\\d+").containsMatchIn(line)) "  - $path:${index + 1}" else null
      }

  @Test
  fun `refuses every Java habit route the reviews wrote, each on its own line`() {
    fixture()
    write(
        "src/test/java/fx/RoutesTest.java",
        javaClass.getResource("/routes/RoutesTest.java.txt")!!.readText(),
    )

    assertThat(refusedSitesIn(inProcess("compileTestJava").buildAndFail().output).map { site -> site.substringBeforeLast(": ") })
        .containsExactlyElementsOf(refusedRoutesIn("src/test/java/fx/RoutesTest.java"))
  }

  @Test
  fun `refuses every Kotlin habit route the reviews wrote, each on its own line`() {
    kotlinFixture()
    write(
        "src/test/kotlin/fx/RoutesTest.kt",
        javaClass.getResource("/routes/RoutesTest.kt.txt")!!.readText(),
    )

    assertThat(refusedSitesIn(inProcess("compileTestKotlin").buildAndFail().output).map { site -> site.substringBeforeLast(": ") }.distinct())
        .containsExactlyElementsOf(refusedRoutesIn("src/test/kotlin/fx/RoutesTest.kt"))
  }

  private fun twoProjects() {
    write("settings.gradle", "rootProject.name = 'fixture'\ninclude 'app', 'lib'\n")
    listOf("app", "lib").forEach { name ->
      write(
          "$name/build.gradle",
          """
          plugins {
            id 'java'
            id 'java-test-fixtures'
            id 'dev.marcinromanowski.warden.kernel-tests'
          }
          dependencies {
            implementation files($libraries)
            testFixturesImplementation files($libraries)
            testImplementation files($libraries)
            ${if (name == "app") "testImplementation testFixtures(project(':lib'))" else ""}
          }
          tasks.withType(Test).configureEach { useJUnitPlatform() }
          """.trimIndent(),
      )
      helperIn("$name/src/main/java/fx/$name", "Main${name.replaceFirstChar(Char::uppercase)}", "assertThat(1).isEqualTo(1);")
      helperIn("$name/src/testFixtures/java/fx/$name", "Fixture${name.replaceFirstChar(Char::uppercase)}", "assertThat(1).isEqualTo(1);")
      write(
          "$name/src/test/java/fx/$name/${name.replaceFirstChar(Char::uppercase)}Test.java",
          "package fx.$name;\n\nclass ${name.replaceFirstChar(Char::uppercase)}Test {\n  @org.junit.jupiter.api.Test void holds() {\n  }\n}\n",
      )
    }
  }

  private fun outcomesOf(result: org.gradle.testkit.runner.BuildResult, vararg tasks: String): List<TaskOutcome?> =
      tasks.map { task -> result.task(task)?.outcome }

  @ParameterizedTest
  @CsvSource("--no-configuration-cache", "--configuration-cache")
  fun `gives the same verdict and up-to-date state on three parallel runs`(cache: String) {
    twoProjects()
    val checked = arrayOf(":app:compileTestJava", ":lib:compileTestFixturesJava", ":app:test")

    val runs = (1..3).map { outcomesOf(forked(machine, "test", "--parallel", cache).build(), *checked) }

    assertThat(runs).containsExactly(
        listOf(TaskOutcome.SUCCESS, TaskOutcome.SUCCESS, TaskOutcome.SUCCESS),
        listOf(TaskOutcome.UP_TO_DATE, TaskOutcome.UP_TO_DATE, TaskOutcome.UP_TO_DATE),
        listOf(TaskOutcome.UP_TO_DATE, TaskOutcome.UP_TO_DATE, TaskOutcome.UP_TO_DATE),
    )

    helperIn("lib/src/testFixtures/java/fx/lib", "FixtureLib")
    val refusals = (1..3).map { refusedSitesIn(forked(machine, "test", "--parallel", cache).buildAndFail().output) }

    assertThat(refusals.distinct()).containsExactly(listOf("  - lib/src/testFixtures/java/fx/lib/FixtureLib.java:7: org.assertj.core.api.AbstractObjectAssert.as"))
  }

  @Test
  fun `reruns no test task after a main change in another project, and lets an unrelated compile error block none`() {
    twoProjects()
    write("settings.gradle", "rootProject.name = 'fixture'\ninclude 'app', 'lib', 'other'\n")
    write("other/build.gradle", "plugins {\n  id 'java'\n  id 'dev.marcinromanowski.warden.kernel-tests'\n}\n")
    write("other/src/main/java/fx/other/Other.java", "package fx.other;\n\npublic class Other {\n}\n")
    forked(machine, ":app:test", ":other:compileJava").build()

    write("other/src/main/java/fx/other/Other.java", "package fx.other;\n\npublic class Other {\n  int changed;\n}\n")
    val changed = forked(machine, ":app:test", ":other:compileJava").build()
    write("other/src/main/java/fx/other/Other.java", "package fx.other;\n\npublic class Other {\n  broken\n}\n")
    val broken = forked(machine, ":app:test").build()

    assertThat(outcomesOf(changed, ":other:compileJava", ":app:compileTestJava", ":app:test"))
        .containsExactly(TaskOutcome.SUCCESS, TaskOutcome.UP_TO_DATE, TaskOutcome.UP_TO_DATE)
    assertThat(outcomesOf(broken, ":app:test")).containsExactly(TaskOutcome.UP_TO_DATE)
  }

  @Test
  fun `checks a source set again once a test task starts to use it`() {
    fixture(
        """
        sourceSets { create('helpers') }
        dependencies {
          helpersImplementation files($libraries)
        }
        """.trimIndent(),
    )
    helperIn("src/helpers/java/fx", "Helper")

    assertThat(inProcess("compileHelpersJava").build().task(":compileHelpersJava")?.outcome).isEqualTo(TaskOutcome.SUCCESS)

    root.resolve("build.gradle").appendText("\ndependencies {\n  testRuntimeOnly sourceSets.helpers.output\n}\n")

    assertThat(refusedSitesIn(inProcess("compileHelpersJava").buildAndFail().output))
        .containsExactly("  - src/helpers/java/fx/Helper.java:7: org.assertj.core.api.AbstractObjectAssert.as")
  }

  @Test
  fun `checks at each compile task only the classes it compiled`() {
    kotlinFixture()
    write(
        "src/test/kotlin/fx/Described.kt",
        "package fx\n\nimport org.assertj.core.api.Assertions.assertThat\n\nclass Described {\n  fun holds() {\n    assertThat(1).`as`(\"one\").isEqualTo(1)\n  }\n}\n",
    )

    assertThat(refusedSitesIn(inProcess("compileTestKotlin").buildAndFail().output))
        .containsExactly("  - src/test/kotlin/fx/Described.kt:7: org.assertj.core.api.AbstractObjectAssert.as")
    assertThat(inProcess("compileTestJava").build().task(":compileTestJava")?.outcome).isEqualTo(TaskOutcome.SUCCESS)
  }

  @Test
  fun `looks up a Kotlin line inlined from main, and refuses the test's own`() {
    kotlinFixture()
    root.resolve("build.gradle").appendText(
        """

        def mainKotlin = objects.sourceDirectorySet('mainKotlin', 'mainKotlin')
        mainKotlin.srcDir('src/main/kotlin')
        sourceSets.main.allSource.source(mainKotlin)
        def mainKotlinClasses = layout.buildDirectory.dir('classes/kotlin/main')
        def mainKotlinSources = fileTree('src/main/kotlin')
        def compileKotlin = tasks.register('compileKotlin', JavaExec) {
          classpath = files($kotlinCompiler)
          mainClass = 'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler'
          inputs.files(mainKotlinSources)
          outputs.dir(mainKotlinClasses)
          def libraries = files($kotlinLibraries)
          argumentProviders.add({
            ['-d', mainKotlinClasses.get().asFile.path, '-jvm-target', '17', '-no-stdlib', '-no-reflect', '-classpath', libraries.asPath] +
                mainKotlinSources.files*.path
          } as CommandLineArgumentProvider)
        }
        sourceSets.main.output.classesDirs.from(files(mainKotlinClasses).builtBy(compileKotlin))
        tasks.named('compileTestKotlin') { dependsOn compileKotlin }
        """.trimIndent() + "\n",
    )
    write("src/main/kotlin/fx/Production.kt", "package fx\n\ninline fun <T : Any> present(value: T?): T = value ?: throw AssertionError(\"unreachable\")\n")
    write(
        "src/test/kotlin/fx/UsesProduction.kt",
        "package fx\n\nclass UsesProduction {\n  fun holds(value: String?) {\n    present(value)\n    if (value == null) throw AssertionError(\"own\")\n  }\n}\n",
    )

    assertThat(refusedSitesIn(inProcess("compileTestKotlin").buildAndFail().output))
        .containsExactly("  - src/test/kotlin/fx/UsesProduction.kt:6: new java.lang.AssertionError")
  }

  @Test
  fun `runs no refused class in a test task that skips its compile`() {
    fixture()
    describedTestIn("test", "DescribedTest", "assertThat(1).as(\"one\").isEqualTo(1);")

    inProcess("compileTestJava").buildAndFail()
    forked(machine, "test", "-x", "compileTestJava").build()

    assertThat(classesRunBy("test")).contains("PlainTest").doesNotContain("DescribedTest")
  }

  @Test
  fun `leaves the process start rule up to date when its sources are`() {
    fixture()

    inProcess("processStartPolicyTest").build()

    assertThat(inProcess("processStartPolicyTest").build().task(":processStartPolicyTest")?.outcome).isEqualTo(TaskOutcome.UP_TO_DATE)
    assertThat(root.resolve("build/process-start-policy/processStartPolicyTest.txt"))
        .hasContent("processStartPolicyTest: no process start outside a declared process start helper.")
  }

  @Test
  fun `refuses a feature named unlike its source set, and a source set a test task has on its classpath directly`() {
    fixture(
        """
        group = 'fixture'
        sourceSets {
          create('support2')
          create('direct')
        }
        java {
          registerFeature('otherName') { usingSourceSet(sourceSets.support2) }
        }
        dependencies {
          support2Implementation files($libraries)
          directImplementation files($libraries)
          testImplementation(project(':')) { capabilities { requireCapability('fixture:fixture-other-name') } }
        }
        tasks.named('test') {
          classpath += sourceSets.direct.output
        }
        """.trimIndent(),
    )
    helperIn("src/support2/java/fx", "Support")
    helperIn("src/direct/java/fx", "Direct")

    assertThat(refusedSitesIn(inProcess("compileSupport2Java").buildAndFail().output))
        .containsExactly("  - src/support2/java/fx/Support.java:7: org.assertj.core.api.AbstractObjectAssert.as")
    assertThat(refusedSitesIn(inProcess("compileDirectJava").buildAndFail().output))
        .containsExactly("  - src/direct/java/fx/Direct.java:7: org.assertj.core.api.AbstractObjectAssert.as")
  }

  @Test
  fun `refuses a Groovy source set once a test task starts to use it`() {
    fixture(
        "apply plugin: 'groovy'\nsourceSets { create('extra') }\ndependencies {\n  extraImplementation files($groovyLibraries)\n}\n" +
            "tasks.withType(GroovyCompile).configureEach {\n  groovyClasspath = files($groovyLibraries)\n}\n",
    )
    write("src/extra/groovy/fx/GroovyExtra.groovy", "package fx\n\nclass GroovyExtra {\n}\n")

    assertThat(inProcess("compileExtraGroovy").build().task(":compileExtraGroovy")?.outcome).isEqualTo(TaskOutcome.SUCCESS)

    root.resolve("build.gradle").appendText("\ndependencies {\n  testRuntimeOnly sourceSets.extra.output\n}\n")

    assertThat(inProcess("compileExtraGroovy").buildAndFail().output)
        .contains(":compileExtraGroovy compiles Groovy test sources, which the assertion description rule cannot read")
  }
}
