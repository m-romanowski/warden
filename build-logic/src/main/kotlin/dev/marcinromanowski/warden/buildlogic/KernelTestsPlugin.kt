package dev.marcinromanowski.warden.buildlogic

import dev.marcinromanowski.warden.kernelguard.GateVerdict
import dev.marcinromanowski.warden.kernelguard.KernelEnvironment
import org.gradle.api.Action
import org.gradle.api.GradleException
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.Task
import org.gradle.api.file.FileCollection
import org.gradle.api.internal.tasks.testing.filter.DefaultTestFilter
import org.gradle.api.internal.tasks.testing.filter.TestSelectionMatcher
import org.gradle.api.plugins.jvm.JvmTestSuite
import org.gradle.api.provider.Provider
import org.gradle.api.tasks.ClasspathNormalizer
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.SourceSet
import org.gradle.api.tasks.SourceSetContainer
import org.gradle.api.tasks.TaskProvider
import org.gradle.api.tasks.compile.JavaCompile
import org.gradle.api.tasks.testing.Test
import org.gradle.process.CommandLineArgumentProvider
import org.gradle.testing.base.TestingExtension
import java.io.File

class KernelTestsPlugin : Plugin<Project> {

  override fun apply(project: Project) {
    val extension = project.extensions.create("kernelTests", KernelTestsExtension::class.java)
    project.pluginManager.withPlugin("java-base") {
      refuseAssertionDescriptions(project)
      val guard = guardLibrary()
      val gate = project.tasks.register(GATE) {
        group = "verification"
        description = "Runs every real-kernel test of this project, in a provisioned guest or on a GitHub-hosted runner."
      }
      project.pluginManager.withPlugin("jvm-test-suite") {
        project.extensions
            .getByType(TestingExtension::class.java)
            .suites
            .withType(JvmTestSuite::class.java)
            .all { registerSuite(project, this, guard, gate) }
      }
      project.tasks.withType(Test::class.java).configureEach {
        dependsOn(unmatchedProcessStartPoliciesOf(project, this))
        doFirst(RequireTheKernelGuard(guard))
        if (this !is EnforcementGate) {
          systemProperty(KernelEnvironment.ENFORCEMENT_GATE_PROPERTY, KernelEnvironment.OUTSIDE_ENFORCEMENT_GATE)
          useJUnitPlatform { excludeTags(KERNEL) }
          recordProcessStarts(project, this)
        }
      }
      project.extensions
          .getByType(SourceSetContainer::class.java)
          .matching { sourceSet -> sourceSet.name != SourceSet.MAIN_SOURCE_SET_NAME }
          .all { registerProcessStartPolicy(project, this, extension) }
    }
  }

  private fun refuseAssertionDescriptions(project: Project) {
    val root = project.isolated.rootProject.projectDirectory.asFile
    val scanner = project.files(AssertionDescriptionCheck.classpath())
    val sourceSets = project.extensions.getByType(SourceSetContainer::class.java)
    sourceSets.all {
      val sourceSet = this
      val main = name == SourceSet.MAIN_SOURCE_SET_NAME
      val testCode = if (main) project.provider { true } else testCodeOf(project, this)
      val compileTasks = setOf(compileJavaTaskName, getCompileTaskName("kotlin"))
      val check = RefuseAssertionDescriptions(
          root,
          output.classesDirs,
          project.files(project.provider { compileClasspath }, output.classesDirs),
          project.files(project.provider { allSource.srcDirs }),
          project.files(project.provider { sourceSets.filter { other -> other != sourceSet }.map { other -> other.output.classesDirs } }),
          testCode,
          main,
      )
      project.tasks.matching { task -> task.name in compileTasks }.configureEach {
        inputs.files(scanner).withPropertyName("assertionDescriptionScanner").withNormalizer(ClasspathNormalizer::class.java)
        inputs.property("assertionDescriptionTestCode", testCode)
        doLast(check)
      }
      if (!main) {
        UNREADABLE_LANGUAGES.forEach { (language, reason) ->
          project.tasks.matching { task -> task.name == getCompileTaskName(language.lowercase()) }.configureEach {
            inputs.property("assertionDescriptionTestCode", testCode)
            doFirst(RefuseUnreadableTestSources(language, reason, testCode))
          }
        }
      }
    }
  }

  private fun testCodeOf(project: Project, sourceSet: SourceSet) = project.provider {
    val built = sourceSet.output.classesDirs.files +
        project.tasks.findByName(sourceSet.jarTaskName)?.outputs?.files?.files.orEmpty()
    val tests = project.tasks.withType(Test::class.java).toList()
    tests.any { test -> test.testClassesDirs.files.any(built::contains) } || tests.any { test -> test.classpath.files.any(built::contains) }
  }

  private fun registerSuite(project: Project, suite: JvmTestSuite, guard: File, gate: TaskProvider<Task>) {
    val sourceSet = suite.sources
    project.dependencies.add(sourceSet.implementationConfigurationName, project.files(guard))
    val services = project.tasks.register(
        "${sourceSet.name}KernelGuardServices",
        KernelGuardServices::class.java,
    ) {
      description = "Registers the kernel guard's JUnit services in the ${suite.name} suite's own resources, so a runtime" +
          " classpath that lost the guard fails to launch instead of running kernel classes unfiltered."
      this.guard.from(guard)
      outputDirectory.set(project.layout.buildDirectory.dir("generated/kernel-guard-services/${sourceSet.name}"))
    }
    sourceSet.resources.srcDir(services)
    val sweepGate = project.tasks.register(gateName(suite, SWEEP_GATE), SessionSweepGate::class.java) {
      description = "Runs the ${suite.name} suite's real-kernel tests that sweep abandoned sessions, before every other one."
      configureGate(this, sourceSet, "$KERNEL & $SESSION_SWEEP")
    }
    val kernelGate = project.tasks.register(gateName(suite, KERNEL_GATE), KernelGate::class.java) {
      description = "Runs every other real-kernel test of the ${suite.name} suite for this host's platform."
      configureGate(this, sourceSet, KERNEL)
      useJUnitPlatform { excludeTags(SESSION_SWEEP, OWN_ADDRESS_SETUP) }
      mustRunAfter(project.tasks.withType(SessionSweepGate::class.java))
    }
    project.tasks.register(gateName(suite, OWN_ADDRESS_GATE), OwnAddressGate::class.java) {
      description = "Runs the ${suite.name} suite's real-kernel tests that need the own-address setup of" +
          " scripts/own-address-setup.sh, so no other gate runs them."
      configureGate(this, sourceSet, "$KERNEL & $OWN_ADDRESS_SETUP")
      mustRunAfter(project.tasks.withType(SessionSweepGate::class.java), project.tasks.withType(KernelGate::class.java))
    }
    gate.configure { dependsOn(sweepGate, kernelGate) }
  }

  private fun gateName(suite: JvmTestSuite, gate: String): String =
      if (suite.name == DEFAULT_SUITE) gate else suite.name + gate.replaceFirstChar { first -> first.uppercase() }

  private fun configureGate(gate: EnforcementGate, sourceSet: SourceSet, tagExpression: String) {
    val temporaryDirectories = gate.project.gradle.sharedServices.registerIfAbsent(
        GateTemporaryDirectories.NAME,
        GateTemporaryDirectories::class.java,
    ) {}
    gate.usesService(temporaryDirectories)
    gate.doFirst(GiveTheGateAFreshTemporaryDirectory(temporaryDirectories))
    gate.group = "verification"
    gate.testClassesDirs = sourceSet.output.classesDirs
    gate.classpath = sourceSet.runtimeClasspath
    gate.jvmArgs("--enable-native-access=ALL-UNNAMED")
    gate.useJUnitPlatform { includeTags(tagExpression) }
    gate.doNotTrackState("A gate's verdict belongs to the kernel it ran on, never to an earlier run or another machine")
    gate.filter.isFailOnNoMatchingTests = false
    gate.doFirst(RequireTheFilterToSelectADueClass(sourceSet.output.classesDirs, gate.classpath, gateTagOf(gate)))
    gate.doFirst(RefuseOutsideAKernelEnvironment())
    gate.systemProperty(KernelEnvironment.ENFORCEMENT_GATE_PROPERTY, KernelEnvironment.IN_ENFORCEMENT_GATE)
    val markerReports = gate.project.layout.buildDirectory
        .dir("enforcement-gate-markers/${gate.name}")
        .get()
        .asFile
    gate.systemProperty(KernelEnvironment.ENFORCEMENT_GATE_REPORTS_PROPERTY, markerReports.absolutePath)
    gate.markerReports = markerReports
    gate.doFirst(ClearMarkerReports(markerReports))
    gate.doLast(RequireEveryJvmReadAsAGate(markerReports))
    gate.doLast(
        RequireEveryDueKernelClassRun(
            sourceSet.output.classesDirs,
            gate.classpath,
            gate.reports.junitXml.outputLocation.get().asFile,
            gateTagOf(gate),
        ),
    )
  }

  private fun gateTagOf(gate: EnforcementGate): String = when (gate) {
    is SessionSweepGate -> SESSION_SWEEP
    is OwnAddressGate -> OWN_ADDRESS_SETUP
    else -> GateVerdict.THE_KERNEL_GATE
  }

  private fun registerProcessStartPolicy(project: Project, sourceSet: SourceSet, extension: KernelTestsExtension) {
    val policy = project.tasks.register(
        processStartPolicyName(sourceSet),
        ProcessStartPolicyCheckTask::class.java,
    ) {
      group = "verification"
      description = "Refuses a process start in the ${sourceSet.name} sources anywhere but the declared helper."
      javaDirectories.from(sourceSet.java.sourceDirectories)
      helpers.from(extension.processStartHelpers)
      sourceEncoding.set(javaEncodingOf(project, sourceSet))
      projectRoot.set(project.isolated.rootProject.projectDirectory)
      verdict.set(project.layout.buildDirectory.file("process-start-policy/${processStartPolicyName(sourceSet)}.txt"))
    }
    project.tasks.named("check") { dependsOn(policy) }
    val compileTaskName = sourceSet.compileJavaTaskName
    project.tasks.withType(JavaCompile::class.java)
        .matching { task -> task.name == compileTaskName }
        .configureEach { dependsOn(policy) }
  }

  private fun javaEncodingOf(project: Project, sourceSet: SourceSet) =
      project.provider { project.tasks.named(sourceSet.compileJavaTaskName, JavaCompile::class.java).get() }
          .map { task -> task.options.encoding }

  private fun processStartPolicyName(sourceSet: SourceSet): String =
      "processStartPolicy${sourceSet.name.replaceFirstChar { first -> first.uppercase() }}"

  private fun unmatchedProcessStartPoliciesOf(project: Project, test: Test) = project.provider {
    val testClasses = test.testClassesDirs.files
    val own = project.extensions
        .getByType(SourceSetContainer::class.java)
        .filter { sourceSet -> sourceSet.name != SourceSet.MAIN_SOURCE_SET_NAME }
    if (own.any { sourceSet -> sourceSet.output.classesDirs.files.any { directory -> directory in testClasses } }) {
      emptyList()
    } else {
      own.map(::processStartPolicyName)
    }
  }

  private fun recordProcessStarts(project: Project, test: Test) {
    val recordings = project.layout.buildDirectory
        .dir("process-starts/${test.name}")
        .get()
        .asFile
    test.jvmArgumentProviders.add(ProcessStartRecording(recordings))
    test.doFirst(ClearProcessStartRecordings(recordings))
    test.doLast(AuditProcessStartRecordings(recordings))
  }

  private fun guardLibrary(): File = File(
      KernelEnvironment::class.java.protectionDomain.codeSource.location.toURI(),
  )

  internal class RefuseOutsideAKernelEnvironment : Action<Task> {

    override fun execute(task: Task) {
      if (!KernelEnvironment.permitsKernelWork()) {
        throw GradleException(
            "${task.path} starts real sandboxes, so it runs only in a guest that" +
                " scripts/provision-linux-vm.sh or scripts/provision-macos-vm.sh prepared, which holds" +
                " ${KernelEnvironment.MARKER}, or on a GitHub-hosted runner. From this machine, run" +
                " scripts/verify-both-kernels.sh, which runs it in both guests. A guest provisioned" +
                " before ${KernelEnvironment.MARKER} existed needs its provisioning script run once more.",
        )
      }
    }
  }

  internal class GiveTheGateAFreshTemporaryDirectory(
      @get:Internal val directories: Provider<GateTemporaryDirectories>,
  ) : Action<Task> {

    override fun execute(task: Task) {
      val directory = directories.get().create(task.path)
      (task as EnforcementGate).temporaryDirectory = directory
      task.systemProperty("java.io.tmpdir", directory.toString())
      task.systemProperty(KernelEnvironment.GATE_TEMPORARY_DIRECTORY_PROPERTY, directory.toString())
    }
  }

  internal class ClearMarkerReports(private val reports: File) : Action<Task> {

    override fun execute(task: Task) {
      reports.deleteRecursively()
      reports.mkdirs()
    }
  }

  internal class RequireEveryJvmReadAsAGate(private val reports: File) : Action<Task> {

    override fun execute(task: Task) {
      val gate = listOf(GATE_MARKER)
      val reported = reports.listFiles { file -> file.name.endsWith(".markers") }
          .orEmpty()
          .sortedBy { file -> file.name }
          .map { file -> file.readLines() }
      if (reported.isEmpty()) {
        throw GradleException("${task.path} has no report of the marker arguments its JVM received, so it cannot tell it ran as a gate.")
      }
      reported.firstOrNull { markers -> markers != gate }?.let { markers ->
        throw GradleException(
            "${task.path} ran in a JVM that does not read as a gate: it reported ${markers.size} marker arguments: $markers." +
                " A gate's JVM reads as one only with exactly $gate, so a marker from JAVA_TOOL_OPTIONS," +
                " JDK_JAVA_OPTIONS, _JAVA_OPTIONS or an argument file beside the gate's own leaves its kernel classes unrun.",
        )
      }
    }
  }

  internal class RequireTheFilterToSelectADueClass(
      @get:Internal val classesDirectories: FileCollection,
      @get:Internal val classpath: FileCollection,
      @get:Internal val gateTag: String,
  ) : Action<Task> {

    override fun execute(task: Task) {
      val test = task as Test
      val filter = test.filter as DefaultTestFilter
      val includes = (filter.includePatterns + filter.commandLineIncludePatterns).sorted()
      if (includes.isEmpty() && filter.excludePatterns.isEmpty()) {
        return
      }
      val platform = platform()
      val due = GateVerdict.dueClasses(
          classesDirectories.files.map { file -> file.toPath() },
          classpath.files.map { file -> file.toPath() },
          platform,
          gateTag,
          selectionOf(test),
      )
      if (due.isEmpty()) {
        val excludes = if (filter.excludePatterns.isEmpty()) "" else " excluding ${filter.excludePatterns.sorted()}"
        refuseAJvmThatWouldNotReadAsAGate(test)
        throw GradleException(
            "${task.path}'s test filter $includes$excludes selects no kernel class due on $platform, so it would prove nothing.",
        )
      }
    }

    private fun refuseAJvmThatWouldNotReadAsAGate(task: Test) {
      val arguments = task.allJvmArgs + JVM_OPTION_VARIABLES.flatMap { variable ->
        task.environment[variable]?.toString().orEmpty().replace("'", "").replace("\"", "").split(Regex("\\s+"))
      }
      val markers = KernelEnvironment.enforcementGateMarkers(arguments)
      if (markers != listOf(GATE_MARKER)) {
        throw GradleException(
            "${task.path}'s JVM would not read as a gate: it would receive ${markers.size} marker arguments: $markers." +
                " A gate's JVM reads as one only with exactly [$GATE_MARKER], so a marker from JAVA_TOOL_OPTIONS," +
                " JDK_JAVA_OPTIONS, _JAVA_OPTIONS or the build beside the gate's own leaves its kernel classes unrun.",
        )
      }
    }
  }

  internal class RequireEveryDueKernelClassRun(
      @get:Internal val classesDirectories: FileCollection,
      @get:Internal val classpath: FileCollection,
      @get:Internal val results: File,
      @get:Internal val gateTag: String,
  ) : Action<Task> {

    override fun execute(task: Task) {
      val platform = platform()
      val idle = GateVerdict.idleDueClasses(
          classesDirectories.files.map { file -> file.toPath() },
          classpath.files.map { file -> file.toPath() },
          results.toPath(),
          platform,
          gateTag,
          selectionOf(task as Test),
      )
      if (idle.isNotEmpty()) {
        throw GradleException(
            "${task.path} ran nothing of ${idle.joinToString(", ")}, which ${if (idle.size == 1) "is" else "are"} due on " +
                "$platform, so it proved nothing of ${if (idle.size == 1) "it" else "them"}.",
        )
      }
    }
  }

  internal class RefuseAssertionDescriptions(
      private val root: File,
      private val classes: FileCollection,
      private val classpath: FileCollection,
      private val sources: FileCollection,
      private val otherClasses: FileCollection,
      private val testCode: Provider<Boolean>,
      private val main: Boolean,
  ) : Action<Task> {

    override fun execute(task: Task) {
      if (!testCode.get()) {
        return
      }
      val compiled = task.outputs.files.files
      AssertionDescriptionCheck.failureFor(
          task.path,
          classes.files.filter { directory -> directory in compiled },
          classpath.files,
          root,
          sources.files,
          otherClasses.files,
          onlyClassesDeclaringTests = main,
      )?.let { failure -> throw GradleException(failure) }
    }
  }

  internal class RefuseUnreadableTestSources(
      private val language: String,
      private val reason: String,
      private val testCode: Provider<Boolean>,
  ) : Action<Task> {

    override fun execute(task: Task) {
      if (testCode.get()) {
        throw GradleException(
            "${task.path} compiles $language test sources, which the assertion description rule cannot read$reason. Write the test in Java or Kotlin.",
        )
      }
    }
  }

  internal class RequireTheKernelGuard(private val guard: File) : Action<Task> {

    override fun execute(task: Task) {
      if (guard !in (task as Test).classpath.files) {
        throw GradleException(
            "${task.path} runs tests without the kernel guard on its classpath, so a kernel test would run" +
                " there unfiltered. Run it on the runtime classpath of a JVM test suite, which carries the guard.",
        )
      }
    }
  }

  internal class ProcessStartRecording(@get:Internal val recordings: File) : CommandLineArgumentProvider {

    override fun asArguments(): List<String> = listOf(
        "-XX:StartFlightRecording:settings=none,+${ProcessStartAudit.EVENT}#enabled=true,dumponexit=true," +
            "filename=${recordings.absolutePath}/process-start-%p.jfr",
        "-Xlog:jfr+startup=error:stdout",
    )
  }

  internal class ClearProcessStartRecordings(private val recordings: File) : Action<Task> {

    override fun execute(task: Task) {
      recordings.deleteRecursively()
      recordings.mkdirs()
    }
  }

  internal class AuditProcessStartRecordings(private val recordings: File) : Action<Task> {

    override fun execute(task: Task) {
      val read = recordings.listFiles { file -> file.name.endsWith(".jfr") }
          .orEmpty()
          .sortedBy { file -> file.name }
          .map(ProcessStartAudit::read)
      ProcessStartAudit.failureFor(task.path, read)?.let { failure -> throw GradleException(failure) }
    }
  }

  companion object {
    const val GATE = "enforcementGate"
    const val SWEEP_GATE = "sessionSweepEnforcementGate"
    const val KERNEL_GATE = "kernelEnforcementGate"
    const val OWN_ADDRESS_GATE = "ownAddressEnforcementGate"
    const val KERNEL = "kernel"
    const val SESSION_SWEEP = GateVerdict.SESSION_SWEEP
    const val OWN_ADDRESS_SETUP = GateVerdict.OWN_ADDRESS_SETUP
    const val DEFAULT_SUITE = "test"
    private const val GATE_MARKER = "-D${KernelEnvironment.ENFORCEMENT_GATE_PROPERTY}=${KernelEnvironment.IN_ENFORCEMENT_GATE}"
    private val JVM_OPTION_VARIABLES = listOf("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS")

    private fun platform(): String {
      val osName = System.getProperty("os.name")
      return if (osName.startsWith("Mac")) "MAC" else if (osName.startsWith("Linux")) "LINUX" else osName
    }

    private fun selectionOf(test: Test): GateVerdict.TestSelection {
      val matcher = TestSelectionMatcher((test.filter as DefaultTestFilter).toSpec())
      return object : GateVerdict.TestSelection {
        override fun selectsClass(className: String) = matcher.matchesTest(className, null)

        override fun selectsMethod(className: String, methodName: String) = matcher.matchesTest(className, methodName)
      }
    }
    val UNREADABLE_LANGUAGES = listOf(
        "Groovy" to ", because a Groovy call names its target only when it runs",
        "Scala" to "",
    )
  }
}
