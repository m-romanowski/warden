package dev.marcinromanowski.warden.buildlogic

import dev.marcinromanowski.warden.kernelguard.KernelEnvironment
import org.gradle.api.Action
import org.gradle.api.GradleException
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.Task
import org.gradle.api.plugins.jvm.JvmTestSuite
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
        dependsOn(processStartPoliciesOf(project, this))
        doFirst(RequireTheKernelGuard(guard))
        if (this !is EnforcementGate) {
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
      useJUnitPlatform { excludeTags(SESSION_SWEEP) }
      mustRunAfter(project.tasks.withType(SessionSweepGate::class.java))
    }
    gate.configure { dependsOn(sweepGate, kernelGate) }
  }

  private fun gateName(suite: JvmTestSuite, gate: String): String =
      if (suite.name == DEFAULT_SUITE) gate else suite.name + gate.replaceFirstChar { first -> first.uppercase() }

  private fun configureGate(gate: EnforcementGate, sourceSet: SourceSet, tagExpression: String) {
    gate.group = "verification"
    gate.testClassesDirs = sourceSet.output.classesDirs
    gate.classpath = sourceSet.runtimeClasspath
    gate.useJUnitPlatform { includeTags(tagExpression) }
    gate.doNotTrackState("A gate's verdict belongs to the kernel it ran on, never to an earlier run or another machine")
    gate.doFirst(RefuseOutsideAKernelEnvironment())
  }

  private fun registerProcessStartPolicy(project: Project, sourceSet: SourceSet, extension: KernelTestsExtension) {
    val compileTaskName = sourceSet.compileJavaTaskName
    val policy = project.tasks.register(
        processStartPolicyName(sourceSet),
        ProcessStartPolicyCheckTask::class.java,
    ) {
      group = "verification"
      description = "Refuses a process start in the ${sourceSet.name} sources anywhere but the declared helper."
      javaDirectories.from(sourceSet.java.sourceDirectories)
      helpers.from(extension.processStartHelpers)
      sourceEncoding.set(
          project.provider { project.tasks.named(compileTaskName, JavaCompile::class.java).get() }
              .map { task -> task.options.encoding },
      )
      projectRoot.set(project.rootProject.layout.projectDirectory)
    }
    project.tasks.named("check") { dependsOn(policy) }
  }

  private fun processStartPolicyName(sourceSet: SourceSet): String =
      "processStartPolicy${sourceSet.name.replaceFirstChar { first -> first.uppercase() }}"

  private fun processStartPoliciesOf(project: Project, test: Test) = project.provider {
    val testClasses = test.testClassesDirs.files
    val policies = project.extensions
        .getByType(SourceSetContainer::class.java)
        .filter { sourceSet -> sourceSet.name != SourceSet.MAIN_SOURCE_SET_NAME }
        .filter { sourceSet -> sourceSet.output.classesDirs.files.any { directory -> directory in testClasses } }
        .map { sourceSet -> processStartPolicyName(sourceSet) }
    policies.ifEmpty { project.tasks.withType(ProcessStartPolicyCheckTask::class.java).names.toList() }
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
    const val KERNEL = "kernel"
    const val SESSION_SWEEP = "session-sweep"
    const val DEFAULT_SUITE = "test"
  }
}
