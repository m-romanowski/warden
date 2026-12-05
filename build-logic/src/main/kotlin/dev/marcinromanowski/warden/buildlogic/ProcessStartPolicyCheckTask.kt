package dev.marcinromanowski.warden.buildlogic

import dev.marcinromanowski.warden.kernelguard.KernelTools
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.io.File

abstract class ProcessStartPolicyCheckTask : DefaultTask() {

  @get:InputFiles
  @get:PathSensitive(PathSensitivity.RELATIVE)
  abstract val javaDirectories: ConfigurableFileCollection

  @get:InputFiles
  @get:PathSensitive(PathSensitivity.RELATIVE)
  abstract val helpers: ConfigurableFileCollection

  @get:Input
  @get:Optional
  abstract val sourceEncoding: Property<String>

  @get:Internal
  abstract val projectRoot: DirectoryProperty

  @get:OutputFile
  abstract val verdict: RegularFileProperty

  @TaskAction
  fun enforcePolicy() {
    val root = projectRoot.get().asFile.canonicalFile
    val relative = { file: File -> file.canonicalFile.relativeTo(root).invariantSeparatorsPath }
    val declared = helpers.files.map { file -> file.canonicalFile }
    val missing = declared.filterNot { file -> file.isFile }
    if (missing.isNotEmpty()) {
      throw GradleException(
          "$path declares a process start helper that does not exist: ${missing.joinToString(", ", transform = relative)}",
      )
    }
    val outside = if (declared.isEmpty()) "a declared process start helper" else declared.joinToString(", ", transform = relative)
    val encoding = CommentPolicy.sourceCharset(sourceEncoding.orNull)
    val sites = javaDirectories.asFileTree
        .matching { include("**/*.java") }
        .files
        .filter { file -> file.canonicalFile !in declared }
        .sortedBy { file -> file.invariantSeparatorsPath }
        .flatMap { file ->
          ProcessStarts.sitesIn(file.readText(encoding)).map { site -> "  - ${relative(file)}:${site.line}: ${site.spelling}" }
        }
    if (sites.isNotEmpty()) {
      throw GradleException(
          "${sites.size} process starts outside $outside:\n${sites.joinToString("\n")}\n\n" +
              "A test starts a process through the build's process start helper, which refuses" +
              " ${KernelTools.NAMES.joinToString(", ")} outside a provisioned guest or a GitHub-hosted runner.",
      )
    }
    val passed = "$name: no process start outside $outside."
    verdict.get().asFile.apply { parentFile.mkdirs() }.writeText(passed + "\n")
    logger.lifecycle(passed)
  }
}
