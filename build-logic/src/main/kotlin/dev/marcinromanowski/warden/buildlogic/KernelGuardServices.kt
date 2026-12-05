package dev.marcinromanowski.warden.buildlogic

import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.tasks.Classpath
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.TaskAction
import java.io.File
import java.util.zip.ZipFile

abstract class KernelGuardServices : DefaultTask() {

  @get:Classpath
  abstract val guard: ConfigurableFileCollection

  @get:OutputDirectory
  abstract val outputDirectory: DirectoryProperty

  @TaskAction
  fun copyRegistrations() {
    val output = outputDirectory.get().asFile
    output.deleteRecursively()
    val registrations = guard.files.flatMap(::registrationsIn)
    if (registrations.isEmpty()) {
      throw GradleException("$path found no $SERVICES registration in the kernel guard ${guard.asPath}")
    }
    registrations.forEach { (name, text) ->
      output.resolve(name)
          .apply { parentFile.mkdirs() }
          .writeText(text)
    }
  }

  private fun registrationsIn(library: File): List<Pair<String, String>> {
    if (!library.isFile) {
      throw GradleException("$path reads the kernel guard's registrations from its jar, and $library is no jar")
    }
    return ZipFile(library).use { jar ->
      jar.entries()
          .asSequence()
          .filter { entry -> !entry.isDirectory && entry.name.startsWith("$SERVICES/") }
          .map { entry -> entry.name to jar.getInputStream(entry).use { input -> input.readBytes().decodeToString() } }
          .toList()
    }
  }

  private companion object {
    const val SERVICES = "META-INF/services"
  }
}
