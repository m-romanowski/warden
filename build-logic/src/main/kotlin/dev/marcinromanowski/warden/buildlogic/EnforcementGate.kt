package dev.marcinromanowski.warden.buildlogic

import dev.marcinromanowski.warden.kernelguard.KernelEnvironment
import org.gradle.api.GradleException
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.TaskAction
import org.gradle.api.tasks.testing.Test
import java.io.File
import java.io.IOException
import java.nio.file.Path

abstract class EnforcementGate : Test() {

  @get:Internal
  var temporaryDirectory: Path? = null

  @get:Internal
  var markerReports: File? = null

  @TaskAction
  override fun executeTests() {
    val failure = runCatching { super.executeTests() }.exceptionOrNull()
    val problems = temporaryDirectory?.let { directory -> listOfNotNull(moved(directory), left(directory)) }.orEmpty()
    if (problems.isNotEmpty()) {
      throw GradleException(problems.joinToString(" "), failure)
    }
    failure?.let { throw it }
  }

  private fun moved(directory: Path): String? {
    val read = markerReports?.listFiles { file -> file.name.endsWith(KernelEnvironment.TEMPORARY_DIRECTORY_REPORT_SUFFIX) }
        .orEmpty()
        .flatMap { file -> file.readLines() }
        .filter { value -> value != directory.toString() }
        .toSortedSet()
    return if (read.isEmpty()) {
      null
    } else {
      "$path ran with java.io.tmpdir $read, not the directory $directory it created, so an empty directory says nothing."
    }
  }

  private fun left(directory: Path): String? {
    val entries = try {
      GateTemporaryDirectories.entriesOf(directory)
    } catch (failure: IOException) {
      return "$path could not read its temporary directory $directory after its test JVM ended: $failure"
    }
    return if (entries.isEmpty()) {
      null
    } else {
      "$path left $entries in its temporary directory $directory after its test JVM ended." +
          " A class's own check names the class when one of its callbacks saw the entry appear."
    }
  }
}

abstract class SessionSweepGate : EnforcementGate()

abstract class OwnAddressGate : EnforcementGate()

abstract class KernelGate : EnforcementGate()
