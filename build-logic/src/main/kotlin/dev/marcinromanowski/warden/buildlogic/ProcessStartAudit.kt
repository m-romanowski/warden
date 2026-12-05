package dev.marcinromanowski.warden.buildlogic

import dev.marcinromanowski.warden.kernelguard.KernelTools
import jdk.jfr.consumer.RecordingFile
import java.io.File
import java.io.IOException

sealed interface Recording {
  val name: String
}

data class ReadRecording(override val name: String, val commands: List<String>) : Recording

data class EmptyRecording(override val name: String) : Recording

data class UnreadableRecording(override val name: String, val reason: String) : Recording

object ProcessStartAudit {

  const val EVENT = "jdk.ProcessStart"

  fun kernelToolIn(command: String): String? = KernelTools.namedIn(command).orElse(null)

  fun read(file: File): Recording {
    if (file.length() == 0L) {
      return EmptyRecording(file.name)
    }
    return try {
      ReadRecording(
          file.name,
          RecordingFile.readAllEvents(file.toPath())
              .filter { event -> event.eventType.name == EVENT }
              .map { event -> event.getString("command") },
      )
    } catch (failure: IOException) {
      UnreadableRecording(file.name, failure.message ?: failure.javaClass.name)
    }
  }

  fun failureFor(task: String, recordings: List<Recording>): String? {
    if (recordings.isEmpty()) {
      return "$task left no process-start recording. A test JVM that writes none, because it halted, crashed" +
          " or was started without the recording, hides every process it started."
    }
    val findings = recordings.flatMap { recording ->
      when (recording) {
        is EmptyRecording -> listOf("  - ${recording.name} is empty")
        is UnreadableRecording -> listOf("  - ${recording.name} is unreadable: ${recording.reason}")
        is ReadRecording -> recording.commands.mapNotNull { command ->
          kernelToolIn(command)?.let { tool -> "  - ${recording.name} started $tool: $command" }
        }
      }
    }
    if (findings.isEmpty()) {
      return null
    }
    return "$task started a kernel tool outside the gate, or left a recording that hides what it started:\n" +
        "${findings.joinToString("\n")}\n\n" +
        "${KernelTools.NAMES.joinToString(", ")} start only in a gate task, which runs in a provisioned guest" +
        " or on a GitHub-hosted runner. A recording that cannot be read hides what its JVM started."
  }
}
