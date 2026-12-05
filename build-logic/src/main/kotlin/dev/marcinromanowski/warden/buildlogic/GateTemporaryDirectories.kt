package dev.marcinromanowski.warden.buildlogic

import org.gradle.api.GradleException
import org.gradle.api.services.BuildService
import org.gradle.api.services.BuildServiceParameters
import java.io.IOException
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.io.path.name

abstract class GateTemporaryDirectories : BuildService<BuildServiceParameters.None>, AutoCloseable {

  private val created = ConcurrentLinkedQueue<Path>()

  fun create(gate: String): Path = freshDirectoryUnder(ROOT, gate).also(created::add)

  override fun close() {
    removeEach(generateSequence { created.poll() }.toList())
  }

  companion object {
    const val NAME = "wardenGateTemporaryDirectories"
    const val PREFIX = "warden-gate-"
    val ROOT: Path = Path.of("/tmp")

    fun freshDirectoryUnder(root: Path, gate: String): Path {
      val directory = Files.createTempDirectory(root.toRealPath(), PREFIX)
      if (directory.toString().contains('.')) {
        Files.delete(directory)
        throw GradleException("$gate needs a temporary directory spelled without a dot, and $directory is not one.")
      }
      return directory
    }

    fun entriesOf(directory: Path): List<String> =
        Files.list(directory).use { entries -> entries.map { entry -> entry.name }.sorted().toList() }

    fun removeEach(directories: List<Path>) {
      val failures = directories.filter { directory -> Files.exists(directory, LinkOption.NOFOLLOW_LINKS) }.mapNotNull { directory ->
        val refused = removeTree(directory)
        if (refused.isEmpty()) {
          null
        } else {
          GradleException("The gate's temporary directory $directory could not be removed: ${refused.joinToString(", ")}")
        }
      }
      val first = failures.firstOrNull() ?: return
      failures.drop(1).forEach(first::addSuppressed)
      throw GradleException(failures.joinToString("\n") { failure -> failure.message.orEmpty() }, first)
    }

    private fun removeTree(directory: Path): List<String> {
      val refused = mutableListOf<String>()
      fun attempt(entry: Path) {
        try {
          Files.delete(entry)
        } catch (failure: IOException) {
          refused += "$entry ($failure)"
        }
      }
      Files.walkFileTree(directory, object : SimpleFileVisitor<Path>() {
        override fun visitFile(file: Path, attributes: BasicFileAttributes): FileVisitResult {
          attempt(file)
          return FileVisitResult.CONTINUE
        }

        override fun visitFileFailed(file: Path, failure: IOException): FileVisitResult {
          attempt(file)
          return FileVisitResult.CONTINUE
        }

        override fun postVisitDirectory(visited: Path, failure: IOException?): FileVisitResult {
          failure?.let { refused += "$visited ($it)" }
          attempt(visited)
          return FileVisitResult.CONTINUE
        }
      })
      return refused
    }
  }
}
