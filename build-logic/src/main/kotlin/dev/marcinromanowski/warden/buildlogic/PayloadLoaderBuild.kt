package dev.marcinromanowski.warden.buildlogic

import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.process.ExecOperations
import java.io.ByteArrayOutputStream
import java.io.File
import javax.inject.Inject

abstract class PayloadLoaderBuild : DefaultTask() {

  @get:InputFile
  @get:PathSensitive(PathSensitivity.NONE)
  abstract val source: RegularFileProperty

  @get:Input
  abstract val packagePath: Property<String>

  @get:Internal
  abstract val toolchainCache: DirectoryProperty

  @get:Input
  val zigVersion: String = ZigToolchain.VERSION

  @get:Input
  val flags: List<String> = FLAGS

  @get:Input
  val targets: Map<String, String> = TARGETS

  @get:OutputDirectory
  abstract val outputDirectory: DirectoryProperty

  @get:Inject
  abstract val exec: ExecOperations

  @TaskAction
  fun build() {
    val cache = toolchainCache.get().asFile
    cache.mkdirs()
    val platform = ZigToolchain.platform(System.getProperty("os.name"), System.getProperty("os.arch"))
    val zig = ZigToolchain.compiler(cache, platform, temporaryDir.resolve("zig")) { archive, into ->
      exec.exec {
        commandLine("tar", "-xJf", archive.absolutePath, "-C", into.absolutePath)
      }
    }
    val output = outputDirectory.get().asFile
    output.deleteRecursively()
    val binaries = output.resolve(packagePath.get()).apply { mkdirs() }
    val zigCache = temporaryDir.resolve("zig-cache").apply { mkdirs() }
    val digests = StringBuilder()
    targets.toSortedMap().forEach { (name, target) ->
      val binary = binaries.resolve(name)
      compile(zig, target, binary, zigCache)
      digests.append(ZigToolchain.sha256(binary)).append("  ").append(name).append('\n')
    }
    binaries.resolve(DIGESTS).writeText(digests.toString())
  }

  private fun compile(zig: File, target: String, binary: File, zigCache: File) {
    val output = ByteArrayOutputStream()
    val result = exec.exec {
      executable(zig.absolutePath)
      args(listOf("cc", "-target", target) + flags + listOf("-o", binary.absolutePath, source.get().asFile.absolutePath))
      environment = mapOf(
          "ZIG_GLOBAL_CACHE_DIR" to zigCache.resolve("global").absolutePath,
          "ZIG_LOCAL_CACHE_DIR" to zigCache.resolve("local").absolutePath,
      )
      standardOutput = output
      errorOutput = output
      isIgnoreExitValue = true
    }
    if (result.exitValue != 0 || !binary.isFile) {
      throw GradleException("zig cc for $target ended with exit ${result.exitValue}:\n$output")
    }
  }

  companion object {
    const val DIGESTS = "payload-loader.sha256"

    val TARGETS = mapOf(
        "payload-loader-aarch64" to "aarch64-linux-none",
        "payload-loader-x86_64" to "x86_64-linux-none",
    )

    val FLAGS = listOf(
        "-Os", "-static", "-nostdlib", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-sanitize=all",
        "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-fno-pie", "-no-pie", "-fno-ident", "-g0", "-s",
        "-Wall", "-Wextra", "-Werror", "-Wl,--build-id=none",
    )
  }
}
