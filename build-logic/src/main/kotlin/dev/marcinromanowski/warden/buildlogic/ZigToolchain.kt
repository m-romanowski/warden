package dev.marcinromanowski.warden.buildlogic

import org.gradle.api.GradleException
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest

object ZigToolchain {

  const val VERSION = "0.17.1"

  val ARCHIVE_SHA256 = mapOf(
      "aarch64-macos" to "75f1bc7a1e9852f17ec9a0c1895f767c4ec56d46bc8a834920eece1d0359dd8d",
      "aarch64-linux" to "a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795",
      "x86_64-linux" to "3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a",
  )

  fun platform(osName: String, osArch: String): String {
    val os = when {
      osName.startsWith("Mac") -> "macos"
      osName == "Linux" -> "linux"
      else -> null
    }
    val arch = when (osArch) {
      "aarch64" -> "aarch64"
      "amd64", "x86_64" -> "x86_64"
      else -> null
    }
    val platform = "$arch-$os"
    if (os == null || arch == null || platform !in ARCHIVE_SHA256) {
      throw GradleException(
          "zig $VERSION is pinned for ${ARCHIVE_SHA256.keys.sorted().joinToString()} only, and this build runs on" +
              " os.name $osName, os.arch $osArch"
      )
    }
    return platform
  }

  fun cacheDirectory(gradleUserHome: File): File = gradleUserHome.resolve("caches/warden-toolchains/zig/$VERSION")

  fun archiveName(platform: String): String = "zig-$platform-$VERSION.tar.xz"

  fun verifiedArchive(cache: File, platform: String, pinned: Map<String, String> = ARCHIVE_SHA256): File {
    val expected = pinned.getValue(platform)
    val archive = cache.resolve(archiveName(platform))
    if (!archive.isFile) {
      throw GradleException(
          "The payload loader is built with zig $VERSION, and its archive is missing. Place ${archiveName(platform)}" +
              " with sha256 $expected at $archive. The build downloads nothing."
      )
    }
    val actual = sha256(archive)
    if (actual != expected) {
      throw GradleException(
          "The zig archive $archive has sha256 $actual, and the build expects ${archiveName(platform)} with sha256 $expected"
      )
    }
    return archive
  }

  fun compiler(cache: File, platform: String, unpack: (archive: File, into: File) -> Unit): File {
    val archive = verifiedArchive(cache, platform)
    val root = cache.resolve("zig-$platform-$VERSION")
    val stamp = cache.resolve("zig-$platform-$VERSION.unpacked")
    val expected = ARCHIVE_SHA256.getValue(platform)
    if (!(root.isDirectory && stamp.isFile && stamp.readText() == expected)) {
      val staging = Files.createTempDirectory(cache.toPath(), "unpacking-").toFile()
      unpack(archive, staging)
      val unpacked = staging.resolve(root.name)
      if (!unpacked.resolve("zig").isFile) {
        throw GradleException("The zig archive $archive holds no ${root.name}/zig")
      }
      if (root.exists()) {
        throw GradleException("$root exists without a stamp for sha256 $expected, so it is not this archive's. Remove it.")
      }
      Files.move(unpacked.toPath(), root.toPath(), StandardCopyOption.ATOMIC_MOVE)
      staging.delete()
      stamp.writeText(expected)
    }
    return root.resolve("zig")
  }

  fun sha256(file: File): String =
      MessageDigest.getInstance("SHA-256")
          .digest(file.readBytes())
          .joinToString("") { byte -> "%02x".format(byte) }
}
