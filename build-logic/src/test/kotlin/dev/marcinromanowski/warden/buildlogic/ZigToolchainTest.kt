package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.catchThrowable
import org.gradle.api.GradleException
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Path

class ZigToolchainTest {

  @TempDir
  lateinit var scratch: Path

  @Test
  fun `names the archive and its checksum when the archive is missing`() {
    val thrown = catchThrowable { ZigToolchain.verifiedArchive(scratch.toFile(), "x86_64-linux") }

    assertThat(thrown)
        .isInstanceOf(GradleException::class.java)
        .hasMessageContaining("zig-x86_64-linux-${ZigToolchain.VERSION}.tar.xz")
        .hasMessageContaining(ZigToolchain.ARCHIVE_SHA256.getValue("x86_64-linux"))
        .hasMessageContaining(scratch.toString())
  }

  @Test
  fun `names the expected and the actual checksum when the archive is not the pinned one`() {
    val archive = scratch.resolve("zig-aarch64-linux-${ZigToolchain.VERSION}.tar.xz").toFile()
    archive.writeText("not zig")

    val thrown = catchThrowable { ZigToolchain.verifiedArchive(scratch.toFile(), "aarch64-linux") }

    assertThat(thrown)
        .isInstanceOf(GradleException::class.java)
        .hasMessageContaining(ZigToolchain.sha256(archive))
        .hasMessageContaining(ZigToolchain.ARCHIVE_SHA256.getValue("aarch64-linux"))
  }

  @Test
  fun `takes the archive whose checksum is the pinned one`() {
    val archive = scratch.resolve("zig-aarch64-macos-${ZigToolchain.VERSION}.tar.xz").toFile()
    archive.writeText("stand-in")
    val pinned = ZigToolchain.ARCHIVE_SHA256 + ("aarch64-macos" to ZigToolchain.sha256(archive))

    assertThat(ZigToolchain.verifiedArchive(scratch.toFile(), "aarch64-macos", pinned))
        .isEqualTo(archive)
  }

  @Test
  fun `unpacks the verified archive on every build and never runs a zig the cache holds`() {
    val cache = scratch.resolve("cache").toFile().apply { mkdirs() }
    val archive = cache.resolve(ZigToolchain.archiveName("aarch64-macos")).apply { writeText("stand-in") }
    val pinned = ZigToolchain.ARCHIVE_SHA256 + ("aarch64-macos" to ZigToolchain.sha256(archive))
    cache.resolve("zig-aarch64-macos-${ZigToolchain.VERSION}").apply { mkdirs() }.resolve("zig").writeText("planted")
    cache.resolve("zig-aarch64-macos-${ZigToolchain.VERSION}.unpacked").writeText(pinned.getValue("aarch64-macos"))
    val unpacked = mutableListOf<File>()

    val zig = ZigToolchain.compiler(cache, "aarch64-macos", scratch.resolve("work").toFile(), pinned) { from, into ->
      unpacked += from
      into.resolve("zig-aarch64-macos-${ZigToolchain.VERSION}").apply { mkdirs() }.resolve("zig").writeText("from the archive")
    }

    assertThat(zig.readText())
        .isEqualTo("from the archive")
    assertThat(unpacked)
        .containsExactly(archive)
  }

  @Test
  fun `refuses an archive that unpacks no zig`() {
    val cache = scratch.resolve("cache").toFile().apply { mkdirs() }
    val archive = cache.resolve(ZigToolchain.archiveName("x86_64-linux")).apply { writeText("stand-in") }
    val pinned = ZigToolchain.ARCHIVE_SHA256 + ("x86_64-linux" to ZigToolchain.sha256(archive))

    val thrown = catchThrowable {
      ZigToolchain.compiler(cache, "x86_64-linux", scratch.resolve("work").toFile(), pinned) { _, _ -> }
    }

    assertThat(thrown)
        .isInstanceOf(GradleException::class.java)
        .hasMessageContaining("holds no zig-x86_64-linux-${ZigToolchain.VERSION}/zig")
  }

  @Test
  fun `maps each host this build runs on to its archive and refuses another naming it`() {
    assertThat(ZigToolchain.platform("Mac OS X", "aarch64")).isEqualTo("aarch64-macos")
    assertThat(ZigToolchain.platform("Linux", "aarch64")).isEqualTo("aarch64-linux")
    assertThat(ZigToolchain.platform("Linux", "amd64")).isEqualTo("x86_64-linux")

    assertThat(catchThrowable { ZigToolchain.platform("Linux", "riscv64") })
        .isInstanceOf(GradleException::class.java)
        .hasMessageContaining("os.arch riscv64")
    assertThat(catchThrowable { ZigToolchain.platform("Mac OS X", "x86_64") })
        .isInstanceOf(GradleException::class.java)
        .hasMessageContaining("os.name Mac OS X, os.arch x86_64")
  }
}
