package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.catchThrowable
import org.gradle.api.GradleException
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions

class GateTemporaryDirectoriesTest {

  @TempDir
  lateinit var scratch: Path

  private fun unremovable(name: String, entry: String): Path {
    val directory = Files.createDirectory(scratch.resolve(name))
    val locked = Files.createDirectory(directory.resolve(entry))
    Files.createFile(locked.resolve("held"))
    Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("---------"))
    return directory
  }

  private fun unlock(directory: Path, entry: String) {
    Files.setPosixFilePermissions(directory.resolve(entry), PosixFilePermissions.fromString("rwx------"))
  }

  @Test
  fun `refuses a directory spelled with a dot and removes it`() {
    val dotted = Files.createDirectory(scratch.resolve("with.dot"))

    val thrown = catchThrowable { GateTemporaryDirectories.freshDirectoryUnder(dotted, ":gate") }

    assertThat(thrown)
        .isInstanceOf(GradleException::class.java)
        .hasMessageContaining(":gate needs a temporary directory spelled without a dot")
    assertThat(Files.list(dotted).use { entries -> entries.count() }).isZero()
  }

  @Test
  fun `resolves a link in the root, so the directory is spelled through no link`() {
    val real = Files.createDirectory(scratch.resolve("real")).toRealPath()
    val link = Files.createSymbolicLink(scratch.resolve("link"), real)

    val directory = GateTemporaryDirectories.freshDirectoryUnder(link, ":gate")

    assertThat(directory.parent).isEqualTo(real)
    assertThat(directory.toRealPath()).isEqualTo(directory)
  }

  @Test
  fun `tries every directory and throws the first failure carrying the rest, naming each path and entry`() {
    val first = unremovable("first", "locked-first")
    val clean = Files.createDirectory(scratch.resolve("clean"))
    Files.createFile(clean.resolve("removable"))
    val second = unremovable("second", "locked-second")

    val thrown = catchThrowable { GateTemporaryDirectories.removeEach(listOf(first, clean, second)) }
    unlock(first, "locked-first")
    unlock(second, "locked-second")

    assertThat(clean).doesNotExist()
    assertThat(thrown)
        .isInstanceOf(GradleException::class.java)
        .hasMessageContaining(first.toString())
        .hasMessageContaining("locked-first")
        .hasMessageContaining(second.toString())
        .hasMessageContaining("locked-second")
    assertThat(thrown.cause).hasMessageContaining(first.toString())
    assertThat(thrown.cause!!.suppressed.single()).hasMessageContaining(second.toString())
  }

  @Test
  fun `says nothing of a directory already gone`() {
    val gone = scratch.resolve("gone")

    GateTemporaryDirectories.removeEach(listOf(gone))

    assertThat(gone).doesNotExist()
  }

  @Test
  fun `throws nothing when every directory goes`() {
    val one = Files.createDirectory(scratch.resolve("one"))
    Files.createDirectories(one.resolve("deep/er"))
    Files.createFile(one.resolve("deep/file"))

    GateTemporaryDirectories.removeEach(listOf(one))

    assertThat(one).doesNotExist()
  }

  @Test
  fun `lists the entries of a directory by name, in order`() {
    Files.createFile(scratch.resolve("b"))
    Files.createDirectory(scratch.resolve("a"))

    assertThat(GateTemporaryDirectories.entriesOf(scratch)).containsExactly("a", "b")
  }
}
