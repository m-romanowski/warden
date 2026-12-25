package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File

class DocumentedVersionsTest {

  private val dependency = Regex(""""([\w.]+):([\w-]+):([\w.]+)"""")
  private val library = Regex("""module = "([^"]+)", version\.ref = "(\w+)"""")
  private val version = Regex("""(?m)^(\w+) = "([^"]+)"$""")
  private val scriptOfTheTag = Regex("""/warden/v([\w.]+)/scripts/""")

  private val readme = System.getProperty("fixture.documentation.pages")
      .split(File.pathSeparator)
      .map { path -> File(path) }
      .first { page -> page.name == "README.md" && page.resolveSibling("settings.gradle.kts").exists() }
      .readText()
  private val catalogue = File(System.getProperty("fixture.documentation.catalogue")).readText()
  private val releaseScript = File(System.getProperty("fixture.release.script"))

  @Test
  fun `the libraries a consumer declares by hand are the ones warden is built with`() {
    val versions = version.findAll(catalogue).associate { entry -> entry.groupValues[1] to entry.groupValues[2] }
    val built = library.findAll(catalogue)
        .filter { entry -> entry.groupValues[1].startsWith("org.eclipse.jetty:") || entry.groupValues[1].startsWith("com.ibm.icu:") }
        .map { entry -> "${entry.groupValues[1]}:${versions[entry.groupValues[2]]}" }
        .toList()

    assertThat(declaredIn(readme).filterNot { it.startsWith("dev.marcinromanowski:") })
        .containsExactlyInAnyOrderElementsOf(built)
  }

  @Test
  fun `both modules and the install script are named in one version`() {
    assertThat(placesThatNameTheVersion(readme).map { place -> place.first })
        .containsExactlyInAnyOrder("dev.marcinromanowski:warden-api", "dev.marcinromanowski:warden-core", "install script")
    assertThat(placesThatNameTheVersion(readme).map { place -> place.second }.toSet())
        .hasSize(1)
  }

  @Test
  fun `a release raises the readme together with the version of the build and commits both`(@TempDir directory: File) {
    val repository = repositoryWith(readme, directory)

    val released = release(repository, "--version", "61.72.83")

    assertThat(released.output.trim().lines().last())
        .isEqualTo("61.72.83")
    assertThat(placesThatNameTheVersion(repository.resolve("README.md").readText()).map { place -> place.second })
        .containsExactly("61.72.83", "61.72.83", "61.72.83")
    assertThat(repository.resolve("README.md").readText().replace("61.72.83", placesThatNameTheVersion(readme).first().second))
        .isEqualTo(readme)
    assertThat(repository.resolve("gradle.properties").readText())
        .isEqualTo("version=61.72.83\n")
    assertThat(git(repository, "show", "--name-only", "--format=%s", "v61.72.83").output.trim().lines().filter { it.isNotEmpty() })
        .containsExactlyInAnyOrder("chore: release v61.72.83", "README.md", "gradle.properties")
    assertThat(git(repository, "status", "--porcelain").output)
        .isEmpty()
  }

  @Test
  fun `a release refuses a readme that names the version elsewhere than in the three places and changes nothing`(@TempDir directory: File) {
    val moduleLine = Regex(""".*dev\.marcinromanowski:warden-core:.*\n""").find(readme)!!.value
    val scriptOfNoVersion = readme.replace(scriptOfTheTag, "/warden/main/scripts/")
    val refused = listOf(readme.replace(moduleLine, ""), readme.replace(moduleLine, moduleLine + moduleLine), scriptOfNoVersion)

    refused.forEachIndexed { number, page ->
      val repository = repositoryWith(page, directory.resolve("refused-$number"))

      val released = release(repository, "major")

      assertThat(released.exit)
          .isNotZero()
      assertThat(released.output)
          .contains("Nothing was changed")
      assertThat(git(repository, "status", "--porcelain").output + git(repository, "tag").output)
          .isEmpty()
      assertThat(git(repository, "rev-list", "--count", "HEAD").output.trim())
          .isEqualTo("1")
    }
  }

  private class Ended(val exit: Int, val output: String)

  private fun declaredIn(page: String): List<String> =
      dependency.findAll(page).map { entry -> entry.value.trim('"') }.toList()

  private fun placesThatNameTheVersion(page: String): List<Pair<String, String>> =
      declaredIn(page).filter { it.startsWith("dev.marcinromanowski:") }
          .map { module -> module.substringBeforeLast(':') to module.substringAfterLast(':') } +
          scriptOfTheTag.findAll(page).map { address -> "install script" to address.groupValues[1] }

  private fun repositoryWith(page: String, directory: File): File {
    directory.mkdirs()
    directory.resolve("README.md").writeText(page)
    directory.resolve("gradle.properties").writeText("version=4.0.0\n")
    git(directory, "init", "--quiet")
    git(directory, "add", ".")
    git(directory, "commit", "--quiet", "-m", "start")
    return directory
  }

  private fun release(repository: File, vararg arguments: String): Ended =
      run(repository, listOf("bash", releaseScript.absolutePath) + arguments + listOf("--repo-root", repository.absolutePath))

  private fun git(repository: File, vararg arguments: String): Ended = run(repository, listOf("git") + arguments)

  private fun run(directory: File, command: List<String>): Ended {
    val process = ProcessBuilder(command).directory(directory).redirectErrorStream(true).apply {
      environment().keys.removeIf { name -> name.startsWith("GIT_") }
      environment() += mapOf(
          "GIT_CONFIG_GLOBAL" to "/dev/null", "GIT_CONFIG_NOSYSTEM" to "1",
          "GIT_AUTHOR_NAME" to "release", "GIT_AUTHOR_EMAIL" to "release@example.invalid",
          "GIT_COMMITTER_NAME" to "release", "GIT_COMMITTER_EMAIL" to "release@example.invalid",
      )
    }.start()
    val output = process.inputStream.bufferedReader().readText()
    return Ended(process.waitFor(), output)
  }
}
