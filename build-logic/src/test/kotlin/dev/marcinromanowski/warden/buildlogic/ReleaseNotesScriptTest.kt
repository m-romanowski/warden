package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import java.io.File
import java.util.concurrent.TimeUnit

class ReleaseNotesScriptTest {

  @TempDir
  lateinit var scratch: File

  private lateinit var repository: File

  private class Answer(val exit: Int, val output: String, val errors: String)

  private fun run(vararg command: String): Answer {
    val output = scratch.resolve("output")
    val errors = scratch.resolve("errors")
    val process = ProcessBuilder(*command)
        .directory(repository)
        .redirectOutput(output)
        .redirectError(errors)
        .apply {
          environment().keys.removeIf { name -> name.startsWith("GIT_") }
          environment() += mapOf(
              "GIT_CONFIG_GLOBAL" to "/dev/null",
              "GIT_CONFIG_NOSYSTEM" to "1",
              "GIT_AUTHOR_NAME" to "author",
              "GIT_AUTHOR_EMAIL" to "author@example.invalid",
              "GIT_COMMITTER_NAME" to "author",
              "GIT_COMMITTER_EMAIL" to "author@example.invalid",
              "GITHUB_SERVER_URL" to "https://git.example",
              "GITHUB_REPOSITORY" to "owner/project",
          )
        }
        .start()
    try {
      assertThat(process.waitFor(30, TimeUnit.SECONDS)).isTrue()
    } finally {
      process.destroyForcibly()
    }
    return Answer(process.exitValue(), output.readText(), errors.readText())
  }

  private fun git(vararg arguments: String) {
    val answer = run("git", *arguments)
    assertThat(answer.errors.takeIf { answer.exit != 0 }).isNull()
  }

  private fun commit(message: String) = git("commit", "--quiet", "--allow-empty", "--message", message)

  private fun release(version: String) {
    commit("chore: release v$version")
    git("tag", "v$version")
  }

  private fun notes(from: String, to: String): Answer =
      run(System.getProperty("fixture.release.notes.script"), from, to, "--repo-root", repository.path)

  @BeforeEach
  fun releaseBefore() {
    repository = scratch.resolve("repository").apply { mkdirs() }
    git("init", "--quiet", "--initial-branch=main")
    commit("feat: be there before")
    release("4.0.0")
  }

  @Test
  fun `a major release links the page for callers and groups every header in the order of the commits`() {
    repository.resolve("docs").mkdirs()
    repository.resolve("docs/major-version-notes.md").writeText("steps\n")
    git("add", "docs")
    commit("docs: say what changes")
    commit("test(core): hold it")
    commit("fix(core): close it")
    commit("feat(api): name it")
    commit("fix(egress)!: refuse it")
    commit("feat!: drop **/x_y for <id>")
    commit("perf: load it fast")
    release("5.0.0")

    val answer = notes("v4.0.0", "v5.0.0")

    assertThat(answer.exit).isZero()
    assertThat(answer.output).isEqualTo(
        """
        **Read this before you move from v4:** [what changes for a caller](https://git.example/owner/project/blob/v5.0.0/docs/major-version-notes.md)

        ## Breaking changes

        - egress: refuse it
        - drop \*\*/x\_y for \<id>

        ## New

        - api: name it

        ## Fixed

        - core: close it

        ## Other changes

        - say what changes
        - load it fast

        ## Tests and build

        - core: hold it

        [Every commit since v4.0.0](https://git.example/owner/project/compare/v4.0.0...v5.0.0)

        """.trimIndent(),
    )
  }

  @Test
  fun `a patch release has the groups it needs and no link to the page for callers`() {
    commit("fix(core): close it")
    release("4.0.1")

    assertThat(notes("v4.0.0", "v4.0.1").output).isEqualTo(
        """
        ## Fixed

        - core: close it

        [Every commit since v4.0.0](https://git.example/owner/project/compare/v4.0.0...v4.0.1)

        """.trimIndent(),
    )
  }

  @Test
  fun `a commit gives one line for each header of its first paragraph and none for its body`() {
    commit("fix(core): close one\nfeat(api): name another\nand a line without a type\n\nfix: only told in the body")
    commit("Say something without a type")
    release("4.1.0")

    assertThat(notes("v4.0.0", "v4.1.0").output.lines().filter { line -> line.startsWith("- ") }).containsExactly(
        "- api: name another",
        "- core: close one",
        "- Say something without a type",
    )
  }

  @Test
  fun `a merge gives the commits it brings and no line of its own`() {
    git("checkout", "--quiet", "-b", "side")
    commit("fix: close it on the side")
    git("checkout", "--quiet", "main")
    commit("fix: close it on the line")
    git("merge", "--quiet", "--no-ff", "--message", "fix: bring the side", "side")
    release("4.0.1")

    assertThat(notes("v4.0.0", "v4.0.1").output.lines().filter { line -> line.startsWith("- ") })
        .containsExactlyInAnyOrder("- close it on the side", "- close it on the line")
  }

  @Test
  fun `a release without a commit of its own says so`() {
    release("4.0.1")

    assertThat(notes("v4.0.0", "v4.0.1").output).startsWith("No change since the release before.\n\n[Every commit")
  }

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      value = [
        "v4.0.0|v5.0.0|v5.0.0 is a new major version and holds no docs/major-version-notes.md.",
        "v5.0.0|v4.0.0|v5.0.0 does not lead to v4.0.0.",
        "v4.0.0|v4.0.1|There is no tag v4.0.1.",
        "v4.0.0|main|main is not a tag of the form vMAJOR.MINOR.PATCH.",
        "4.0.0|v5.0.0|4.0.0 is not a tag of the form vMAJOR.MINOR.PATCH.",
      ],
  )
  fun `refuses what would give wrong notes and prints none`(from: String, to: String, refusal: String) {
    release("5.0.0")

    val answer = notes(from, to)

    assertThat(answer.exit).isEqualTo(1)
    assertThat(answer.output).isEmpty()
    assertThat(answer.errors.trim()).isEqualTo(refusal)
  }
}
