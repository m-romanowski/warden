package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File

class BacklogTasksTest {

  private val pagesThatAreNoTask = setOf("README.md", "TEMPLATE.md")
  private val header = Regex("""\A---\n(.*?)\n---\n""", RegexOption.DOT_MATCHES_ALL)
  private val taskName = Regex("""[a-z0-9]+(-[a-z0-9]+)+""")
  private val tagOrCommit = """(v\d+\.\d+\.\d+|([\w./-]+@)?[0-9a-f]{7,40})"""
  private val allowedValues = mapOf(
      "title" to Regex("""\S.*"""),
      "area" to Regex("api|rules|egress|broker|sessions|terminal|linux|macos|build|tests|docs"),
      "kind" to Regex("bug|gap|limit|test|cleanup|question"),
      "target" to Regex("""\d+\.\d+(\.\d+)?|next|later"""),
      "breaking" to Regex("yes|no"),
      "size" to Regex("[SML]"),
      "needs" to Regex("""\[($taskName(, $taskName)*)?]"""),
      "checked" to Regex("$tagOrCommit(, $tagOrCommit)*"),
  )

  private fun problemsOf(task: File, tasks: Set<String>): List<String> {
    val name = task.nameWithoutExtension
    val lines = task.readLines()
    val fields = header.find(task.readText())?.groupValues?.get(1).orEmpty().lines()
        .map { line -> line.substringBefore(":") to line.substringAfter(":", "").trim() }
    val values = fields.toMap()
    val missing = taskName.findAll(values["needs"].orEmpty()).map { needed -> needed.value }.filterNot { needed -> needed in tasks }
    return listOfNotNull(
        "fields ${fields.map { field -> field.first }}".takeIf { fields.map { field -> field.first } != allowedValues.keys.toList() },
        "name".takeUnless { taskName.matches(name) && name.startsWith("${values["area"]}-") },
        "${lines.size} lines".takeIf { lines.size > 60 },
    ).plus(allowedValues.filter { (field, allowed) -> field in values && !allowed.matches(values.getValue(field)) }.keys)
        .plus(missing.map { needed -> "needs $needed" })
        .map { problem -> "${task.name}: $problem" }
  }

  @Test
  fun `every task of the backlog has the fields, values, name and length its readme asks for`() {
    val tasks = System.getProperty("fixture.backlog.pages")
        .split(File.pathSeparator)
        .map { path -> File(path) }
        .filterNot { page -> page.name in pagesThatAreNoTask }
    val names = tasks.map { task -> task.nameWithoutExtension }.toSet()

    assertThat(tasks)
        .isNotEmpty()
    assertThat(tasks.flatMap { task -> problemsOf(task, names) })
        .isEmpty()
  }

  @Test
  fun `the readme lists every task of a release it orders, and no other`() {
    val pages = System.getProperty("fixture.backlog.pages")
        .split(File.pathSeparator)
        .map { path -> File(path) }
    val readme = pages.single { page -> page.name == "README.md" }.readText()
    val listed = Regex("""\n## Release (\S+)\n(.*?)(?=\n## )""", RegexOption.DOT_MATCHES_ALL).findAll(readme)
        .associate { section ->
          section.groupValues[1] to Regex("""\n\d+\. \[($taskName)]\(""").findAll(section.value).map { entry -> entry.groupValues[1] }.toSet()
        }
    val tagged = pages.filterNot { page -> page.name in pagesThatAreNoTask }
        .groupBy({ task -> Regex("""\ntarget: (\S+)\n""").find(task.readText())?.groupValues?.get(1) }, { task -> task.nameWithoutExtension })

    assertThat(listed)
        .isNotEmpty()
        .allSatisfy { release, tasks -> assertThat(tasks).containsExactlyInAnyOrderElementsOf(tagged[release].orEmpty()) }
  }

  @Test
  fun `reports a missing field, a value that is not allowed, a name of another area, a needed task that is gone and a long file`(
      @TempDir directory: File,
  ) {
    fun task(name: String, vararg changes: Pair<String, String>): File {
      val sound = "---\ntitle: a: b\narea: egress\nkind: bug\ntarget: 6.0\nbreaking: no\nsize: S\nneeds: []\nchecked: v5.0.0\n---\n"
      return directory.resolve("$name.md")
          .apply { writeText(changes.fold(sound) { text, (old, new) -> text.replace(old, new) }) }
    }
    val tasks = listOf(
        task("egress-sound", "[]" to "[egress-no-size, egress-long]"),
        task("egress-no-size", "size: S\n" to ""),
        task("egress-values", "bug" to "defect", "6.0" to "soon", "breaking: no" to "breaking: maybe"),
        task("linux-sound"),
        task("egress-needs", "[]" to "[egress-sound, egress-gone]"),
        task("egress-long", "v5.0.0\n---\n" to "v5.0.0\n---\n" + "\n".repeat(51)),
    )

    assertThat(tasks.flatMap { task -> problemsOf(task, tasks.map { it.nameWithoutExtension }.toSet()) })
        .containsExactly(
            "egress-no-size.md: fields [title, area, kind, target, breaking, needs, checked]",
            "egress-values.md: kind",
            "egress-values.md: target",
            "egress-values.md: breaking",
            "linux-sound.md: name",
            "egress-needs.md: needs egress-gone",
            "egress-long.md: 61 lines",
        )
  }
}
