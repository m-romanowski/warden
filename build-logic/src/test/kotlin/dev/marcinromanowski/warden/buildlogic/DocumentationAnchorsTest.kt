package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File

class DocumentationAnchorsTest {

  private val anchoredLink = Regex("""]\(([^)\s#]*)#([^)\s]+)\)""")
  private val fencedBlock = Regex("""(?ms)^```.*?^```""")
  private val heading = Regex("""(?m)^#{1,6} +(.+?) *$""")

  private fun brokenAnchorsIn(page: File): List<String> =
      anchoredLink.findAll(page.readText())
          .map { link -> link.groupValues[1] to link.groupValues[2] }
          .filterNot { (path, _) -> path.contains("://") }
          .filterNot { (path, anchor) -> anchor in anchorsOf(if (path.isEmpty()) page else page.resolveSibling(path)) }
          .map { (path, anchor) -> "${page.name}: $path#$anchor" }
          .toList()

  private fun anchorsOf(page: File): Set<String> {
    if (!page.isFile) {
      return emptySet()
    }
    return heading.findAll(page.readText().replace(fencedBlock, ""))
        .map { found -> found.groupValues[1].lowercase().replace(Regex("""[^\p{L}\p{N}_ -]"""), "").replace(' ', '-') }
        .toSet()
  }

  @Test
  fun `every anchor the readme and the pages link to names a heading`() {
    val pages = System.getProperty("fixture.documentation.pages")
        .split(File.pathSeparator)
        .map { path -> File(path) }

    assertThat(pages.map { page -> page.name })
        .contains("README.md", "rule-model.md")
    assertThat(pages.flatMap { page -> brokenAnchorsIn(page) })
        .isEmpty()
  }

  @Test
  fun `reports an anchor of a renamed heading, of a fenced line and of a missing page`(@TempDir directory: File) {
    directory.resolve("docs").mkdir()
    directory.resolve("docs/rules.md")
        .writeText("# Rules\n\n## What a `deny` costs, above its target\n\n```\n# fenced\n```\n")
    val readme = directory.resolve("README.md")
    readme.writeText(
        "# Top\n[a](docs/rules.md#what-a-deny-costs-above-its-target) [b](#top) [c](https://x.io/a#b)\n" +
            "[d](docs/rules.md#what-a-deny-costs) [e](docs/rules.md#fenced) [f](docs/gone.md#rules) [g](#gone)\n"
    )

    assertThat(brokenAnchorsIn(readme))
        .containsExactly(
            "README.md: docs/rules.md#what-a-deny-costs",
            "README.md: docs/rules.md#fenced",
            "README.md: docs/gone.md#rules",
            "README.md: #gone",
        )
  }
}
