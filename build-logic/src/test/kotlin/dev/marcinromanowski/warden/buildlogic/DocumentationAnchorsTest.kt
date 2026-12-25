package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File

class DocumentationAnchorsTest {

  private val link = Regex("""]\(([^)\s#]*)(?:#([^)\s]+))?\)""")
  private val fencedBlock = Regex("""(?ms)^```.*?^```""")
  private val heading = Regex("""(?m)^#{1,6} +(.+?) *$""")

  private fun brokenLinksIn(page: File): List<String> =
      link.findAll(page.readText().replace(fencedBlock, ""))
          .map { found -> found.groupValues[1] to found.groupValues[2] }
          .filterNot { (path, _) -> path.contains("://") }
          .filterNot { (path, anchor) -> leadsSomewhere(if (path.isEmpty()) page else page.resolveSibling(path), anchor) }
          .map { (path, anchor) -> "${page.name}: $path${if (anchor.isEmpty()) "" else "#$anchor"}" }
          .toList()

  private fun leadsSomewhere(target: File, anchor: String): Boolean =
      if (anchor.isEmpty()) target.exists() else anchor in anchorsOf(target)

  private fun anchorsOf(page: File): Set<String> {
    if (!page.isFile) {
      return emptySet()
    }
    return heading.findAll(page.readText().replace(fencedBlock, ""))
        .map { found -> found.groupValues[1].lowercase().replace(Regex("""[^\p{L}\p{N}_ -]"""), "").replace(' ', '-') }
        .toSet()
  }

  @Test
  fun `every link of the readme, the pages and the backlog leads to a file, and its anchor to a heading`() {
    val pages = listOf("fixture.documentation.pages", "fixture.backlog.pages")
        .flatMap { property -> System.getProperty(property).split(File.pathSeparator) }
        .map { path -> File(path) }

    assertThat(pages.map { page -> page.name })
        .contains("README.md", "rule-model.md", "TEMPLATE.md")
    assertThat(pages.flatMap { page -> brokenLinksIn(page) })
        .isEmpty()
  }

  @Test
  fun `reports an anchor of a renamed heading, of a fenced line and of a missing page, and a missing file`(@TempDir directory: File) {
    directory.resolve("docs").mkdir()
    directory.resolve("docs/rules.md")
        .writeText("# Rules\n\n## What a `deny` costs, above its target\n\n```\n# fenced\n```\n")
    val readme = directory.resolve("README.md")
    readme.writeText(
        "# Top\n[a](docs/rules.md#what-a-deny-costs-above-its-target) [b](#top) [c](https://x.io/a#b)\n" +
            "[d](docs/rules.md#what-a-deny-costs) [e](docs/rules.md#fenced) [f](docs/gone.md#rules) [g](#gone)\n" +
            "[h](docs/rules.md) [i](docs/) [j](https://x.io/a) [k](docs/gone.md)\n```\n[l](docs/gone.md)\n```\n"
    )

    assertThat(brokenLinksIn(readme))
        .containsExactly(
            "README.md: docs/rules.md#what-a-deny-costs",
            "README.md: docs/rules.md#fenced",
            "README.md: docs/gone.md#rules",
            "README.md: #gone",
            "README.md: docs/gone.md",
        )
  }
}
