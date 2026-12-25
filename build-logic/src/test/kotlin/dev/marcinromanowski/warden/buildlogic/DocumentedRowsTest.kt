package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File

class DocumentedRowsTest {

  private val quotationBlock = Regex("""(?m)(?:^>.*\n?)+""")
  private val inBackticks = Regex("""`([^`\n]+)`""")
  private val rowOrTestClass = Regex("""(?:([A-Z]\w*)[.#])?([a-z]\w*[A-Z]\w*)|([A-Z]\w*Test)""")
  private val declaredRow = Regex("""\b(?:void|fun)\s+(\w+)\s*\(""")

  private fun rowsByClassIn(sources: List<File>): Map<String, Set<String>> =
      sources.flatMap { directory -> directory.walk().filter { file -> file.extension == "java" || file.extension == "kt" } }
          .groupBy { file -> file.nameWithoutExtension }
          .mapValues { (_, files) ->
            files.flatMap { file -> declaredRow.findAll(file.readText()) }
                .map { row -> row.groupValues[1] }
                .toSet()
          }

  private fun rowsNobodyDeclares(page: File, rows: Map<String, Set<String>>): List<String> =
      quotationBlock.findAll(page.readText())
          .flatMap { block -> inBackticks.findAll(block.value) }
          .map { name -> name.groupValues[1] }
          .filter { name -> rowOrTestClass.matchEntire(name)?.let { cited -> !declared(cited, rows) } ?: false }
          .map { name -> "${page.name}: $name" }
          .toList()

  private fun declared(cited: MatchResult, rows: Map<String, Set<String>>): Boolean {
    val (owner, row, testClass) = cited.destructured
    return when {
      testClass.isNotEmpty() -> testClass in rows
      owner.isEmpty() -> rows.values.any { declared -> row in declared }
      owner in rows -> row in rows.getValue(owner)
      else -> !owner.endsWith("Test")
    }
  }

  private fun filesOf(property: String): List<File> =
      System.getProperty(property)
          .split(File.pathSeparator)
          .map { path -> File(path) }

  @Test
  fun `every row and test class a quotation block of a page names is declared in the test sources`() {
    val rows = rowsByClassIn(filesOf("fixture.documentation.rows"))
    val pages = filesOf("fixture.documentation.pages")

    assertThat(rows.keys)
        .contains("CanonicalHostTest", "SlowCloseTest", "GateVerdictTest", "DocumentedRowsTest")
    assertThat(pages.map { page -> page.name })
        .contains("limits.md", "macos-seatbelt.md")
    assertThat(pages.flatMap { page -> rowsNobodyDeclares(page, rows) })
        .isEmpty()
  }

  @Test
  fun `reports a renamed row, a row of another class and a class that is gone, and reads no other name as a row`(@TempDir directory: File) {
    directory.resolve("sources").mkdir()
    directory.resolve("sources/FirstTest.java")
        .writeText("class FirstTest {\n  @Test\n  void holdsTheFirst() {}\n}\n")
    directory.resolve("sources/SecondTest.kt")
        .writeText("class SecondTest {\n  @Test\n  fun holdsTheSecond() {}\n}\n")
    val page = directory.resolve("page.md")
    page.writeText(
        "`outsideOfaBlock` is no evidence.\n\n" +
            "> `holdsTheFirst`, `FirstTest#holdsTheFirst`,\n> `SecondTest.holdsTheSecond`, `FirstTest`: `holdsTheSecond`.\n" +
            "> `Timeouts.closeWait`, `rm -rf`, `sudo`, `linked root`, `closeWait()`, `a/bC.txt`\n\n" +
            "> `heldTheFirst`, `FirstTest.holdsTheSecond`,\n> `GoneTest.holdsTheFirst`, `GoneTest`\n"
    )

    assertThat(rowsNobodyDeclares(page, rowsByClassIn(listOf(directory.resolve("sources")))))
        .containsExactly(
            "page.md: heldTheFirst",
            "page.md: FirstTest.holdsTheSecond",
            "page.md: GoneTest.holdsTheFirst",
            "page.md: GoneTest",
        )
  }
}
