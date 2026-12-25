package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File

class DocumentedRowsTest {

  private val quotationBlock = Regex("""(?m)(?:^>.*\n?)+""")
  private val inBackticks = Regex("""`([^`\n]+)`""")
  private val rowOrTestClass = Regex("""(?:([A-Z]\w*)[.#])?([a-z]\w*[A-Z]\w*)|([A-Z]\w*Test)""")
  private val commitHash = Regex("""(?<![\w-])(?=[a-f]*[0-9])(?=[0-9]*[a-f])[0-9a-f]{7,40}(?![\w-])""")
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
          .flatMap { block -> undeclaredIn(block.value, rows) { true } }
          .map { name -> "${page.name}: $name" }
          .toList()

  private fun testsNobodyDeclares(task: File, rows: Map<String, Set<String>>): List<String> =
      undeclaredIn(task.readText(), rows) { cited -> cited.groupValues[1].endsWith("Test") || cited.groupValues[3].isNotEmpty() }
          .map { name -> "${task.name}: $name" }

  private fun undeclaredIn(text: String, rows: Map<String, Set<String>>, isRead: (MatchResult) -> Boolean): List<String> =
      inBackticks.findAll(text)
          .map { name -> name.groupValues[1] }
          .filter { name -> rowOrTestClass.matchEntire(name)?.let { cited -> isRead(cited) && !declared(cited, rows) } ?: false }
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

  private fun commitsNamedIn(page: File): List<String> =
      commitHash.findAll(page.readText()).map { hash -> "${page.name}: ${hash.value}" }.toList()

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

  @Test
  fun `every test class a task of the backlog names, alone or with a row, is declared in the test sources`() {
    val rows = rowsByClassIn(filesOf("fixture.documentation.rows"))
    val tasks = filesOf("fixture.backlog.pages")

    assertThat(tasks.map { task -> task.name })
        .contains("README.md", "TEMPLATE.md")
    assertThat(tasks.flatMap { task -> testsNobodyDeclares(task, rows) })
        .isEmpty()
  }

  @Test
  fun `reports a renamed row and a class that is gone anywhere in a task, and no name without its test class`(@TempDir directory: File) {
    val task = directory.resolve("task.md")
    task.writeText("Run `FirstTest.holdsTheFirst`, `FirstTest.heldTheFirst` and `GoneTest`.\n`heldTheFirst`, `Timeouts.closeWait`\n")

    assertThat(testsNobodyDeclares(task, mapOf("FirstTest" to setOf("holdsTheFirst"))))
        .containsExactly("task.md: FirstTest.heldTheFirst", "task.md: GoneTest")
  }

  @Test
  fun `no page names a commit, because the history of a release is squashed`() {
    val pages = filesOf("fixture.documentation.pages")

    assertThat(pages.map { page -> page.name })
        .contains("README.md", "macos-terminal-verification.md")
    assertThat(pages.flatMap { page -> commitsNamedIn(page) })
        .isEmpty()
  }

  @Test
  fun `reads a hash of 7 to 40 digits as a commit, and no sha256, uuid, number or word`(@TempDir directory: File) {
    val page = directory.resolve("page.md")
    page.writeText(
        "on `5ba6f7c` and 0f0b006, ${"a1".repeat(20)}\n" +
            "${"a1".repeat(32)} 123e4567-e89b-12d3-a456-426614174000 4026531836 defaced 0x5ba6f7c abc123 ma-5ba6f7c5ba\n"
    )

    assertThat(commitsNamedIn(page))
        .containsExactly("page.md: 5ba6f7c", "page.md: 0f0b006", "page.md: ${"a1".repeat(20)}")
  }
}
