package dev.marcinromanowski.warden.buildlogic

data class ProcessStartSite(
    val line: Int,
    val spelling: String,
)

object ProcessStarts {

  private val SPELLINGS = listOf(
      Regex("""\bnew\s+(?:java\s*\.\s*lang\s*\.\s*)?ProcessBuilder\b""") to "new ProcessBuilder",
      Regex("""\bProcessBuilder\s*::\s*new\b""") to "ProcessBuilder::new",
      Regex("""\.\s*exec\s*\(""") to ".exec(",
      Regex("""::\s*exec\b""") to "::exec",
      Regex("""\bstartPipeline\b""") to "startPipeline",
  )

  fun sitesIn(source: String): List<ProcessStartSite> {
    val code = CommentScanner.codeOf(source)
    return SPELLINGS.flatMap { (pattern, spelling) ->
      pattern.findAll(code).map { match -> match.range.first to spelling }
    }
        .sortedBy { (offset, _) -> offset }
        .map { (offset, spelling) -> ProcessStartSite(CommentScanner.lineOf(source, offset), spelling) }
  }
}
