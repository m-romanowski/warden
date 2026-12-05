package dev.marcinromanowski.warden.buildlogic

enum class ReferenceSite(val label: String) {
  LINE_COMMENT("line comment"),
  BLOCK_COMMENT("block comment"),
  JAVADOC("javadoc"),
  STRING("string literal"),
  TEXT_BLOCK("text block"),
  UNICODE_ESCAPE("unicode escape"),
}

data class DocumentationReference(
    val location: String,
    val site: ReferenceSite,
    val cited: List<String>,
)

private data class Citation(
    val offset: Int,
    val cited: String,
)

private data class LocatedCitation(
    val site: ReferenceSite,
    val line: Int,
    val cited: String,
)

object DocumentationReferences {

  private val README_WORD = Regex("""(?i)\breadmes?\b(?!\.(?!md(?!\w|\.\w))\w)""")
  private val DOCS_PATH = Regex("""(?i)(?<![\w/*.-])(?:\./)?docs/""")
  private val DOCS_PAGE_PATH = Regex("""(?i)(?<![\w/*.-])(?:\./)?docs/(?=\S*?\.md(?![\w.-]))""")
  private val URL = Regex(
      """(?i)[a-z][a-z0-9+.-]*://[^/\s"'<>(){}\[\]]*(?<path>[^\s"'<>(){}\[\]]*)"""
  )
  private val PERCENT_ESCAPE = Regex("""%([0-9A-Fa-f]{2})""")
  private const val UNRESERVED_PUNCTUATION = "-._~"
  private val DOCS_SEGMENT = Regex("""(?i)(?<=/)docs(?![A-Za-z0-9._~%-])""")
  private val TRAILING_SENTENCE_PUNCTUATION = Regex("""[.,:;!?]+$""")
  private val DOCS_WORD = Regex("""(?i)(?<![\w/.])docs(?![\w/]|\.\w)""")

  fun referencesIn(source: String, relativePath: String, pageNames: Set<String>): List<DocumentationReference> {
    val pageName = pageNamePattern(pageNames)
    val inComments = CommentScanner.commentsIn(source).flatMap { comment ->
      citationsIn(withoutDelimiters(comment), prose = true, pageName = pageName).map { citation ->
        val line = comment.startLine + CommentScanner.lineOf(comment.text, citation.offset) - 1
        LocatedCitation(siteOf(comment.kind), line, citation.cited)
      }
    }
    val inLiterals = CommentScanner.literalsIn(source).flatMap { literal ->
      val prose = literal.value.any { character -> character.isWhitespace() }
      citationsIn(literal.value, prose, pageName).map { citation ->
        LocatedCitation(siteOf(literal.kind), literal.lineAt(citation.offset), citation.cited)
      }
    }
    val escapes = CommentScanner.unicodeEscapeLines(source).map { line ->
      LocatedCitation(ReferenceSite.UNICODE_ESCAPE, line, "\\u")
    }
    return (inComments + inLiterals + escapes)
        .sortedBy { located -> located.line }
        .groupBy({ located -> located.site to located.line }, { located -> located.cited })
        .map { (where, cited) ->
          DocumentationReference("$relativePath:${where.second}", where.first, cited.distinct())
        }
  }

  private fun citationsIn(text: String, prose: Boolean, pageName: Regex?): List<Citation> {
    val found = mutableListOf<Citation>()
    found += matches(README_WORD, text)
    found += matches(if (prose) DOCS_PATH else DOCS_PAGE_PATH, text)
    URL.findAll(text).forEach { url ->
      val path = url.groups["path"]!!
      found += matches(DOCS_SEGMENT, unreservedDecoded(path.value.replace(TRAILING_SENTENCE_PUNCTUATION, "")))
          .map { citation -> citation.copy(offset = path.range.first + citation.offset) }
    }
    if (prose) {
      found += matches(DOCS_WORD, text)
    }
    if (pageName != null) {
      found += matches(pageName, text)
    }
    return found.distinct()
        .filterNot { citation -> found.any { other -> other != citation && other.covers(citation) } }
        .sortedBy { citation -> citation.offset }
  }

  private fun unreservedDecoded(path: String): String = PERCENT_ESCAPE.replace(path) { escape ->
    val character = escape.groupValues[1].toInt(16).toChar()
    val unreserved = character in 'A'..'Z' || character in 'a'..'z' || character in '0'..'9' ||
        character in UNRESERVED_PUNCTUATION
    if (unreserved) character.toString() else escape.value
  }

  private fun withoutDelimiters(comment: JavaComment): String {
    val text = StringBuilder(comment.text)
    CommentScanner.lineStartsOf(comment.text).forEachIndexed { index, lineStart ->
      val end = if (comment.kind == CommentKind.LINE || index == 0) {
        leadingRun(comment.text, lineStart, ::isDelimiter)
      } else {
        leadingRun(comment.text, leadingRun(comment.text, lineStart, ::isGutterSpace), ::isGutterStar)
      }
      for (at in lineStart until end) {
        text.setCharAt(at, ' ')
      }
    }
    return text.toString()
  }

  private fun leadingRun(text: String, from: Int, belongs: (Char) -> Boolean): Int {
    var at = from
    while (at < text.length && belongs(text[at])) {
      at++
    }
    return at
  }

  private fun isDelimiter(character: Char): Boolean = character == '/' || character == '*'

  private fun isGutterSpace(character: Char): Boolean =
      character.isWhitespace() && character != '\n' && character != '\r'

  private fun isGutterStar(character: Char): Boolean = character == '*'

  private fun pageNamePattern(pageNames: Set<String>): Regex? {
    if (pageNames.isEmpty()) {
      return null
    }
    val alternatives = pageNames.sortedByDescending { name -> name.length }
        .joinToString("|") { name -> Regex.escape(name) }
    return Regex("""(?i)(?<![\w.-])(?:$alternatives)(?![\w-]|\.\w)""")
  }

  private fun matches(pattern: Regex, text: String): List<Citation> =
      pattern.findAll(text).map { match -> Citation(match.range.first, match.value) }.toList()

  private fun Citation.covers(other: Citation): Boolean =
      offset <= other.offset && other.offset + other.cited.length <= offset + cited.length

  private fun siteOf(kind: CommentKind): ReferenceSite = when (kind) {
    CommentKind.LINE -> ReferenceSite.LINE_COMMENT
    CommentKind.BLOCK -> ReferenceSite.BLOCK_COMMENT
    CommentKind.JAVADOC -> ReferenceSite.JAVADOC
  }

  private fun siteOf(kind: LiteralKind): ReferenceSite = when (kind) {
    LiteralKind.STRING -> ReferenceSite.STRING
    LiteralKind.TEXT_BLOCK -> ReferenceSite.TEXT_BLOCK
  }
}
