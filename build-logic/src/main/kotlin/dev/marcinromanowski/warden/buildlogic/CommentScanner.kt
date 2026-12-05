package dev.marcinromanowski.warden.buildlogic

import java.security.MessageDigest

enum class CommentKind {
  LINE,
  BLOCK,
  JAVADOC,
}

enum class TypeKind {
  CLASS,
  INTERFACE,
  ENUM,
  ANNOTATION,
  RECORD,
  NOT_A_TYPE,
}

data class TypeFrame(
    val kind: TypeKind,
    val isPublic: Boolean,
)

data class JavaComment(
    val kind: CommentKind,
    val startLine: Int,
    val lineCount: Int,
    val precedesExportedDeclaration: Boolean,
    val text: String,
) {
  val proseLineCount: Int
    get() {
      var insideTag = false
      var prose = 0
      for (raw in text.lineSequence()) {
        val line = raw.trim()
            .removePrefix("/**")
            .removePrefix("/*")
            .removePrefix("//")
            .removeSuffix("*/")
            .trim()
            .removePrefix("*")
            .trim()
        when {
          line.isEmpty() -> insideTag = false
          line.startsWith("@") -> insideTag = true
          insideTag -> Unit
          else -> prose++
        }
      }
      return prose
    }

  val fingerprint: String
    get() {
      val normalised = text.replace("/**", " ")
          .replace("/*", " ")
          .replace("*/", " ")
          .lineSequence()
          .map { line -> line.trim().removePrefix("//").trim().removePrefix("*").trim() }
          .filter { line -> line.isNotEmpty() }
          .joinToString(" ")
          .replace(Regex("\\s+"), " ")
          .trim()
      val digest = MessageDigest.getInstance("SHA-256")
          .digest(normalised.toByteArray())
      return digest.take(6)
          .joinToString("") { byte -> "%02x".format(byte) }
    }
}

enum class LiteralKind {
  STRING,
  TEXT_BLOCK,
}

data class JavaLiteral(
    val kind: LiteralKind,
    val startLine: Int,
    val value: String,
    val lineBreaks: List<Int>,
) {
  fun lineAt(valueOffset: Int): Int = startLine + lineBreaks.count { offset -> offset <= valueOffset }
}

private enum class LexemeKind {
  LINE_COMMENT,
  BLOCK_COMMENT,
  JAVADOC,
  STRING,
  CHAR,
  TEXT_BLOCK,
}

private data class Lexeme(
    val kind: LexemeKind,
    val from: Int,
    val to: Int,
)

object CommentScanner {

  private val TYPE_HEADER = Regex(
      """\b(?<kind>class|interface|enum|record|@interface)\s+[A-Za-z_$][A-Za-z0-9_$]*"""
  )
  private val ENUM_CONSTANT = Regex("""^[A-Z][A-Z0-9_]*\s*([(,;{]|$)""")

  fun commentsIn(source: String): List<JavaComment> {
    val lines = linesOf(source)
    val frames = framesByLine(source, lines.size)
    val found = lexemesIn(source).mapNotNull { lexeme ->
      val kind = when (lexeme.kind) {
        LexemeKind.LINE_COMMENT -> CommentKind.LINE
        LexemeKind.BLOCK_COMMENT -> CommentKind.BLOCK
        LexemeKind.JAVADOC -> CommentKind.JAVADOC
        else -> return@mapNotNull null
      }
      comment(source, lines, frames, lexeme.from, lexeme.to, kind)
    }
    return groupRuns(found)
  }

  fun literalsIn(source: String): List<JavaLiteral> = lexemesIn(source).mapNotNull { lexeme ->
    when (lexeme.kind) {
      LexemeKind.STRING -> JavaLiteral(
          kind = LiteralKind.STRING,
          startLine = lineOf(source, lexeme.from),
          value = decoded(source.substring(lexeme.from + 1, lexeme.to).removeSuffix("\"")),
          lineBreaks = emptyList(),
      )
      LexemeKind.TEXT_BLOCK -> textBlock(source, lexeme)
      else -> null
    }
  }

  fun codeOf(source: String): String {
    val code = StringBuilder(source)
    lexemesIn(source).forEach { lexeme ->
      (lexeme.from until lexeme.to).forEach { index ->
        if (code[index] != '\n' && code[index] != '\r') {
          code.setCharAt(index, ' ')
        }
      }
    }
    return code.toString()
  }

  fun unicodeEscapeLines(source: String): List<Int> {
    val lines = mutableListOf<Int>()
    var index = 0
    while (index < source.length) {
      if (source[index] != '\\') {
        index++
        continue
      }
      var end = index
      while (end < source.length && source[end] == '\\') {
        end++
      }
      if ((end - index) % 2 == 1 && end < source.length && source[end] == 'u') {
        lines += lineOf(source, end)
      }
      index = end
    }
    return lines
  }

  private fun lexemesIn(source: String): List<Lexeme> {
    val found = mutableListOf<Lexeme>()
    var index = 0
    while (index < source.length) {
      val from = index
      val kind = when {
        source.startsWith("\"\"\"", index) -> {
          index = endOfTextBlock(source, index)
          LexemeKind.TEXT_BLOCK
        }
        source[index] == '"' -> {
          index = endOfQuoted(source, index, '"')
          LexemeKind.STRING
        }
        source[index] == '\'' -> {
          index = endOfQuoted(source, index, '\'')
          LexemeKind.CHAR
        }
        source.startsWith("//", index) -> {
          index = endOfLine(source, index)
          LexemeKind.LINE_COMMENT
        }
        source.startsWith("/*", index) -> {
          val close = source.indexOf("*/", index + 2)
          index = if (close < 0) source.length else close + 2
          if (source.startsWith("/**", from) && !source.startsWith("/**/", from)) {
            LexemeKind.JAVADOC
          } else {
            LexemeKind.BLOCK_COMMENT
          }
        }
        else -> {
          index++
          null
        }
      }
      if (kind != null) {
        found += Lexeme(kind, from, index)
      }
    }
    return found
  }

  private fun textBlock(source: String, lexeme: Lexeme): JavaLiteral {
    val raw = source.substring(lexeme.from, lexeme.to)
    val opening = endOfLine(raw, 0)
    val content = if (opening >= raw.length) "" else raw.substring(opening + 1).removeSuffix("\"\"\"")
    val stripped = indentStripped(content)
    val lines = stripped.split("\n")
    val lineBreaks = (1 until lines.size).map { through ->
      decoded(lines.subList(0, through).joinToString(separator = "\n", postfix = "\n")).length
    }
    return JavaLiteral(
        kind = LiteralKind.TEXT_BLOCK,
        startLine = lineOf(source, lexeme.from) + 1,
        value = decoded(stripped),
        lineBreaks = lineBreaks,
    )
  }

  @Suppress("PLATFORM_CLASS_MAPPED_TO_KOTLIN")
  private fun indentStripped(content: String): String = (content as java.lang.String).stripIndent()

  @Suppress("PLATFORM_CLASS_MAPPED_TO_KOTLIN")
  private fun decoded(body: String): String = runCatching { (body as java.lang.String).translateEscapes() }
      .getOrDefault(body)

  fun lineOf(source: String, offset: Int): Int =
      (0 until offset.coerceAtMost(source.length)).count { at -> endsLine(source, at) } + 1

  private fun endsLine(source: String, at: Int): Boolean = when (source[at]) {
    '\n' -> true
    '\r' -> at + 1 >= source.length || source[at + 1] != '\n'
    else -> false
  }

  private fun endOfLine(source: String, from: Int): Int {
    var at = from
    while (at < source.length && !endsLine(source, at)) {
      at++
    }
    return at
  }

  private fun linesOf(source: String): List<String> = lineStartsOf(source).map { start ->
    source.substring(start, endOfLine(source, start))
  }

  fun lineStartsOf(source: String): List<Int> {
    val starts = mutableListOf(0)
    for (at in source.indices) {
      if (endsLine(source, at)) {
        starts += at + 1
      }
    }
    return starts
  }

  private fun comment(
      source: String,
      lines: List<String>,
      frames: List<List<TypeFrame>>,
      from: Int,
      to: Int,
      kind: CommentKind,
  ): JavaComment {
    val startLine = lineOf(source, from)
    val endLine = lineOf(source, (to - 1).coerceAtLeast(from))
    return JavaComment(
        kind = kind,
        startLine = startLine,
        lineCount = endLine - startLine + 1,
        precedesExportedDeclaration = exportedFollows(lines, frames, endLine),
        text = source.substring(from, to),
    )
  }

  private fun exportedFollows(
      lines: List<String>,
      frames: List<List<TypeFrame>>,
      endLine: Int,
  ): Boolean {
    var at = endLine
    while (at < lines.size) {
      val candidate = lines[at].trim()
      if (candidate.isEmpty() || candidate.startsWith("@") || candidate.startsWith("//")
          || candidate.startsWith("*")) {
        at++
        continue
      }
      return declarationIsExported(candidate, frames.getOrElse(at) { emptyList() })
    }
    return false
  }

  private fun declarationIsExported(declaration: String, enclosing: List<TypeFrame>): Boolean {
    if (declaration.startsWith("private ")) {
      return false
    }
    if (enclosing.isEmpty()) {
      return declaration.startsWith("public ")
    }
    if (enclosing.any { frame -> !frame.isPublic }) {
      return false
    }
    if (declaration.startsWith("public ") || declaration.startsWith("protected ")) {
      return true
    }
    return when (enclosing.first().kind) {
      TypeKind.INTERFACE, TypeKind.ANNOTATION -> true
      TypeKind.ENUM -> ENUM_CONSTANT.containsMatchIn(declaration)
      else -> false
    }
  }

  private fun framesByLine(source: String, lineCount: Int): List<List<TypeFrame>> {
    val sanitised = blankCommentsAndLiterals(source)
    val perLine = ArrayList<List<TypeFrame>>(lineCount)
    val stack = ArrayDeque<TypeFrame>()
    val header = StringBuilder()
    var line = 0
    var index = 0
    while (index < sanitised.length) {
      val character = sanitised[index]
      when {
        endsLine(sanitised, index) -> {
          perLine.add(stack.toList())
          header.append(' ')
          line++
        }
        character == '{' -> {
          stack.addFirst(frameOf(header.toString()))
          header.clear()
        }
        character == '}' -> {
          stack.removeFirstOrNull()
          header.clear()
        }
        character == ';' -> header.clear()
        else -> header.append(character)
      }
      index++
    }
    while (perLine.size < lineCount) {
      perLine.add(stack.toList())
    }
    return perLine
  }

  private fun frameOf(header: String): TypeFrame {
    val match = TYPE_HEADER.find(header) ?: return TypeFrame(TypeKind.NOT_A_TYPE, true)
    val kind = when (match.groups["kind"]?.value) {
      "class" -> TypeKind.CLASS
      "interface" -> TypeKind.INTERFACE
      "enum" -> TypeKind.ENUM
      "record" -> TypeKind.RECORD
      "@interface" -> TypeKind.ANNOTATION
      else -> TypeKind.NOT_A_TYPE
    }
    return TypeFrame(kind, Regex("""\bpublic\b""").containsMatchIn(header))
  }

  private fun blankCommentsAndLiterals(source: String): String {
    val blanked = StringBuilder(source.length)
    var index = 0
    while (index < source.length) {
      val from = index
      index = when {
        source.startsWith("//", index) -> endOfLine(source, index)
        source.startsWith("/*", index) -> source.indexOf("*/", index + 2)
            .let { at -> if (at < 0) source.length else at + 2 }
        source.startsWith("\"\"\"", index) -> endOfTextBlock(source, index)
        source[index] == '"' -> endOfQuoted(source, index, '"')
        source[index] == '\'' -> endOfQuoted(source, index, '\'')
        else -> index + 1
      }
      if (index == from + 1 && !source.startsWith("//", from) && source[from] != '"'
          && source[from] != '\'') {
        blanked.append(source[from])
      } else {
        source.substring(from, index)
            .forEach { character -> blanked.append(if (character == '\n' || character == '\r') character else ' ') }
      }
    }
    return blanked.toString()
  }

  private fun groupRuns(found: List<JavaComment>): List<JavaComment> {
    val grouped = mutableListOf<JavaComment>()
    for (comment in found) {
      val previous = grouped.lastOrNull()
      val adjacent = previous != null
          && previous.kind == CommentKind.LINE
          && comment.kind == CommentKind.LINE
          && previous.startLine + previous.lineCount == comment.startLine
      if (adjacent) {
        grouped[grouped.lastIndex] = previous!!.copy(
            lineCount = previous.lineCount + comment.lineCount,
            precedesExportedDeclaration = comment.precedesExportedDeclaration,
            text = previous.text + "\n" + comment.text,
        )
      } else {
        grouped += comment
      }
    }
    return grouped
  }

  private fun endOfQuoted(source: String, start: Int, quote: Char): Int {
    var index = start + 1
    while (index < source.length) {
      when (source[index]) {
        '\\' -> index += 2
        quote -> return index + 1
        '\n', '\r' -> return index
        else -> index++
      }
    }
    return source.length
  }

  private fun endOfTextBlock(source: String, start: Int): Int {
    var index = start + 3
    while (index < source.length) {
      when {
        source[index] == '\\' -> index += 2
        source.startsWith("\"\"\"", index) -> return index + 3
        else -> index++
      }
    }
    return source.length
  }
}
