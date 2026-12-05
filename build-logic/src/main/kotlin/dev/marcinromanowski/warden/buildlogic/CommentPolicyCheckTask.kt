package dev.marcinromanowski.warden.buildlogic

import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.io.File
import java.nio.charset.Charset

data class CommentViolation(
    val location: String,
    val kind: CommentKind,
    val lineCount: Int,
    val fingerprint: String,
    val why: String,
)

data class SourceText(
    val relativePath: String,
    val text: String,
)

data class CommentPolicyReport(
    val violations: List<CommentViolation>,
    val references: List<DocumentationReference>,
    val unreadSources: List<String>,
    val unscannedJava: List<String> = emptyList(),
    val overlappingDirectories: List<Pair<String, String>> = emptyList(),
)

object CommentPolicy {

  fun sourceCharset(declared: String?): Charset =
      declared?.let { name -> Charset.forName(name) } ?: Charset.defaultCharset()

  fun violationsIn(
      comments: List<JavaComment>,
      exportedJavadocBudget: Int,
      implementationBudget: Int,
      relativePath: String,
  ): List<CommentViolation> = comments.mapNotNull { comment ->
    val exported = comment.kind == CommentKind.JAVADOC && comment.precedesExportedDeclaration
    val budget = if (exported) exportedJavadocBudget else implementationBudget
    val measured = if (exported) comment.proseLineCount else comment.lineCount
    if (measured <= budget) {
      return@mapNotNull null
    }
    CommentViolation(
        location = "$relativePath:${comment.startLine}",
        kind = comment.kind,
        lineCount = measured,
        fingerprint = comment.fingerprint,
        why = when {
          exported -> "exported javadoc over the $budget line budget of prose"
          budget == 0 -> "a comment, and a claim about behaviour belongs in a test"
          else -> "over the $budget line budget"
        },
    )
  }

  fun reportOn(
      sources: List<SourceText>,
      exportedJavadocBudget: Int,
      implementationBudget: Int,
      approved: Set<String>,
      pageNames: Set<String>,
      unreadSources: List<String>,
      unscannedJava: List<String> = emptyList(),
      overlappingDirectories: List<Pair<String, String>> = emptyList(),
  ): CommentPolicyReport = CommentPolicyReport(
      violations = sources.flatMap { source ->
        violationsIn(
            comments = CommentScanner.commentsIn(source.text),
            exportedJavadocBudget = exportedJavadocBudget,
            implementationBudget = implementationBudget,
            relativePath = source.relativePath,
        )
      }
          .filterNot { violation -> approved.contains(violation.fingerprint) },
      references = sources.flatMap { source ->
        DocumentationReferences.referencesIn(source.text, source.relativePath, pageNames)
      },
      unreadSources = unreadSources,
      unscannedJava = unscannedJava,
      overlappingDirectories = overlappingDirectories,
  )

  fun unscanned(compiled: Collection<String>, scanned: Collection<String>): List<String> =
      (compiled.toSet() - scanned.toSet()).sorted()

  fun overlapping(
      javaDirectories: List<String>,
      resourceDirectories: List<String>,
  ): List<Pair<String, String>> = resourceDirectories.flatMap { resources ->
    javaDirectories.filter { java -> sameOrNested(resources, java) || sameOrNested(java, resources) }
        .map { java -> resources to java }
  }

  fun isGenerated(path: String, buildDirectory: String): Boolean = sameOrNested(path, buildDirectory)

  private fun sameOrNested(inner: String, outer: String): Boolean =
      inner == outer || inner.startsWith("${outer.trimEnd('/')}/")

  fun failureMessage(report: CommentPolicyReport, ledgerName: String): String? {
    val sections = listOfNotNull(
        unscannedSection(report.unscannedJava),
        overlapSection(report.overlappingDirectories),
        unreadSection(report.unreadSources),
        referenceSection(report.references),
        budgetSection(report.violations, ledgerName),
    )
    return if (sections.isEmpty()) null else sections.joinToString(separator = "\n\n")
  }

  fun approvedFingerprints(ledger: File?): Set<String> {
    if (ledger == null || !ledger.isFile) {
      return emptySet()
    }
    return ledger.readLines()
        .map { line -> line.substringBefore('#').trim() }
        .filter { line -> line.isNotEmpty() }
        .map { line -> line.substringBefore(' ') }
        .toSet()
  }

  private fun unscannedSection(unscannedJava: List<String>): String? {
    if (unscannedJava.isEmpty()) {
      return null
    }
    return buildString {
      append("${unscannedJava.size} Java files the compile task compiles and the comment policy did not read:\n")
      append(unscannedJava.joinToString(separator = "\n") { path -> "  - $path" })
      append("\n\nThe policy reads every Java file in its source set's Java directories outside the")
      append(" build directory, and the build")
      append(" stops rather than passing on a partial read. A Java file the compile task takes from")
      append(" anywhere else belongs in one of those directories.")
    }
  }

  private fun overlapSection(overlaps: List<Pair<String, String>>): String? {
    if (overlaps.isEmpty()) {
      return null
    }
    return buildString {
      append(overlaps.joinToString(separator = "\n") { (resources, java) ->
        "  - resources directory $resources overlaps the Java source directory $java"
      })
      append("\n\nA Java source directory holds Java alone, so give the resources a directory of their")
      append(" own that neither holds nor sits inside a Java source directory.")
    }
  }

  private fun unreadSection(unreadSources: List<String>): String? {
    if (unreadSources.isEmpty()) {
      return null
    }
    return buildString {
      append("${unreadSources.size} files the comment policy does not read:\n")
      append(unreadSources.joinToString(separator = "\n") { path -> "  - $path" })
      append("\n\nA source set's Java directories hold Java alone. For a resource, move it to the source")
      append(" set's resources directory. For a source in another language, write it in Java or teach")
      append(" the scanner that language first.")
    }
  }

  private fun referenceSection(references: List<DocumentationReference>): String? {
    if (references.isEmpty()) {
      return null
    }
    return buildString {
      append("${references.size} references from source to the documentation:\n")
      append(references.joinToString(separator = "\n") { reference ->
        "  - ${reference.location}: ${reference.site.label} cites ${reference.cited.joinToString(", ")}"
      })
      append("\n\nA citation from a source file to a page drifts when the page changes, and nothing")
      append(" fails when it does. Write what the test measures, or state the contract inline.")
      append(" A page cites the test, never the reverse, and no ledger entry keeps a reference.")
      append(" javac decodes a unicode escape before it reads anything else, so one is refused")
      append(" wherever it is, since no scanner of the source text sees what it says.")
    }
  }

  private fun budgetSection(violations: List<CommentViolation>, ledgerName: String): String? {
    if (violations.isEmpty()) {
      return null
    }
    return buildString {
      append("${violations.size} comments outside the policy, ")
      append("${violations.sumOf { violation -> violation.lineCount }} lines:\n")
      append(violations.joinToString(separator = "\n") { violation ->
        "  - ${violation.location}: ${violation.kind.name.lowercase()}," +
            " ${violation.lineCount} lines, ${violation.why} [${violation.fingerprint}]"
      })
      append("\n\nA claim about behaviour belongs in a test, which can fail when it stops being")
      append(" true. A decision or a limit belongs in docs/, which cites the test, never the")
      append(" reverse. Name the code so that no sentence is needed.")
      append("\nTo keep one, add its fingerprint and a reason to $ledgerName.")
      append(" Editing the comment changes the fingerprint, so the reason is asked for again.")
    }
  }
}

abstract class CommentPolicyCheckTask : DefaultTask() {

  @get:InputFiles
  @get:PathSensitive(PathSensitivity.RELATIVE)
  abstract val javaDirectories: ConfigurableFileCollection

  @get:InputFiles
  @get:PathSensitive(PathSensitivity.RELATIVE)
  abstract val compiledJava: ConfigurableFileCollection

  @get:InputFiles
  @get:PathSensitive(PathSensitivity.RELATIVE)
  abstract val resourceDirectories: ConfigurableFileCollection

  @get:InputFiles
  @get:PathSensitive(PathSensitivity.RELATIVE)
  abstract val otherSourceFiles: ConfigurableFileCollection

  @get:InputFiles
  @get:PathSensitive(PathSensitivity.NAME_ONLY)
  abstract val documentationPages: ConfigurableFileCollection

  @get:Input
  @get:Optional
  abstract val sourceEncoding: Property<String>

  @get:Input
  abstract val exportedJavadocBudget: Property<Int>

  @get:Input
  abstract val implementationBudget: Property<Int>

  @get:InputFile
  @get:Optional
  @get:PathSensitive(PathSensitivity.RELATIVE)
  abstract val approvedExceptions: RegularFileProperty

  @get:Internal
  abstract val projectRoot: DirectoryProperty

  @get:Internal
  abstract val buildDirectory: DirectoryProperty

  @TaskAction
  fun enforcePolicy() {
    val root = projectRoot.get()
        .asFile
    val ledger = approvedExceptions.orNull?.asFile
    val encoding = CommentPolicy.sourceCharset(sourceEncoding.orNull)
    val relative = { file: File -> file.relativeTo(root).invariantSeparatorsPath }
    val generated = relative(buildDirectory.get().asFile)
    val authored = { file: File -> !CommentPolicy.isGenerated(relative(file), generated) }
    val javaTree = javaDirectories.asFileTree
    val files = javaTree
        .matching { include("**/*.java") }
        .files
        .filter(authored)
        .sortedBy { file -> file.invariantSeparatorsPath }
    val unread = (javaTree.matching { exclude("**/*.java") }.files + otherSourceFiles.asFileTree.files)
        .filter(authored)

    val report = CommentPolicy.reportOn(
        sources = files.map { file -> SourceText(relative(file), file.readText(encoding)) },
        exportedJavadocBudget = exportedJavadocBudget.get(),
        implementationBudget = implementationBudget.get(),
        approved = CommentPolicy.approvedFingerprints(ledger),
        pageNames = documentationPages.files.map { page -> page.name }.toSet(),
        unreadSources = unread.map(relative).sorted(),
        unscannedJava = CommentPolicy.unscanned(
            compiled = compiledJava.files.filter(authored).map(relative),
            scanned = files.map(relative),
        ),
        overlappingDirectories = CommentPolicy.overlapping(
            javaDirectories = javaDirectories.files.map(relative),
            resourceDirectories = resourceDirectories.files.map(relative),
        ),
    )
    val ledgerName = ledger?.relativeTo(root)?.invariantSeparatorsPath ?: "the approved exceptions file"
    CommentPolicy.failureMessage(report, ledgerName)?.let { failure -> throw GradleException(failure) }
    logger.lifecycle("${name}: ${files.size} sources within the comment policy.")
  }
}
