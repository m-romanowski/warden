package dev.marcinromanowski.warden.buildlogic

import org.objectweb.asm.ClassReader
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.analysis.Analyzer
import java.io.File
import kotlin.system.exitProcess

object AssertionDescriptionCheck {

  const val MAIN = "main"

  fun classpath(): List<File> =
      listOf(AssertionDescriptionCheck::class.java, ClassReader::class.java, ClassNode::class.java, Analyzer::class.java, Unit::class.java)
          .map { type -> File(type.protectionDomain.codeSource.location.toURI()) }
          .distinct()

  fun failureFor(
      task: String,
      compiledClasses: Collection<File>,
      classpath: Collection<File>,
      root: File,
      sourceDirectories: Collection<File>,
      otherClasses: Collection<File> = emptyList(),
      onlyClassesDeclaringTests: Boolean = false,
  ): String? {
    val buildRoot = root.canonicalFile
    val scan = AssertionDescriptions.scan(compiledClasses.distinct(), compiledClasses + classpath, otherClasses, onlyClassesDeclaringTests)
    scan.refusedClasses.forEach { refused -> File(refused).delete() }
    val failures = buildList {
      if (scan.sites.isNotEmpty()) {
        add(
            "$task refuses ${countOf(scan.sites.size, "assertion description")}:\n" +
                scan.sites.joinToString("\n") { site ->
                  "  - ${located(site.source, buildRoot, sourceDirectories)}:${site.line}: ${site.call}"
                } +
                "\n\nSay what is tested in the test's name, and let the assertion carry its own evidence." +
                " Remove the description, and assert on the value whose failure shows what went wrong.",
        )
      }
      if (scan.unresolved.isNotEmpty() || scan.unreadable.isNotEmpty()) {
        add(
            "$task cannot decide what these classes call, so it refuses them rather than pass them:\n" +
                (scan.unresolved.map { reason -> "  - $reason" } +
                    scan.unreadable.map { entry -> "  - cannot read ${relative(entry, buildRoot)}" }).joinToString("\n"),
        )
      }
    }
    return failures.takeIf { found -> found.isNotEmpty() }?.joinToString("\n\n")
  }

  @JvmStatic
  fun main(arguments: Array<String>) {
    val (task, root, classes, classpath, sources) = arguments
    val failure = failureFor(task, filesOf(classes), filesOf(classpath), File(root), filesOf(sources), filesOf(arguments[5]), arguments[6] == MAIN)
    if (failure != null) {
      System.err.println(failure)
      exitProcess(1)
    }
  }

  private fun filesOf(path: String): List<File> =
      path.split(File.pathSeparator).filter { entry -> entry.isNotEmpty() }.map(::File)

  private fun located(source: String, root: File, sourceDirectories: Collection<File>): String {
    val path = source.substringAfter('!')
    sourceDirectories.map { directory -> directory.resolve(path) }
        .firstOrNull(File::isFile)
        ?.let { file -> return relative(file.path, root) }
    return if ('!' in source) "${relative(source.substringBefore('!'), root)}!$path" else path
  }

  private fun relative(path: String, root: File): String {
    val file = File(path.substringBefore(": ").substringBefore('!')).canonicalFile
    val rest = path.removePrefix(path.substringBefore(": ").substringBefore('!'))
    return if (file.startsWith(root)) file.relativeTo(root).invariantSeparatorsPath + rest else path
  }

  private fun countOf(count: Int, noun: String): String = if (count == 1) "1 $noun" else "$count ${noun}s"
}
