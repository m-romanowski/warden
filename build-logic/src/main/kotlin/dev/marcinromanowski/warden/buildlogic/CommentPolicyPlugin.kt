package dev.marcinromanowski.warden.buildlogic

import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.file.FileCollection
import org.gradle.api.tasks.SourceSet
import org.gradle.api.tasks.SourceSetContainer
import org.gradle.api.tasks.compile.JavaCompile

class CommentPolicyPlugin : Plugin<Project> {

  override fun apply(project: Project) {
    project.pluginManager.withPlugin("java-base") {
      val root = project.rootProject
      val pages = root.fileTree("docs") { include("**/*.md") } +
          root.fileTree(root.projectDir) { include("*.md") }
      project.extensions
          .getByType(SourceSetContainer::class.java)
          .all { registerFor(project, this, pages) }
    }
  }

  private fun registerFor(project: Project, sourceSet: SourceSet, pages: FileCollection) {
    val root = project.rootProject.layout.projectDirectory
    val ledger = root.file(LEDGER)
    val compileTaskName = sourceSet.compileJavaTaskName
    val compile = project.provider { project.tasks.named(compileTaskName, JavaCompile::class.java).get() }
    val policy = project.tasks.register(
        "commentPolicy${sourceSet.name.replaceFirstChar { first -> first.uppercase() }}",
        CommentPolicyCheckTask::class.java,
    ) {
      group = "verification"
      description = "Refuses a comment no test can falsify, and a citation of the documentation," +
          " in the ${sourceSet.name} sources."
      javaDirectories.from(sourceSet.java.sourceDirectories)
      compiledJava.from(compile.map { task -> task.source })
      sourceEncoding.set(compile.map { task -> task.options.encoding })
      resourceDirectories.from(sourceSet.resources.sourceDirectories)
      otherSourceFiles.from(
          sourceSet.allSource - sourceSet.java - sourceSet.resources,
          UNREAD_LANGUAGES.map { language -> project.file("src/${sourceSet.name}/$language") },
      )
      documentationPages.from(pages)
      exportedJavadocBudget.set(EXPORTED_JAVADOC_LINE_BUDGET)
      implementationBudget.set(IMPLEMENTATION_LINE_BUDGET)
      if (ledger.asFile.isFile) {
        approvedExceptions.set(ledger)
      }
      projectRoot.set(root)
      buildDirectory.set(project.layout.buildDirectory)
    }
    project.pluginManager.withPlugin("lifecycle-base") {
      project.tasks.named("check") { dependsOn(policy) }
    }
  }

  private companion object {
    const val LEDGER = "config/comment-policy-approved.txt"
    const val EXPORTED_JAVADOC_LINE_BUDGET = 8
    const val IMPLEMENTATION_LINE_BUDGET = 0
    val UNREAD_LANGUAGES = listOf("kotlin", "groovy", "scala")
  }
}
