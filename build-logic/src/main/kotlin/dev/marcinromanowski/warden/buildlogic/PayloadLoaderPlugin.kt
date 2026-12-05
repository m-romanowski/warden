package dev.marcinromanowski.warden.buildlogic

import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.tasks.SourceSet
import org.gradle.api.tasks.SourceSetContainer

class PayloadLoaderPlugin : Plugin<Project> {

  override fun apply(project: Project) {
    project.pluginManager.withPlugin("java-base") {
      val build = project.tasks.register("payloadLoader", PayloadLoaderBuild::class.java) {
        group = "build"
        description = "Builds the static payload loader for every Linux architecture warden supports, with the pinned zig."
        source.set(project.layout.projectDirectory.file("src/main/payload-loader/payload-loader.c"))
        packagePath.set("dev/marcinromanowski/warden/core")
        toolchainCache.set(ZigToolchain.cacheDirectory(project.gradle.gradleUserHomeDir))
        outputDirectory.set(project.layout.buildDirectory.dir("generated/payload-loader"))
      }
      project.extensions
          .getByType(SourceSetContainer::class.java)
          .named(SourceSet.MAIN_SOURCE_SET_NAME) { resources.srcDir(build) }
    }
  }
}
