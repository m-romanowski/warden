import org.gradle.api.artifacts.VersionCatalogsExtension
import org.gradle.api.plugins.JavaApplication
import org.gradle.api.plugins.JavaPluginExtension
import org.gradle.api.plugins.quality.Checkstyle
import org.gradle.api.plugins.quality.CheckstyleExtension
import org.gradle.api.publish.PublishingExtension
import org.gradle.api.publish.maven.MavenPublication
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.SourceSetContainer
import org.gradle.api.tasks.compile.JavaCompile
import org.gradle.api.tasks.javadoc.Javadoc
import org.gradle.api.tasks.testing.Test
import org.gradle.external.javadoc.StandardJavadocDocletOptions
import org.gradle.jvm.toolchain.JavaLanguageVersion

plugins {
  java
  checkstyle
  `maven-publish`
  id("dev.marcinromanowski.warden.comment-policy")
  id("dev.marcinromanowski.warden.kernel-tests")
}

val libsCatalog = extensions.getByType<VersionCatalogsExtension>().named("libs")
val checkstyleVersion = libsCatalog.findVersion("checkstyle").get().requiredVersion

allprojects {
  group = "dev.marcinromanowski"
  version = rootProject.version
}

fun Project.enforceCheckstyle() {
  configure<CheckstyleExtension> {
    toolVersion = checkstyleVersion
    configFile = rootProject.file("checkstyle/checkstyle.xml")
    configProperties["org.checkstyle.google.suppressionfilter.config"] =
        rootProject.file("checkstyle/checkstyle-suppressions.xml").absolutePath
  }

  tasks.withType<Checkstyle>().configureEach {
    ignoreFailures = false
    maxWarnings = 0
    reports {
      xml.required.set(true)
      html.required.set(true)
    }
  }
}

enforceCheckstyle()

val gateRunsNatively = System.getenv("WARDEN_GATE_NATIVE") == "1"

tasks.register<Exec>("vmEnforcementGate") {
  group = "verification"
  description = "Runs every real-kernel enforcement test in the Linux and macOS guests."
  commandLine("./scripts/verify-both-kernels.sh")
  environment("WARDEN_GATE_NATIVE", "0")
}

subprojects {
  val isExample = path.startsWith(":examples:")
  apply(plugin = if (isExample) "application" else "java-library")
  apply(plugin = "checkstyle")
  if (!isExample) {
    apply(plugin = "maven-publish")
  }
  if (isExample) {
    configure<JavaApplication> {
      applicationDefaultJvmArgs = listOf("--enable-native-access=ALL-UNNAMED")
    }
  }

  repositories {
    mavenCentral()
  }

  configure<JavaPluginExtension> {
    toolchain {
      languageVersion.set(JavaLanguageVersion.of(25))
    }
    if (!isExample) {
      withSourcesJar()
      withJavadocJar()
    }
  }

  enforceCheckstyle()

  if (!isExample) {
    configure<PublishingExtension> {
      publications {
        create<MavenPublication>("maven") {
          from(components["java"])
        }
      }
    }

    val main = the<SourceSetContainer>()["main"]
    val classIndexDirectory = layout.buildDirectory.dir("generated/class-index")
    val classIndexName = "META-INF/warden/class-index/${project.name}.txt"
    val compiledClasses = main.output.classesDirs
    val classIndex = tasks.register("classIndex") {
      description = "Lists every compiled class of this module for the proxy to load when it starts"
      inputs.files(compiledClasses).withPathSensitivity(PathSensitivity.RELATIVE)
      outputs.dir(classIndexDirectory)
      doLast {
        val names = sortedSetOf<String>()
        compiledClasses.asFileTree
            .matching {
              include("**/*.class")
              exclude("module-info.class", "**/package-info.class")
            }
            .visit {
              if (!isDirectory) {
                names.add(relativePath.pathString.removeSuffix(".class").replace('/', '.'))
              }
            }
        val index = classIndexDirectory.get().file(classIndexName).asFile
        index.parentFile.mkdirs()
        index.writeText(names.joinToString(separator = "\n", postfix = "\n"))
      }
    }
    main.output.dir(mapOf("builtBy" to classIndex), classIndexDirectory)
  }

  tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    jvmArgs("-da:org.eclipse.jetty...")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
  }

  if (isExample) {
    configure<JavaApplication> {
      applicationDefaultJvmArgs = listOf("--enable-native-access=ALL-UNNAMED")
    }
  }

  tasks.named<Test>("test") {
    useJUnitPlatform {
      excludeTags("benchmark")
    }
  }

  apply(plugin = "dev.marcinromanowski.warden.kernel-tests")

  tasks.named("check") {
    dependsOn(if (gateRunsNatively) tasks.named("enforcementGate") else rootProject.tasks.named("vmEnforcementGate"))
  }

  apply(plugin = "dev.marcinromanowski.warden.comment-policy")

  tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs.add("-parameters")
  }

  tasks.withType<Javadoc>().configureEach {
    (options as StandardJavadocDocletOptions).addStringOption("Xdoclint:all,-missing", "-quiet")
  }
}

tasks.named("check") {
  dependsOn(gradle.includedBuild("build-logic").task(":check"))
  dependsOn(if (gateRunsNatively) tasks.named("enforcementGate") else tasks.named("vmEnforcementGate"))
}
