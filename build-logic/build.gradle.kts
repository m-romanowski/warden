plugins {
  `kotlin-dsl`
}

group = "dev.marcinromanowski.warden"

val fixtureTestLibraries: Configuration by configurations.creating {
  isCanBeConsumed = false
}

val fixtureKotlinCompiler: Configuration by configurations.creating {
  isCanBeConsumed = false
}

val fixtureKotlinLibraries: Configuration by configurations.creating {
  isCanBeConsumed = false
}

val fixtureGroovyLibraries: Configuration by configurations.creating {
  isCanBeConsumed = false
}

val fixtureCheckstyleLibraries: Configuration by configurations.creating {
  isCanBeConsumed = false
}

dependencies {
  implementation(project(":kernel-guard"))
  implementation(project(":assertion-check"))

  testImplementation(platform(libs.junit.bom))
  testImplementation(libs.junit.jupiter)
  testImplementation(libs.assertj.core)
  testRuntimeOnly(libs.junit.platform.launcher)

  fixtureTestLibraries(platform(libs.junit.bom))
  fixtureTestLibraries(libs.junit.jupiter)
  fixtureTestLibraries(libs.junit.platform.launcher)
  fixtureTestLibraries(libs.assertj.core)

  fixtureKotlinCompiler(kotlin("compiler-embeddable", embeddedKotlinVersion))
  fixtureKotlinLibraries(kotlin("stdlib", embeddedKotlinVersion))
  fixtureGroovyLibraries("org.apache.groovy:groovy:${groovy.lang.GroovySystem.getVersion()}")
  fixtureCheckstyleLibraries(libs.checkstyle)
}

abstract class FixtureLibraries : CommandLineArgumentProvider {

  @get:Input
  abstract val property: Property<String>

  @get:Classpath
  abstract val libraries: ConfigurableFileCollection

  override fun asArguments(): List<String> = listOf("-D${property.get()}=${libraries.asPath}")
}

apply(from = "gradle/assertion-descriptions.gradle.kts")

tasks.named<Test>("test") {
  useJUnitPlatform()
  inputs.files(fileTree("../docs"), fileTree("../backlog"))
      .withPropertyName("namesOfThePages")
      .withPathSensitivity(PathSensitivity.RELATIVE)
  jvmArgs(
      "--add-opens=java.base/java.lang=ALL-UNNAMED",
      "--add-opens=java.base/java.lang.invoke=ALL-UNNAMED",
      "--add-opens=java.base/java.util=ALL-UNNAMED",
  )
  mapOf(
      "fixture.test.libraries" to fixtureTestLibraries,
      "fixture.kotlin.compiler" to fixtureKotlinCompiler,
      "fixture.kotlin.libraries" to fixtureKotlinLibraries,
      "fixture.groovy.libraries" to fixtureGroovyLibraries,
      "fixture.checkstyle.libraries" to fixtureCheckstyleLibraries,
  ).forEach { (name, configuration) ->
    jvmArgumentProviders.add(
        objects.newInstance<FixtureLibraries>().apply {
          property.set(name)
          libraries.from(configuration)
        },
    )
  }
  jvmArgumentProviders.add(
      objects.newInstance<FixtureLibraries>().apply {
        property.set("fixture.assertion.script")
        libraries.from(layout.projectDirectory.file("gradle/assertion-descriptions.gradle.kts"))
      },
  )
  jvmArgumentProviders.add(
      objects.newInstance<FixtureLibraries>().apply {
        property.set("fixture.release.notes.script")
        libraries.from(layout.projectDirectory.file("../scripts/release-notes.sh"))
      },
  )
  jvmArgumentProviders.add(
      objects.newInstance<FixtureLibraries>().apply {
        property.set("fixture.checkstyle.config")
        libraries.from(layout.projectDirectory.file("../checkstyle/checkstyle.xml"))
      },
  )
  jvmArgumentProviders.add(
      objects.newInstance<FixtureLibraries>().apply {
        property.set("fixture.documentation.pages")
        libraries.from(
            layout.projectDirectory.file("../README.md"),
            layout.projectDirectory.file("../SECURITY.md"),
            fileTree(layout.projectDirectory.dir("../docs")) { include("**/*.md") },
        )
      },
  )
  jvmArgumentProviders.add(
      objects.newInstance<FixtureLibraries>().apply {
        property.set("fixture.backlog.pages")
        libraries.from(fileTree(layout.projectDirectory.dir("../backlog")) { include("*.md") })
      },
  )
  jvmArgumentProviders.add(
      objects.newInstance<FixtureLibraries>().apply {
        property.set("fixture.documentation.catalogue")
        libraries.from(layout.projectDirectory.file("../gradle/libs.versions.toml"))
      },
  )
  jvmArgumentProviders.add(
      objects.newInstance<FixtureLibraries>().apply {
        property.set("fixture.release.script")
        libraries.from(layout.projectDirectory.file("../scripts/release.sh"))
      },
  )
  jvmArgumentProviders.add(
      objects.newInstance<FixtureLibraries>().apply {
        property.set("fixture.documentation.rows")
        libraries.from(
            listOf("src", "kernel-guard/src", "../warden-api/src", "../warden-core/src", "../examples/warden-example-simple/src",
                "../examples/warden-example-broker/src")
                .map { sources -> layout.projectDirectory.dir("$sources/test") },
        )
      },
  )
}

tasks.named("check") {
  dependsOn(":kernel-guard:check", ":assertion-check:check")
}

gradlePlugin {
  plugins {
    create("commentPolicy") {
      id = "dev.marcinromanowski.warden.comment-policy"
      implementationClass = "dev.marcinromanowski.warden.buildlogic.CommentPolicyPlugin"
    }
    create("kernelTests") {
      id = "dev.marcinromanowski.warden.kernel-tests"
      implementationClass = "dev.marcinromanowski.warden.buildlogic.KernelTestsPlugin"
    }
    create("payloadLoader") {
      id = "dev.marcinromanowski.warden.payload-loader"
      implementationClass = "dev.marcinromanowski.warden.buildlogic.PayloadLoaderPlugin"
    }
  }
}
