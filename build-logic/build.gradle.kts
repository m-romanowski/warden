plugins {
  `kotlin-dsl`
}

group = "dev.marcinromanowski.warden"

val fixtureTestLibraries: Configuration by configurations.creating {
  isCanBeConsumed = false
}

dependencies {
  implementation(project(":kernel-guard"))

  testImplementation(platform(libs.junit.bom))
  testImplementation(libs.junit.jupiter)
  testImplementation(libs.assertj.core)
  testRuntimeOnly(libs.junit.platform.launcher)

  fixtureTestLibraries(platform(libs.junit.bom))
  fixtureTestLibraries(libs.junit.jupiter)
  fixtureTestLibraries(libs.junit.platform.launcher)
}

abstract class FixtureTestLibraries : CommandLineArgumentProvider {

  @get:Classpath
  abstract val libraries: ConfigurableFileCollection

  override fun asArguments(): List<String> = listOf("-Dfixture.test.libraries=${libraries.asPath}")
}

tasks.named<Test>("test") {
  useJUnitPlatform()
  jvmArgs(
      "--add-opens=java.base/java.lang=ALL-UNNAMED",
      "--add-opens=java.base/java.lang.invoke=ALL-UNNAMED",
      "--add-opens=java.base/java.util=ALL-UNNAMED",
  )
  jvmArgumentProviders.add(
      objects.newInstance<FixtureTestLibraries>()
          .apply { libraries.from(fixtureTestLibraries) }
  )
}

tasks.named("check") {
  dependsOn(":kernel-guard:check")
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
