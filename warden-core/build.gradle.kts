import dev.marcinromanowski.warden.buildlogic.KernelGate
import dev.marcinromanowski.warden.buildlogic.KernelTestsExtension

apply(plugin = "dev.marcinromanowski.warden.payload-loader")

description = "Platform enforcement (macOS Seatbelt, Linux AppArmor+bwrap network bridge) implementing the warden-api contracts"

dependencies {
  api(project(":warden-api"))
  implementation(libs.icu4j)
  implementation(libs.jetty.server)
  implementation(libs.jetty.proxy)
  implementation(libs.jetty.unixdomain.server)

  testImplementation(platform(libs.junit.bom))
  testImplementation(libs.junit.jupiter)
  testRuntimeOnly(libs.junit.platform.launcher)
  testImplementation(libs.assertj.core)
}

configure<KernelTestsExtension> {
  processStartHelpers.from("src/test/java/dev/marcinromanowski/warden/core/TestProcesses.java")
}

val testPayloads = providers.exec {
  commandLine(rootProject.file("scripts/provision-macos-test-payloads.sh").absolutePath, "--print-directory")
}.standardOutput.asText.map { directory -> directory.trim() }

tasks.named<Test>("test") {
  inputs.file(rootProject.file("scripts/provision-macos-test-payloads.sh"))
      .withPropertyName("payloadProvisioningScript")
      .withPathSensitivity(PathSensitivity.NONE)
}

tasks.named<Jar>("jar") {
  manifest {
    attributes("Automatic-Module-Name" to "dev.marcinromanowski.warden.core")
  }
}

tasks.withType<Test>().configureEach {
  val coreJar = tasks.named<Jar>("jar").flatMap { jar -> jar.archiveFile }
  inputs.file(coreJar)
      .withPropertyName("coreJar")
      .withPathSensitivity(PathSensitivity.NONE)
  jvmArgumentProviders.add(CommandLineArgumentProvider { listOf("-Dwarden.coreJar=${coreJar.get().asFile.absolutePath}") })
}

tasks.withType<KernelGate>().configureEach {
  jvmArgumentProviders.add(CommandLineArgumentProvider { listOf("-Dwarden.testPayloads=${testPayloads.get()}") })
}

tasks.register<Test>("benchmark") {
  description = "Runs real, wall-clock latency benchmarks"
  group = "verification"
  testClassesDirs = sourceSets.test.get().output.classesDirs
  classpath = sourceSets.test.get().runtimeClasspath
  useJUnitPlatform {
    includeTags("benchmark")
  }
  outputs.upToDateWhen { false }
  testLogging {
    showStandardStreams = true
  }
}
