plugins {
  `java-library`
}

group = "dev.marcinromanowski.warden"

dependencies {
  compileOnly(platform(libs.junit.bom))
  compileOnly(libs.junit.platform.launcher)
  compileOnly(libs.junit.jupiter)

  testImplementation(platform(libs.junit.bom))
  testImplementation(libs.junit.jupiter)
  testImplementation(libs.assertj.core)
  testImplementation(libs.junit.platform.launcher)
}

tasks.withType<JavaCompile>().configureEach {
  options.release.set(25)
}

apply(from = isolated.rootProject.projectDirectory.file("gradle/assertion-descriptions.gradle.kts"))

tasks.named<Test>("test") {
  useJUnitPlatform()
}

tasks.named<Jar>("jar") {
  archiveFileName.set("kernel-guard.jar")
}
