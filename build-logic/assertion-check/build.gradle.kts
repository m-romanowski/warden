plugins {
  `java-library`
  id("org.gradle.kotlin.embedded-kotlin")
}

group = "dev.marcinromanowski.warden"

dependencies {
  api(libs.asm.analysis)
}
