description = "Answering a sandboxed payload through a hook that holds the credential"

application {
  mainClass.set("dev.marcinromanowski.warden.examples.broker.Main")
}

dependencies {
  implementation(project(":warden-core"))

  testImplementation(platform(libs.junit.bom))
  testImplementation(libs.junit.jupiter)
  testRuntimeOnly(libs.junit.platform.launcher)
  testImplementation(libs.assertj.core)
}
