package dev.marcinromanowski.warden.buildlogic

import org.gradle.api.file.ConfigurableFileCollection

abstract class KernelTestsExtension {

  abstract val processStartHelpers: ConfigurableFileCollection
}
