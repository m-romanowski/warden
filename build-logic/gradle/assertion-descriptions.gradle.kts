import java.io.ByteArrayOutputStream
import javax.inject.Inject

abstract class RefuseAssertionDescriptions @Inject constructor(private val exec: ExecOperations) : Action<Task> {

  abstract val scanner: ConfigurableFileCollection

  abstract val root: DirectoryProperty

  abstract val classes: ConfigurableFileCollection

  abstract val classpath: ConfigurableFileCollection

  abstract val sources: ConfigurableFileCollection

  abstract val otherClasses: ConfigurableFileCollection

  abstract val testCode: Property<Boolean>

  override fun execute(task: Task) {
    if (!testCode.get()) {
      return
    }
    val compiled = task.outputs.files.files
    val output = ByteArrayOutputStream()
    val result = exec.javaexec {
      classpath = scanner
      mainClass.set("dev.marcinromanowski.warden.buildlogic.AssertionDescriptionCheck")
      args(
          task.path,
          root.get().asFile.path,
          classes.files.filter { directory -> directory in compiled }.joinToString(File.pathSeparator),
          this@RefuseAssertionDescriptions.classpath.asPath,
          sources.asPath,
          otherClasses.asPath,
          "test",
      )
      standardOutput = output
      errorOutput = output
      isIgnoreExitValue = true
    }
    if (result.exitValue != 0) {
      throw GradleException(output.toString())
    }
  }
}

val assertionDescriptionScanner: Configuration by configurations.creating {
  isCanBeConsumed = false
  defaultDependencies {
    add(project.dependencies.create(project(":assertion-check")))
    add(project.dependencies.create(project.dependencies.kotlin("stdlib", embeddedKotlinVersion)))
  }
}

val rootHere = isolated.rootProject.projectDirectory

pluginManager.withPlugin("java-base") {
  val sourceSetsHere = the<SourceSetContainer>()
  sourceSetsHere.matching { sourceSet -> sourceSet.name != SourceSet.MAIN_SOURCE_SET_NAME }.all {
    val sourceSet = this
    val testCode = provider {
      val built = sourceSet.output.classesDirs.files + tasks.findByName(sourceSet.jarTaskName)?.outputs?.files?.files.orEmpty()
      val tests = tasks.withType<Test>().toList()
      tests.any { test -> test.testClassesDirs.files.any(built::contains) } || tests.any { test -> test.classpath.files.any(built::contains) }
    }
    val check = objects.newInstance<RefuseAssertionDescriptions>().apply {
      scanner.from(assertionDescriptionScanner)
      root.set(rootHere)
      classes.from(sourceSet.output.classesDirs)
      classpath.from(provider { sourceSet.compileClasspath }, sourceSet.output.classesDirs)
      sources.from(provider { sourceSet.allSource.srcDirs })
      otherClasses.from(provider { sourceSetsHere.filter { other -> other != sourceSet }.map { other -> other.output.classesDirs.files } })
      this.testCode.set(testCode)
    }
    val compileTasks = setOf(sourceSet.compileJavaTaskName, sourceSet.getCompileTaskName("kotlin"))
    tasks.matching { task -> task.name in compileTasks }.configureEach {
      inputs.files(assertionDescriptionScanner).withPropertyName("assertionDescriptionScanner").withNormalizer(ClasspathNormalizer::class)
      inputs.property("assertionDescriptionTestCode", testCode)
      doLast(check)
    }
  }
}

tasks.withType<Test>().configureEach {
  systemProperty("warden.assertionDescriptions", "checked at compile")
}
