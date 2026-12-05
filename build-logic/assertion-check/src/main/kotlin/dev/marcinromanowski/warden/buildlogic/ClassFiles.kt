package dev.marcinromanowski.warden.buildlogic

import org.objectweb.asm.ClassReader
import org.objectweb.asm.Type
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.MethodNode
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.net.URI
import java.nio.file.FileSystems
import java.nio.file.Files
import java.util.zip.ZipFile

internal class ReadFailures {

  private val failures = linkedSetOf<String>()

  fun record(origin: String, failure: Exception) {
    failures += "$origin: ${failure.message ?: failure.javaClass.name}"
  }

  fun recorded(): List<String> = failures.toList()
}

internal class FoundClass(
    val origin: String,
    val name: String,
    private val load: () -> ByteArray,
) {

  fun bytes(failures: ReadFailures): ByteArray? = try {
    load()
  } catch (failure: IOException) {
    failures.record(origin, failure)
    null
  }

  fun parse(flags: Int, failures: ReadFailures): ClassNode? = bytes(failures)?.let { bytes -> parseClass(origin, bytes, flags, failures) }
}

internal fun parseClass(origin: String, bytes: ByteArray, flags: Int, failures: ReadFailures): ClassNode? = try {
  ClassNode().also { node -> ClassReader(bytes).accept(node, flags) }
} catch (failure: RuntimeException) {
  failures.record(origin, failure)
  null
}

internal object ClassEntries {

  fun of(directory: File): Sequence<FoundClass> = directory.walkTopDown()
      .filter { file -> file.isFile && file.name.endsWith(".class") }
      .sortedBy { file -> file.invariantSeparatorsPath }
      .map { file -> FoundClass(file.invariantSeparatorsPath, file.relativeTo(directory).invariantSeparatorsPath, file::readBytes) }

  fun openArchive(entry: File, failures: ReadFailures): ZipFile? = try {
    ZipFile(entry)
  } catch (failure: IOException) {
    if (startsLikeAnArchive(entry)) {
      failures.record(entry.invariantSeparatorsPath, failure)
    }
    null
  }

  private fun startsLikeAnArchive(entry: File): Boolean =
      entry.inputStream().use { input -> input.readNBytes(ZIP_MAGIC.size) }.contentEquals(ZIP_MAGIC)

  private val ZIP_MAGIC = byteArrayOf(0x50, 0x4b)
}

internal sealed interface Resolution {
  data class Found(val owner: String, val method: MethodNode) : Resolution
  data object Missing : Resolution
  data class Unreadable(val type: String) : Resolution
}

internal data class Ancestry(
    val types: Set<String>,
    val unresolved: String?,
)

internal class ClassHierarchy(private val lookup: ClassLookup) {

  private val models = HashMap<String, ClassNode?>()
  private val ancestries = HashMap<String, Ancestry>()
  private val resolutions = HashMap<String, Resolution>()

  fun modelOf(type: String): ClassNode? = models.getOrPut(type) { lookup.classOf(type) }

  private fun parentsOf(model: ClassNode): List<String> = listOfNotNull(model.superName) + model.interfaces

  fun ancestorsOf(type: String): Ancestry = ancestries.getOrPut(type) {
    val seen = linkedSetOf<String>()
    val pending = ArrayDeque(listOf(type))
    var unresolved: String? = null
    while (pending.isNotEmpty()) {
      val next = pending.removeFirst()
      if (!seen.add(next)) {
        continue
      }
      val model = modelOf(next)
      if (model == null) {
        unresolved = unresolved ?: next
      } else {
        pending.addAll(parentsOf(model))
      }
    }
    Ancestry(seen, unresolved)
  }

  fun resolve(owner: String, name: String, descriptor: String): Resolution =
      resolutions.getOrPut("$owner.$name$descriptor") {
        if (owner.startsWith("[")) {
          return@getOrPut Resolution.Missing
        }
        val interfaces = ArrayDeque<String>()
        var next: String? = owner
        while (next != null) {
          val model = modelOf(next) ?: return@getOrPut Resolution.Unreadable(next)
          declared(model, name, descriptor)?.let { method -> return@getOrPut Resolution.Found(next, method) }
          interfaces.addAll(model.interfaces)
          next = model.superName
        }
        val seen = mutableSetOf<String>()
        while (interfaces.isNotEmpty()) {
          val contract = interfaces.removeFirst()
          if (!seen.add(contract)) {
            continue
          }
          val model = modelOf(contract) ?: return@getOrPut Resolution.Unreadable(contract)
          declared(model, name, descriptor)?.let { method -> return@getOrPut Resolution.Found(contract, method) }
          interfaces.addAll(model.interfaces)
        }
        Resolution.Missing
      }

  fun defaultedBase(owner: String, name: String, descriptor: String): MethodNode? {
    val parameters = Type.getArgumentTypes(descriptor).toList()
    val base = name.removeSuffix("\$default")
    return modelOf(owner)?.methods?.firstOrNull { method ->
      val declared = Type.getArgumentTypes(method.desc).toList()
      method.name == base
          && parameters.size == declared.size + (declared.size + 31) / 32 + 1
          && parameters.take(declared.size) == declared
    }
  }

  private fun declared(model: ClassNode, name: String, descriptor: String): MethodNode? =
      model.methods.firstOrNull { method -> method.name == name && method.desc == descriptor }
}

internal class ClassLookup(entries: Collection<File>, private val failures: ReadFailures) : Closeable {

  private val roots: List<Any> = entries.distinct().mapNotNull { entry ->
    when {
      entry.isDirectory -> entry
      entry.isFile -> ClassEntries.openArchive(entry, failures)
      else -> null
    }
  }
  private val runtime = FileSystems.getFileSystem(URI.create("jrt:/"))
  private val modulesOfPackage = HashMap<String, List<String>>()

  fun classOf(type: String): ClassNode? {
    val name = "$type.class"
    for (root in roots) {
      val found = when (root) {
        is File -> root.resolve(name).takeIf(File::isFile)?.let { file -> FoundClass(file.invariantSeparatorsPath, name, file::readBytes) }
        is ZipFile -> root.getEntry(name)?.let { entry ->
          FoundClass("${File(root.name).invariantSeparatorsPath}!$name", name) { root.getInputStream(entry).use { input -> input.readBytes() } }
        }
        else -> null
      } ?: continue
      return found.parse(ClassReader.SKIP_CODE or ClassReader.SKIP_FRAMES, failures)
    }
    return runtimeBytesOf(type)?.let { bytes -> parseClass("jrt:/$name", bytes, ClassReader.SKIP_CODE or ClassReader.SKIP_FRAMES, failures) }
  }

  private fun runtimeBytesOf(type: String): ByteArray? {
    val packageName = type.substringBeforeLast('/', "").replace('/', '.')
    val modules = modulesOfPackage.getOrPut(packageName) {
      val links = runtime.getPath("/packages", packageName)
      if (!Files.isDirectory(links)) {
        emptyList()
      } else {
        Files.list(links).use { listing -> listing.map { link -> link.fileName.toString() }.toList() }
      }
    }
    return modules.firstNotNullOfOrNull { module ->
      val path = runtime.getPath("/modules", module, "$type.class")
      if (Files.isRegularFile(path)) Files.readAllBytes(path) else null
    }
  }

  override fun close() {
    roots.filterIsInstance<ZipFile>().forEach(ZipFile::close)
  }
}
