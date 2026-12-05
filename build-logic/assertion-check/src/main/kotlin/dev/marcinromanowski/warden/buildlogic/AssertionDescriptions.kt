package dev.marcinromanowski.warden.buildlogic

import org.objectweb.asm.ClassReader
import org.objectweb.asm.ConstantDynamic
import org.objectweb.asm.Handle
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.tree.AbstractInsnNode
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.InvokeDynamicInsnNode
import org.objectweb.asm.tree.LdcInsnNode
import org.objectweb.asm.tree.LineNumberNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.VarInsnNode
import org.objectweb.asm.tree.analysis.Analyzer
import org.objectweb.asm.tree.analysis.AnalyzerException
import org.objectweb.asm.tree.analysis.BasicInterpreter
import org.objectweb.asm.tree.analysis.BasicValue
import org.objectweb.asm.tree.analysis.Frame
import org.objectweb.asm.tree.analysis.Interpreter
import org.objectweb.asm.tree.analysis.SimpleVerifier
import org.objectweb.asm.tree.analysis.SourceInterpreter
import org.objectweb.asm.tree.analysis.SourceValue
import org.objectweb.asm.tree.analysis.Value
import java.io.File

data class DescriptionSite(
    val source: String,
    val line: Int,
    val call: String,
)

data class DescriptionScan(
    val sites: List<DescriptionSite>,
    val unresolved: List<String>,
    val unreadable: List<String>,
    val refusedClasses: List<String>,
)

private data class CallTarget(
    val owner: String,
    val name: String,
    val descriptor: String,
    val isCall: Boolean,
)

private sealed interface Decision {
  data object Passes : Decision
  data class Describes(
      val display: String,
      val messages: List<Int>,
      val defaults: Set<String> = emptySet(),
      val causes: Set<Int> = emptySet(),
  ) : Decision
  data class Undecidable(val reason: String) : Decision
  data class Refused(val display: String) : Decision
}

private sealed interface Messages {
  data object None : Messages
  data object Some : Messages
  data class Undecidable(val type: String) : Messages
}

private class UnreadableType(val type: String) : RuntimeException("cannot read $type")

object AssertionDescriptions {

  private const val ASSERTJ = "org/assertj/"
  private const val JUNIT = "org/junit/"
  private const val CONDITION = "org/assertj/core/api/Condition"
  private const val DESCRIPTION = "org/assertj/core/description/Description"
  private const val ERROR_MESSAGE_FACTORY = "org/assertj/core/error/ErrorMessageFactory"
  private const val INIT = "<init>"
  private const val DEFAULTS_SUFFIX = "\$default"
  private val JUNIT_ASSERTIONS = setOf("org/junit/jupiter/api/Assertions", "org/junit/jupiter/api/AssertionFailureBuilder")
  private val JUNIT_PROSE = setOf("message", "messageSupplier", "heading", "reason")
  private const val LIBRARY_REASON = "reason"
  private const val ASSERTION_ERROR = "java/lang/AssertionError"
  private const val THROWABLE = "java/lang/Throwable"
  private const val STRING = "java/lang/String"
  private const val OBJECT = "java/lang/Object"
  private const val SUPPLIER = "java/util/function/Supplier"
  private const val OPENTEST4J = "org/opentest4j/"
  private val TEST_ANNOTATIONS = setOf(
      "org/junit/jupiter/api/Test",
      "org/junit/jupiter/api/TestTemplate",
      "org/junit/jupiter/api/TestFactory",
      "org/junit/platform/commons/annotation/Testable",
  )
  private val LEGACY_JUNIT = setOf("org/junit/Assert", "org/junit/Assume")
  private const val LEGACY_JUNIT_FRAMEWORK = "junit/framework/"
  private val KOTLIN_ASSERT_DEFAULT = setOf("Assertion failed")
  private val ASSERTJ_PROSE: Map<String, Set<String>> = buildMap {
    put("as", setOf("description", "descriptionSupplier"))
    put("describedAs", setOf("description", "descriptionSupplier", "newDescription"))
    put("description", setOf("newDescription"))
    listOf("withFailMessage", "overridingErrorMessage").forEach { name -> put(name, setOf("newErrorMessage", "supplier")) }
    listOf("matches", "doesNotMatch", "allMatch", "anyMatch", "noneMatch").forEach { name -> put(name, setOf("predicateDescription")) }
    listOf("isCompletedWithValueMatching", "hasValueMatching", "assertThatThrownBy", "thenThrownBy", "toAssert", "verboseCondition")
        .forEach { name -> put(name, setOf("description")) }
    put("usingComparator", setOf("customComparatorDescription"))
    put("usingEquals", setOf("customEqualsDescription"))
    put("fail", setOf("failureMessage"))
    put("failWithMessage", setOf("errorMessage"))
    put("failure", setOf("errorMessage", "message"))
    put("assertionError", setOf("message"))
    listOf("format", "assertIsNotNull").forEach { name -> put(name, setOf("format")) }
    listOf("mostRelevantDescription", "mostRelevantDescriptionIn").forEach { name -> put(name, setOf("newDescription")) }
    put("unsatisfiedRequirement", setOf("errorMessage"))
    listOf("shouldNotBeNull", "assertNotNull").forEach { name -> put(name, setOf("label")) }
    listOf("directoryShouldContain", "directoryShouldContainRecursively", "directoryShouldNotContain")
        .forEach { name -> put(name, setOf("filterDescription")) }
    put("shouldHaveDateField", setOf("fieldDescription"))
    put("shouldBeCloseTo", setOf("differenceDescription"))
    put("shouldBeInstanceButWasNull", setOf("objectDescription"))
    put("rootComparisonDifference", setOf("additionalInformation"))
    listOf("failWithActualExpectedAndMessage", "failureWithActualExpected").forEach { name -> put(name, setOf("errorMessageFormat")) }
    listOf("withErrorMessageForFields", "withErrorMessageForType", "registerErrorMessageForFields", "registerErrorMessageForType", "registerMessage")
        .forEach { name -> put(name, setOf("message")) }
    put("mappedCondition", setOf("mappingDescription"))
    put("nestable", setOf("descriptionPrefix"))
    put(
        INIT,
        setOf("description", "descriptionSupplier", "heading", "errorMessage", "format", "error", "template", "additionalInformation", "comparatorDescription"),
    )
  }
  private val FIELD_ACCESS = setOf(Opcodes.H_GETFIELD, Opcodes.H_GETSTATIC, Opcodes.H_PUTFIELD, Opcodes.H_PUTSTATIC)

  fun scan(
      compiledClasses: Collection<File>,
      classpath: Collection<File>,
      otherClasses: Collection<File> = emptyList(),
      onlyClassesDeclaringTests: Boolean = false,
  ): DescriptionScan {
    val sites = mutableListOf<DescriptionSite>()
    val unresolved = sortedSetOf<String>()
    val failures = ReadFailures()
    val refused = mutableListOf<String>()
    ClassLookup(compiledClasses + classpath, failures).use { lookup ->
      val hierarchy = ClassHierarchy(lookup)
      for (directory in compiledClasses.filter(File::isDirectory).sortedBy { file -> file.invariantSeparatorsPath }) {
        for (found in ClassEntries.of(directory)) {
          val bytes = found.bytes(failures) ?: continue
          val node = parseClass(found.origin, bytes, ClassReader.SKIP_FRAMES, failures) ?: continue
          if (onlyClassesDeclaringTests && !declaresTests(node, hierarchy)) {
            continue
          }
          val scanned = ClassScan(node, found.origin, hierarchy, linesInlinedFrom(node, otherClasses)).sites()
          sites += scanned.first
          unresolved += scanned.second
          if (scanned.first.isNotEmpty() || scanned.second.isNotEmpty()) {
            refused += found.origin
          }
        }
      }
    }
    return DescriptionScan(
        sites = sites.distinct().sortedWith(compareBy({ site -> site.source }, { site -> site.line }, { site -> site.call })),
        unresolved = unresolved.toList(),
        unreadable = failures.recorded(),
        refusedClasses = refused.sorted(),
    )
  }

  private class ClassScan(
      private val node: ClassNode,
      private val origin: String,
      private val hierarchy: ClassHierarchy,
      private val foreignLines: Set<Int>,
  ) {

    private val className = node.name
    private val source = sourceOf(node, origin)
    private val inlinedLines = kotlinDebugLines(node)
    private val writtenElsewhere = linesWrittenElsewhere(node)
    private val anonymous = node.innerClasses.any { inner -> inner.name == node.name && inner.innerName == null }
    private val arguments = MessageArguments(node, hierarchy)
    private val sites = mutableListOf<DescriptionSite>()
    private val unresolved = mutableListOf<String>()

    fun sites(): Pair<List<DescriptionSite>, List<String>> {
      describingClass()
      for (method in node.methods) {
        var line = 0
        for ((index, instruction) in method.instructions.withIndex()) {
          val targets = when (instruction) {
            is LineNumberNode -> {
              line = instruction.line
              emptyList()
            }
            is MethodInsnNode -> listOf(CallTarget(instruction.owner, instruction.name, instruction.desc, isCall = true))
            is InvokeDynamicInsnNode -> targetsIn(instruction.bsm) + instruction.bsmArgs.flatMap(::targetsIn)
            is LdcInsnNode -> targetsIn(instruction.cst)
            else -> emptyList()
          }
          for (target in targets.takeIf { line !in foreignLines }.orEmpty()) {
            when (val decision = decide(target, inlined = line in inlinedLines)) {
              Decision.Passes -> Unit
              is Decision.Undecidable -> unresolved += decision.reason
              is Decision.Refused -> sites += siteAt(line, decision.display)
              is Decision.Describes -> {
                val messages = if (target.isCall) {
                  arguments.messagesOf(method, index, Type.getArgumentCount(target.descriptor), decision, forwardsToItsParent(method, target))
                } else {
                  Messages.Some
                }
                when (messages) {
                  Messages.None -> Unit
                  Messages.Some -> sites += siteAt(line, decision.display)
                  is Messages.Undecidable ->
                    unresolved += "cannot read ${messages.type}, which $className builds an AssertionError from in ${method.name}"
                }
              }
            }
          }
        }
      }
      return sites to unresolved
    }

    private fun siteAt(line: Int, call: String): DescriptionSite {
      inlinedLines[line]?.let { callSite -> return DescriptionSite(source, callSite, call) }
      val elsewhere = writtenElsewhere[line] ?: return DescriptionSite(source, line, call)
      return DescriptionSite(elsewhere.first, elsewhere.second, call)
    }

    private fun forwardsToItsParent(method: MethodNode, target: CallTarget): Boolean =
        anonymous && method.name == INIT && target.name == INIT && target.owner == node.superName

    private fun describingClass() {
      val ancestry = hierarchy.ancestorsOf(className)
      if (ancestry.unresolved != null) {
        unresolved += "cannot read ${ancestry.unresolved}, which $className extends"
        return
      }
      if (DESCRIPTION in ancestry.types) {
        sites += DescriptionSite(source, firstLineOf(node.methods), "${display(className)} extends ${display(DESCRIPTION)}")
      }
      if (ERROR_MESSAGE_FACTORY in ancestry.types) {
        sites += DescriptionSite(source, firstLineOf(node.methods), "${display(className)} implements ${display(ERROR_MESSAGE_FACTORY)}")
      }
      if (CONDITION in ancestry.types) {
        node.methods
            .filter { method ->
              val signature = method.name + method.desc
              signature == "description()L$DESCRIPTION;" || signature == "toString()Ljava/lang/String;"
                  || method.name == "conditionDescriptionWithStatus" && method.access and Opcodes.ACC_BRIDGE == 0
            }
            .forEach { method ->
              sites += DescriptionSite(source, firstLineOf(listOf(method)), "${display(className)}.${method.name} overrides ${display(CONDITION)}")
            }
      }
    }

    private fun firstLineOf(methods: List<MethodNode>): Int = methods.asSequence()
        .flatMap { method -> method.instructions.asSequence() }
        .filterIsInstance<LineNumberNode>()
        .map { number -> inlinedLines[number.line] ?: number.line }
        .firstOrNull() ?: 0

    private fun decide(target: CallTarget, inlined: Boolean): Decision {
      val found = when (val resolution = hierarchy.resolve(target.owner, target.name, target.descriptor)) {
        is Resolution.Found -> resolution
        Resolution.Missing -> return Decision.Passes
        is Resolution.Unreadable ->
          return Decision.Undecidable("cannot read ${resolution.type}, which $className calls ${target.name} on")
      }
      val declaring = found.owner
      if (declaring in LEGACY_JUNIT || declaring.startsWith(LEGACY_JUNIT_FRAMEWORK)) {
        return Decision.Refused(if (target.name == INIT) "new ${display(declaring)}" else "${display(declaring)}.${target.name}")
      }
      if (target.name == INIT && ASSERTION_ERROR in hierarchy.ancestorsOf(declaring).types) {
        val parameters = Type.getArgumentTypes(target.descriptor)
        val enclosing = enclosingInstanceOf(declaring)
        val messages = parameters.indices.filter { index ->
          when {
            index == 0 && enclosing != null && parameters[index].internalNameOrNull() == enclosing -> false
            declaring.startsWith(OPENTEST4J) -> parameters[index].internalNameOrNull() == STRING
            else -> parameters[index].internalNameOrNull() != THROWABLE
          }
        }
        val causes = messages.filter { index -> parameters[index].internalNameOrNull() == OBJECT }.toSet()
        return if (messages.isEmpty()) Decision.Passes else Decision.Describes("new ${display(declaring)}", messages, KOTLIN_ASSERT_DEFAULT, causes)
      }
      if (target.name == INIT && declaring.startsWith(ASSERTJ) && DESCRIPTION in hierarchy.ancestorsOf(declaring).types) {
        val parameters = Type.getArgumentTypes(target.descriptor)
        val messages = parameters.indices.filter { index -> parameters[index].internalNameOrNull() in setOf(STRING, SUPPLIER) }
        return if (messages.isEmpty()) Decision.Passes else Decision.Describes("new ${display(declaring)}", messages)
      }
      val prose = when {
        declaring.startsWith(ASSERTJ) -> ASSERTJ_PROSE[target.name] ?: return Decision.Passes
        declaring in JUNIT_ASSERTIONS || isJUnitFacade(declaring) -> if (inlined) JUNIT_PROSE - LIBRARY_REASON else JUNIT_PROSE
        else -> return Decision.Passes
      }
      val method = if (target.name.endsWith(DEFAULTS_SUFFIX) && isJUnitFacade(declaring)) {
        hierarchy.defaultedBase(declaring, target.name, target.descriptor)
      } else {
        found.method
      }
      val names = method?.let(::parameterNamesOf)
          ?: return Decision.Undecidable("cannot read the parameter names of $declaring.${target.name}${target.descriptor}, which $className calls")
      val messages = names.indices.filter { index -> names[index] in prose }
      if (messages.isEmpty()) {
        return Decision.Passes
      }
      val name = target.name.removeSuffix(DEFAULTS_SUFFIX)
      return Decision.Describes(if (name == INIT) "new ${display(declaring)}" else "${display(declaring)}.$name", messages)
    }

    private fun enclosingInstanceOf(type: String): String? {
      val model = hierarchy.modelOf(type) ?: return null
      val inner = model.innerClasses.firstOrNull { entry -> entry.name == type } ?: return null
      if (inner.outerName != null) {
        return inner.outerName.takeIf { inner.access and Opcodes.ACC_STATIC == 0 }
      }
      val outer = model.outerClass ?: return null
      val method = model.outerMethod ?: return outer
      val enclosingMethod = hierarchy.modelOf(outer)?.methods?.firstOrNull { candidate ->
        candidate.name == method && candidate.desc == model.outerMethodDesc
      } ?: return null
      return outer.takeIf { enclosingMethod.access and Opcodes.ACC_STATIC == 0 }
    }

    private fun isJUnitFacade(owner: String): Boolean = owner.startsWith(JUNIT) && owner.substringAfterLast('/').endsWith("Kt")

    private fun parameterNamesOf(method: MethodNode): List<String>? {
      val count = Type.getArgumentCount(method.desc)
      if (count == 0) {
        return emptyList()
      }
      val names = method.parameters?.map { parameter -> parameter.name } ?: return null
      return if (names.size == count && names.all { name -> name != null }) names.filterNotNull() else null
    }
  }

  private fun declaresTests(node: ClassNode, hierarchy: ClassHierarchy): Boolean = node.methods.any { method ->
    (method.visibleAnnotations.orEmpty() + method.invisibleAnnotations.orEmpty()).any { annotation ->
      marksATest(Type.getType(annotation.desc).internalName, hierarchy, mutableSetOf())
    }
  }

  private fun marksATest(annotation: String, hierarchy: ClassHierarchy, seen: MutableSet<String>): Boolean =
      annotation in TEST_ANNOTATIONS || seen.add(annotation) && hierarchy.modelOf(annotation)?.visibleAnnotations.orEmpty()
          .any { meta -> marksATest(Type.getType(meta.desc).internalName, hierarchy, seen) }

  private fun Type.internalNameOrNull(): String? = if (sort == Type.OBJECT) internalName else null

  private fun display(internalName: String): String = internalName.replace('/', '.')

  private fun sourceOf(node: ClassNode, origin: String): String {
    val directory = node.name.substringBeforeLast('/', "")
    val file = node.sourceFile ?: "${node.name.substringAfterLast('/')}.class"
    val path = if (directory.isEmpty()) file else "$directory/$file"
    return if ('!' in origin) "${origin.substringBefore('!')}!$path" else path
  }

  private data class MappedLine(val input: Int, val file: Int)

  private fun stratumOf(node: ClassNode, name: String): String =
      node.sourceDebug.orEmpty().substringAfter("*S $name\n", "").substringBefore("*E").substringBefore("*S ")

  private fun mappedLines(stratum: String): Map<Int, MappedLine> {
    val lines = HashMap<Int, MappedLine>()
    var file = 0
    for (entry in stratum.substringAfter("*L\n", "").lines()) {
      val match = SMAP_LINE.matchEntire(entry.trim()) ?: continue
      val inputStart = match.groupValues[1].toInt()
      file = match.groupValues[2].ifEmpty { file.toString() }.toInt()
      val repeat = match.groupValues[3].ifEmpty { "1" }.toInt()
      val outputStart = match.groupValues[4].toInt()
      val increment = match.groupValues[5].ifEmpty { "1" }.toInt()
      for (step in 0 until repeat) {
        for (offset in 0 until increment) {
          lines[outputStart + step * increment + offset] = MappedLine(inputStart + step, file)
        }
      }
    }
    return lines
  }

  private fun kotlinDebugLines(node: ClassNode): Map<Int, Int> =
      mappedLines(stratumOf(node, "KotlinDebug")).mapValues { (_, mapped) -> mapped.input }

  private data class SmapFile(val name: String, val owner: String)

  private fun kotlinFiles(stratum: String): Map<Int, SmapFile> {
    val declared = stratum.substringAfter("*F\n", "").substringBefore("*L").lines()
    return declared.indices.mapNotNull { index ->
      SMAP_FILE.matchEntire(declared[index].trim())?.let { match ->
        match.groupValues[1].toInt() to SmapFile(match.groupValues[2], declared.getOrElse(index + 1) { "" }.trim())
      }
    }.toMap()
  }

  private fun linesInlinedFrom(node: ClassNode, otherClasses: Collection<File>): Set<Int> {
    val stratum = stratumOf(node, "Kotlin")
    val files = kotlinFiles(stratum)
    return mappedLines(stratum)
        .filterValues { mapped ->
          val owner = files[mapped.file]?.owner ?: return@filterValues false
          mapped.file != OWN_FILE && otherClasses.any { directory -> directory.resolve("$owner.class").isFile }
        }
        .keys
  }

  private fun linesWrittenElsewhere(node: ClassNode): Map<Int, Pair<String, Int>> {
    val stratum = stratumOf(node, "Kotlin")
    val files = kotlinFiles(stratum)
    return mappedLines(stratum)
        .filterValues { mapped -> mapped.file != OWN_FILE && mapped.file in files }
        .mapValues { (_, mapped) ->
          val file = files.getValue(mapped.file)
          val directory = file.owner.substringBeforeLast('/', "")
          (if (directory.isEmpty()) file.name else "$directory/${file.name}") to mapped.input
        }
  }

  private val SMAP_LINE = Regex("""(\d+)(?:#(\d+))?(?:,(\d+))?:(\d+)(?:,(\d+))?""")
  private const val OWN_FILE = 1
  private val SMAP_FILE = Regex("""\+ (\d+) (.+)""")

  private fun targetsIn(constant: Any?): List<CallTarget> = when (constant) {
    is Handle -> if (constant.tag in FIELD_ACCESS) emptyList() else listOf(CallTarget(constant.owner, constant.name, constant.desc, isCall = false))
    is ConstantDynamic -> targetsIn(constant.bootstrapMethod) +
        (0 until constant.bootstrapMethodArgumentCount).flatMap { index -> targetsIn(constant.getBootstrapMethodArgument(index)) }
    else -> emptyList()
  }
}

private sealed interface Verified {
  class Frames(val frames: Array<Frame<BasicValue>?>) : Verified
  data class Unreadable(val type: String) : Verified
  data object Failed : Verified
}

private class MessageArguments(private val node: ClassNode, private val hierarchy: ClassHierarchy) {

  private val sources = HashMap<MethodNode, Array<Frame<SourceValue>?>?>()
  private val types = HashMap<MethodNode, Verified>()

  fun messagesOf(method: MethodNode, instruction: Int, argumentCount: Int, decision: Decision.Describes, forwarded: Boolean): Messages {
    val analysed = sources.getOrPut(method) { analyse(method, SourceInterpreter()) } ?: return Messages.Some
    val frame = analysed[instruction] ?: return Messages.Some
    val firstArgument = frame.stackSize - argumentCount
    val found = decision.messages.map { position ->
      when {
        isConstantNull(frame.getStack(firstArgument + position), method, analysed, mutableSetOf(), decision.defaults) -> Messages.None
        forwarded && isParameter(frame.getStack(firstArgument + position), method) -> Messages.None
        position in decision.causes -> causeAt(method, instruction, firstArgument + position)
        else -> Messages.Some
      }
    }
    return found.firstOrNull { messages -> messages == Messages.Some }
        ?: found.firstOrNull { messages -> messages is Messages.Undecidable }
        ?: Messages.None
  }

  private fun isParameter(value: SourceValue, method: MethodNode): Boolean {
    val slots = Type.getArgumentTypes(method.desc).sumOf { type -> type.size }
    return value.insns.isNotEmpty() && value.insns.all { source ->
      source.opcode == Opcodes.ALOAD && (source as VarInsnNode).`var` in 1..slots
    }
  }

  private fun causeAt(method: MethodNode, instruction: Int, stackIndex: Int): Messages {
    val analysed = types.getOrPut(method) { verify(method) }
    val frames = when (analysed) {
      is Verified.Frames -> analysed.frames
      is Verified.Unreadable -> return Messages.Undecidable(analysed.type)
      Verified.Failed -> return Messages.Some
    }
    val type = frames[instruction]?.getStack(stackIndex)?.type ?: return Messages.Some
    if (type.sort != Type.OBJECT) {
      return Messages.Some
    }
    val ancestry = hierarchy.ancestorsOf(type.internalName)
    return when {
      "java/lang/Throwable" in ancestry.types -> Messages.None
      ancestry.unresolved != null -> Messages.Undecidable(ancestry.unresolved)
      else -> Messages.Some
    }
  }

  private fun verify(method: MethodNode): Verified = try {
    Verified.Frames(Analyzer(HierarchyVerifier(hierarchy, node)).analyze(node.name, method))
  } catch (failure: AnalyzerException) {
    generateSequence<Throwable>(failure) { cause -> cause.cause }
        .filterIsInstance<UnreadableType>()
        .firstOrNull()
        ?.let { unreadable -> Verified.Unreadable(unreadable.type) }
        ?: Verified.Failed
  }

  private fun <V : Value> analyse(method: MethodNode, interpreter: Interpreter<V>): Array<Frame<V>?>? = try {
    Analyzer(interpreter).analyze(node.name, method)
  } catch (failure: AnalyzerException) {
    null
  }

  private fun isConstantNull(
      value: SourceValue,
      method: MethodNode,
      analysed: Array<Frame<SourceValue>?>,
      seen: MutableSet<AbstractInsnNode>,
      defaults: Set<String>,
  ): Boolean = value.insns.isNotEmpty() && value.insns.all { source ->
    if (!seen.add(source)) {
      return@all true
    }
    val frame = checkNotNull(analysed[method.instructions.indexOf(source)])
    when (source.opcode) {
      Opcodes.ACONST_NULL -> true
      Opcodes.LDC -> (source as LdcInsnNode).cst in defaults
      Opcodes.ALOAD -> isConstantNull(frame.getLocal((source as VarInsnNode).`var`), method, analysed, seen, defaults)
      Opcodes.ASTORE, Opcodes.CHECKCAST, Opcodes.DUP -> isConstantNull(frame.getStack(frame.stackSize - 1), method, analysed, seen, defaults)
      else -> false
    }
  }
}

private class HierarchyVerifier(private val hierarchy: ClassHierarchy, node: ClassNode) : SimpleVerifier(
    Opcodes.ASM9,
    Type.getObjectType(node.name),
    node.superName?.let(Type::getObjectType),
    node.interfaces.map(Type::getObjectType),
    node.access and Opcodes.ACC_INTERFACE != 0,
) {

  override fun isSubTypeOf(value: BasicValue, expected: BasicValue): Boolean {
    val type = value.type
    return when (expected.type.sort) {
      Type.ARRAY, Type.OBJECT -> type == BasicInterpreter.NULL_TYPE
          || type.sort >= Type.ARRAY && (isAssignableFrom(expected.type, type) || isInterface(expected.type))
      else -> type == expected.type
    }
  }

  override fun isInterface(type: Type): Boolean = type.sort == Type.OBJECT && modelOf(type).access and Opcodes.ACC_INTERFACE != 0

  override fun getSuperClass(type: Type): Type? =
      if (type.sort == Type.ARRAY) Type.getObjectType("java/lang/Object") else modelOf(type).superName?.let(Type::getObjectType)

  override fun isAssignableFrom(type1: Type, type2: Type): Boolean = when {
    type1 == type2 || type1.sort == Type.OBJECT && type1.internalName == "java/lang/Object" -> true
    type2.sort == Type.ARRAY -> if (type1.sort == Type.ARRAY) {
      val component1 = Type.getType(type1.descriptor.substring(1))
      val component2 = Type.getType(type2.descriptor.substring(1))
      if (component1.sort >= Type.ARRAY && component2.sort >= Type.ARRAY) isAssignableFrom(component1, component2) else component1 == component2
    } else {
      type1.internalName == "java/lang/Cloneable" || type1.internalName == "java/io/Serializable"
    }
    type1.sort == Type.ARRAY -> false
    else -> {
      val ancestry = hierarchy.ancestorsOf(type2.internalName)
      ancestry.unresolved?.let { unresolved -> throw UnreadableType(unresolved) }
      type1.internalName in ancestry.types
    }
  }

  private fun modelOf(type: Type): ClassNode = hierarchy.modelOf(type.internalName) ?: throw UnreadableType(type.internalName)
}
