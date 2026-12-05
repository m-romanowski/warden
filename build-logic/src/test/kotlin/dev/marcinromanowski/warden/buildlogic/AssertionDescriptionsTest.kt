package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import org.junit.jupiter.params.provider.ValueSource
import org.objectweb.asm.Opcodes
import java.io.File
import java.io.StringWriter
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeBuilder
import java.lang.classfile.attribute.MethodParameterInfo
import java.lang.classfile.attribute.MethodParametersAttribute
import java.lang.classfile.attribute.SourceDebugExtensionAttribute
import java.lang.classfile.attribute.SourceFileAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicCallSiteDesc
import java.lang.constant.DynamicConstantDesc
import java.lang.constant.MethodHandleDesc
import java.lang.constant.MethodTypeDesc
import java.util.Optional
import javax.tools.ToolProvider

class AssertionDescriptionsTest {

  @TempDir
  lateinit var tree: File

  private val testClasspath = System.getProperty("java.class.path")
      .split(File.pathSeparator)
      .map(::File)

  private val classes: File
    get() = tree.resolve("classes")

  private fun compile(vararg sources: Pair<String, String>) {
    val files = sources.map { (path, text) ->
      tree.resolve("src/$path")
          .apply { parentFile.mkdirs() }
          .apply { writeText(text) }
    }
    val javac = ToolProvider.getSystemJavaCompiler()
    val diagnostics = StringWriter()
    javac.getStandardFileManager(null, null, Charsets.UTF_8).use { manager ->
      val compiled = javac.getTask(
          diagnostics,
          manager,
          null,
          listOf("-d", classes.path, "-classpath", System.getProperty("java.class.path"), "-proc:none", "-nowarn"),
          null,
          manager.getJavaFileObjectsFromFiles(files),
      ).call()
      if (!compiled) {
        throw IllegalStateException(diagnostics.toString())
      }
    }
  }

  private fun probe(body: String) =
      "fx/Probe.java" to "package fx;\n\nimport static org.assertj.core.api.Assertions.assertThat;\n" +
          "import org.assertj.core.api.*;\nimport org.junit.jupiter.api.Assertions;\n\n" +
          "class Probe {\n  void probe() {\n$body\n  }\n}\n"

  private fun scan(): DescriptionScan = AssertionDescriptions.scan(listOf(classes), testClasspath)

  private fun callsIn(): List<Pair<Int, String>> = scan().sites.map { site -> site.line to site.call.substringAfterLast('.') }

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      textBlock = """
        'assertThat(1).as("d").isEqualTo(1);'                                                       | as
        'assertThat(1).describedAs("d").isEqualTo(1);'                                              | describedAs
        'assertThat(1).withFailMessage("d").isEqualTo(1);'                                          | withFailMessage
        'assertThat(1).overridingErrorMessage("d").isEqualTo(1);'                                   | overridingErrorMessage
        'assertThat(1).<Object>as("d").isEqualTo(1);'                                               | as
        'assertThat(1).as(() -> "d").isEqualTo(1);'                                                 | as
        'assertThat(1).withFailMessage(() -> "d").isEqualTo(1);'                                    | withFailMessage
        'assertThat(1).matches(v -> v == 1, "d");'                                                  | matches
        'assertThat(java.util.List.of(1)).allMatch(v -> v == 1, "d");'                              | allMatch
        'assertThat(1).is(new Condition<>(v -> v == 1, "d"));'                                      | Condition
        'assertThat(1).is(org.assertj.core.condition.VerboseCondition.verboseCondition(v -> v == 1, "d", v -> "e"));' | verboseCondition
        'Assertions.assertEquals(1, 1, "d");'                                                       | assertEquals
        'Assertions.assertTrue(true, () -> "d");'                                                   | assertTrue
        'Assertions.assertAll("d", () -> {});'                                                      | assertAll
        'Assertions.fail("d", new RuntimeException());'                                             | fail""",
  )
  fun `refuses each call that describes an assertion, on the line it is on`(statement: String, call: String) {
    compile(probe("    $statement"))

    assertThat(callsIn()).containsExactly(9 to call)
  }

  @Test
  fun `refuses a description spelled with a unicode escape`() {
    compile(probe("    assertThat(1).\\u0061s(\"d\").isEqualTo(1);"))

    assertThat(tree.resolve("src/fx/Probe.java").readText()).contains("\\u0061s(")
    assertThat(callsIn()).containsExactly(9 to "as")
  }

  @Test
  fun `refuses a method reference to a description`() {
    compile(
        probe(
            "    java.util.function.Function<org.assertj.core.description.Description, Object> describe = assertThat(1)::as;",
        ),
    )

    assertThat(callsIn()).containsExactly(9 to "as")
  }

  private fun handlesLoading(load: (CodeBuilder) -> Unit) {
    val bytes = ClassFile.of().build(ClassDesc.of("fx.Handles")) { type ->
      type.with(SourceFileAttribute.of("Handles.java"))
      type.withMethodBody("load", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_STATIC) { code ->
        load(code)
        code.return_()
      }
    }
    classes.resolve("fx/Handles.class")
        .apply { parentFile.mkdirs() }
        .writeBytes(bytes)
  }

  private fun handle(kind: DirectMethodHandleDesc.Kind, owner: String, name: String, descriptor: String) =
      MethodHandleDesc.ofMethod(kind, ClassDesc.of(owner), name, MethodTypeDesc.ofDescriptor(descriptor))

  private fun invoking(target: DirectMethodHandleDesc) =
      DynamicConstantDesc.ofNamed<Any>(ConstantDescs.BSM_INVOKE, "_", ConstantDescs.CD_Object, target)

  @Test
  fun `refuses a description loaded as a method handle or a dynamic constant, which no compiler emits`() {
    val describe = handle(
        DirectMethodHandleDesc.Kind.VIRTUAL,
        "org.assertj.core.api.AbstractIntegerAssert",
        "as",
        "(Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/Object;",
    )
    val message = handle(DirectMethodHandleDesc.Kind.STATIC, "org.junit.jupiter.api.Assertions", "assertTrue", "(ZLjava/lang/String;)V")
    val failMessage = handle(
        DirectMethodHandleDesc.Kind.VIRTUAL,
        "org.assertj.core.api.AbstractIntegerAssert",
        "withFailMessage",
        "(Ljava/lang/String;[Ljava/lang/Object;)Lorg/assertj/core/api/AbstractAssert;",
    )
    val condition = handle(
        DirectMethodHandleDesc.Kind.STATIC,
        "org.assertj.core.condition.VerboseCondition",
        "verboseCondition",
        "(Ljava/util/function/Predicate;Ljava/lang/String;Ljava/util/function/Function;)Lorg/assertj/core/condition/VerboseCondition;",
    )
    val harmless = handle(DirectMethodHandleDesc.Kind.STATIC, "java.lang.String", "valueOf", "(Ljava/lang/Object;)Ljava/lang/String;")
    handlesLoading { code ->
      code.lineNumber(3)
      code.loadConstant(describe)
      code.pop()
      code.lineNumber(4)
      code.loadConstant(invoking(message))
      code.pop()
      code.lineNumber(5)
      code.invokedynamic(
          DynamicCallSiteDesc.of(
              ConstantDescs.ofCallsiteBootstrap(ClassDesc.of("java.lang.invoke.LambdaMetafactory"), "metafactory", ConstantDescs.CD_CallSite),
              "go",
              MethodTypeDesc.of(ConstantDescs.CD_void),
              invoking(failMessage),
          ),
      )
      code.lineNumber(6)
      code.loadConstant(DynamicConstantDesc.ofNamed<Any>(condition, "_", ConstantDescs.CD_Object))
      code.pop()
      code.lineNumber(7)
      code.invokedynamic(
          DynamicCallSiteDesc.of(
              handle(DirectMethodHandleDesc.Kind.STATIC, "org.junit.jupiter.api.Assertions", "fail", "(Ljava/lang/String;)Ljava/lang/Object;"),
              "go",
              MethodTypeDesc.of(ConstantDescs.CD_void),
          ),
      )
      code.lineNumber(8)
      code.loadConstant(harmless)
      code.pop()
      code.loadConstant(invoking(harmless))
      code.pop()
    }

    assertThat(scan()).isEqualTo(
        DescriptionScan(
            listOf(
                DescriptionSite("fx/Handles.java", 3, "org.assertj.core.api.AbstractObjectAssert.as"),
                DescriptionSite("fx/Handles.java", 4, "org.junit.jupiter.api.Assertions.assertTrue"),
                DescriptionSite("fx/Handles.java", 5, "org.assertj.core.api.AbstractAssert.withFailMessage"),
                DescriptionSite("fx/Handles.java", 6, "org.assertj.core.condition.VerboseCondition.verboseCondition"),
                DescriptionSite("fx/Handles.java", 7, "org.junit.jupiter.api.Assertions.fail"),
            ),
            emptyList(),
            emptyList(),
            listOf("${classes.invariantSeparatorsPath}/fx/Handles.class"),
        ),
    )
  }

  @Test
  fun `passes a message whose only source is a constant null, and refuses one that is null on one branch only`() {
    compile(
        probe(
            listOf(
                "    Assertions.assertEquals(1, 1, (String) null);",
                "    String message = null;",
                "    Assertions.assertEquals(1, 1, message);",
                "    String either = System.nanoTime() > 0 ? null : \"m\";",
                "    Assertions.assertEquals(1, 1, either);",
                "    assertThat(1).as((String) null).isEqualTo(1);",
                "    Assertions.assertEquals(1, 1, () -> null);",
                "    String first;",
                "    String second;",
                "    first = second = null;",
                "    Assertions.assertEquals(1, 1, second);",
            ).joinToString("\n"),
        ),
    )

    assertThat(callsIn()).containsExactly(13 to "assertEquals", 15 to "assertEquals")
  }

  private data class FacadeMethod(val name: String, val descriptor: String, val parameterNames: List<String>?)

  private data class FacadeCall(val line: Int, val name: String, val descriptor: String, val message: String?)

  private fun facadeCalled(methods: List<FacadeMethod>, calls: List<FacadeCall>): List<File> {
    val facade = ClassDesc.of("org.junit.jupiter.api.FakeKt")
    val facadeBytes = ClassFile.of().build(facade) { type ->
      methods.forEach { method ->
        val methodType = MethodTypeDesc.ofDescriptor(method.descriptor)
        type.withMethod(method.name, methodType, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { builder ->
          method.parameterNames?.let { names ->
            builder.with(MethodParametersAttribute.of(names.map { name -> MethodParameterInfo.ofParameter(Optional.of(name), 0) }))
          }
          builder.withCode { code ->
            if (methodType.returnType() == ConstantDescs.CD_void) code.return_() else code.aconst_null().areturn()
          }
        }
      }
    }
    tree.resolve("facade/org/junit/jupiter/api/FakeKt.class")
        .apply { parentFile.mkdirs() }
        .writeBytes(facadeBytes)
    val callerBytes = ClassFile.of().build(ClassDesc.of("fx.Caller")) { type ->
      type.with(SourceFileAttribute.of("Caller.java"))
      type.withMethodBody("call", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_STATIC) { code ->
        calls.forEach { call ->
          val methodType = MethodTypeDesc.ofDescriptor(call.descriptor)
          code.lineNumber(call.line)
          methodType.parameterList().forEachIndexed { index, parameter ->
            when {
              parameter == ConstantDescs.CD_int -> code.iconst_0()
              index == 0 && call.message != null -> code.ldc(code.constantPool().stringEntry(call.message))
              else -> code.aconst_null()
            }
          }
          code.invokestatic(facade, call.name, methodType)
          if (methodType.returnType() != ConstantDescs.CD_void) {
            code.pop()
          }
        }
        code.return_()
      }
    }
    classes.resolve("fx/Caller.class")
        .apply { parentFile.mkdirs() }
        .writeBytes(callerBytes)
    return testClasspath + tree.resolve("facade")
  }

  @Test
  fun `refuses a JUnit facade method by the parameter names it was compiled with, and passes a constant null there`() {
    val classpath = facadeCalled(
        listOf(
            FacadeMethod("check", "(Ljava/lang/String;)V", listOf("message")),
            FacadeMethod("other", "(Ljava/lang/String;)V", listOf("actual")),
            FacadeMethod("fail", "(Ljava/lang/String;Ljava/lang/Throwable;)Ljava/lang/Void;", listOf("message", "throwable")),
            FacadeMethod("fail\$default", "(Ljava/lang/String;Ljava/lang/Throwable;ILjava/lang/Object;)Ljava/lang/Void;", null),
            FacadeMethod("both", "(Ljava/lang/String;Ljava/lang/String;)V", listOf("message", "heading")),
        ),
        listOf(
            FacadeCall(3, "check", "(Ljava/lang/String;)V", "m"),
            FacadeCall(4, "check", "(Ljava/lang/String;)V", null),
            FacadeCall(5, "other", "(Ljava/lang/String;)V", "m"),
            FacadeCall(6, "fail\$default", "(Ljava/lang/String;Ljava/lang/Throwable;ILjava/lang/Object;)Ljava/lang/Void;", "m"),
            FacadeCall(7, "fail\$default", "(Ljava/lang/String;Ljava/lang/Throwable;ILjava/lang/Object;)Ljava/lang/Void;", null),
            FacadeCall(8, "both", "(Ljava/lang/String;Ljava/lang/String;)V", "m"),
        ),
    )

    assertThat(AssertionDescriptions.scan(listOf(classes), classpath)).isEqualTo(
        DescriptionScan(
            listOf(
                DescriptionSite("fx/Caller.java", 3, "org.junit.jupiter.api.FakeKt.check"),
                DescriptionSite("fx/Caller.java", 6, "org.junit.jupiter.api.FakeKt.fail"),
                DescriptionSite("fx/Caller.java", 8, "org.junit.jupiter.api.FakeKt.both"),
            ),
            emptyList(),
            emptyList(),
            listOf("${classes.invariantSeparatorsPath}/fx/Caller.class"),
        ),
    )
  }

  @Test
  fun `maps a defaulted call to the overload whose parameters it begins with`() {
    val classpath = facadeCalled(
        listOf(
            FacadeMethod("check", "(Ljava/lang/String;)V", listOf("message")),
            FacadeMethod("check", "(Ljava/lang/String;Ljava/lang/Object;)V", listOf("actual", "other")),
            FacadeMethod("probe", "(Ljava/lang/String;Ljava/lang/Object;)V", listOf("message", "actual")),
            FacadeMethod("probe", "(Ljava/lang/Object;Ljava/lang/String;)V", listOf("actual", "expected")),
            FacadeMethod("check\$default", "(Ljava/lang/String;Ljava/lang/Object;ILjava/lang/Object;)V", null),
            FacadeMethod("probe\$default", "(Ljava/lang/Object;Ljava/lang/String;ILjava/lang/Object;)V", null),
            FacadeMethod("probe\$default", "(Ljava/lang/String;Ljava/lang/Object;ILjava/lang/Object;)V", null),
        ),
        listOf(
            FacadeCall(3, "check\$default", "(Ljava/lang/String;Ljava/lang/Object;ILjava/lang/Object;)V", "m"),
            FacadeCall(4, "probe\$default", "(Ljava/lang/Object;Ljava/lang/String;ILjava/lang/Object;)V", "m"),
            FacadeCall(5, "probe\$default", "(Ljava/lang/String;Ljava/lang/Object;ILjava/lang/Object;)V", "m"),
        ),
    )

    assertThat(AssertionDescriptions.scan(listOf(classes), classpath)).isEqualTo(
        DescriptionScan(
            listOf(DescriptionSite("fx/Caller.java", 5, "org.junit.jupiter.api.FakeKt.probe")),
            emptyList(),
            emptyList(),
            listOf("${classes.invariantSeparatorsPath}/fx/Caller.class"),
        ),
    )
  }

  @Test
  fun `names an inlined call at the line its KotlinDebug stratum maps it to, a repeated range included`() {
    val bytes = ClassFile.of().build(ClassDesc.of("fx.Inlined")) { type ->
      type.with(SourceFileAttribute.of("Inlined.kt"))
      type.with(
          SourceDebugExtensionAttribute.of(
              ("SMAP\nInlined.kt\nKotlin\n*S Kotlin\n*F\n+ 1 Inlined.kt\nfx/Inlined\n*L\n1#1,9:1\n" +
                  "*S KotlinDebug\n*F\n+ 1 Inlined.kt\nfx/Inlined\n*L\n4#1,2:20,3\n*E\n").toByteArray(),
          ),
      )
      type.withMethodBody("call", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_STATIC) { code ->
        listOf(3, 21, 24).forEach { line ->
          code.lineNumber(line)
          code.iconst_1()
          code.ldc(code.constantPool().stringEntry("m"))
          code.invokestatic(ClassDesc.of("org.junit.jupiter.api.Assertions"), "assertTrue", MethodTypeDesc.ofDescriptor("(ZLjava/lang/String;)V"))
        }
        code.return_()
      }
    }
    classes.resolve("fx/Inlined.class")
        .apply { parentFile.mkdirs() }
        .writeBytes(bytes)

    assertThat(scan().sites.map { site -> site.line }).containsExactly(3, 4, 5)
  }

  private fun inlinedFrom(owner: String, ownOwner: String = "fx/InlineTest") {
    val bytes = ClassFile.of().build(ClassDesc.of("fx.InlineTest")) { type ->
      type.with(SourceFileAttribute.of("InlineTest.kt"))
      type.with(
          SourceDebugExtensionAttribute.of(
              ("SMAP\nInlineTest.kt\nKotlin\n*S Kotlin\n*F\n+ 1 InlineTest.kt\n$ownOwner\n+ 2 Inlined.kt\n$owner\n" +
                  "*L\n1#1,10:1\n3#2:20\n*E\n*S KotlinDebug\n*F\n+ 1 InlineTest.kt\nfx/InlineTest\n*L\n6#1:20\n*E\n").toByteArray(),
          ),
      )
      type.withMethodBody("call", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_STATIC) { code ->
        listOf(4, 20).forEach { line ->
          code.lineNumber(line)
          code.new_(ClassDesc.of("java.lang.AssertionError")).dup().ldc(code.constantPool().stringEntry("m"))
          code.invokespecial(ClassDesc.of("java.lang.AssertionError"), ConstantDescs.INIT_NAME, MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)V"))
          code.pop()
        }
        code.return_()
      }
    }
    classes.resolve("fx/InlineTest.class")
        .apply { parentFile.mkdirs() }
        .writeBytes(bytes)
  }

  private fun otherClassesHolding(vararg owners: String): File = tree.resolve("other-classes").apply {
    owners.forEach { owner -> resolve("$owner.class").apply { parentFile.mkdirs() }.writeBytes(byteArrayOf()) }
  }

  @Test
  fun `passes a line Kotlin inlined from a class another source set compiled, whatever folder its file sits in`() {
    inlinedFrom("fx/flat/FlatKt")

    val fromMain = AssertionDescriptions.scan(listOf(classes), testClasspath, listOf(otherClassesHolding("fx/flat/FlatKt"))).sites
    val fromElsewhere = AssertionDescriptions.scan(listOf(classes), testClasspath, listOf(tree.resolve("nothing"))).sites

    assertThat(fromMain.map { site -> site.line }).containsExactly(4)
    assertThat(fromElsewhere.map { site -> site.line }).containsExactly(4, 6)
  }

  @Test
  fun `refuses every line of the class's own file entry, even where another source set compiled a class of that name`() {
    inlinedFrom("kotlin/collections/CollectionsKt", ownOwner = "fx/Support")

    val sites = AssertionDescriptions.scan(listOf(classes), testClasspath, listOf(otherClassesHolding("fx/Support", "fx/InlineTest"))).sites

    assertThat(sites.map { site -> site.line }).containsExactly(4, 6)
  }

  @Test
  fun `names a call in a class Kotlin regenerated from an inline function at the file and line the lambda was written on`() {
    val bytes = ClassFile.of().build(ClassDesc.of("fx.UtilKt\$helper\$\$inlined\$later\$1")) { type ->
      type.with(SourceFileAttribute.of("Later.kt"))
      type.with(
          SourceDebugExtensionAttribute.of(
              ("SMAP\nLater.kt\nKotlin\n*S Kotlin\n*F\n+ 1 Later.kt\nfx/LaterKt\$later\$1\n+ 2 Util.kt\nfx/UtilKt\n*L\n1#1,8:1\n8#2,2:9\n*E\n").toByteArray(),
          ),
      )
      type.withMethodBody("run", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { code ->
        code.lineNumber(9)
        code.iconst_1()
        code.ldc(code.constantPool().stringEntry("m"))
        code.invokestatic(ClassDesc.of("org.junit.jupiter.api.Assertions"), "assertTrue", MethodTypeDesc.ofDescriptor("(ZLjava/lang/String;)V"))
        code.return_()
      }
    }
    classes.resolve("fx/UtilKt\$helper\$\$inlined\$later\$1.class")
        .apply { parentFile.mkdirs() }
        .writeBytes(bytes)

    assertThat(scan().sites).containsExactly(DescriptionSite("fx/Util.kt", 8, "org.junit.jupiter.api.Assertions.assertTrue"))
  }

  @Test
  fun `names an inlined call into JUnit 4 at the line its KotlinDebug stratum maps it to`() {
    val bytes = ClassFile.of().build(ClassDesc.of("fx.Legacy")) { type ->
      type.with(SourceFileAttribute.of("Legacy.kt"))
      type.with(
          SourceDebugExtensionAttribute.of(
              ("SMAP\nLegacy.kt\nKotlin\n*S Kotlin\n*F\n+ 1 Legacy.kt\nfx/Legacy\n+ 2 Asserts.kt\nfx/AssertsKt\n*L\n1#1,10:1\n3#2:20\n*E\n" +
                  "*S KotlinDebug\n*F\n+ 1 Legacy.kt\nfx/Legacy\n*L\n6#1:20\n*E\n").toByteArray(),
          ),
      )
      type.withMethodBody("call", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_STATIC) { code ->
        code.lineNumber(20)
        code.lconst_0().lconst_0()
        code.invokestatic(ClassDesc.of("org.junit.Assert"), "assertEquals", MethodTypeDesc.ofDescriptor("(JJ)V"))
        code.return_()
      }
    }
    classes.resolve("fx/Legacy.class")
        .apply { parentFile.mkdirs() }
        .writeBytes(bytes)

    assertThat(AssertionDescriptions.scan(listOf(classes), legacyJUnitLibraries()).sites)
        .containsExactly(DescriptionSite("fx/Legacy.kt", 6, "org.junit.Assert.assertEquals"))
  }

  @Test
  fun `reads only the classes that declare a JUnit test, through any chain of meta-annotations, when asked to`() {
    compile(
        "fx/Marked.java" to "package fx;\n\n@org.junit.platform.commons.annotation.Testable\n" +
            "@java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)\n@interface Marked {\n}\n",
        "fx/Suite.java" to "package fx;\n\nclass Suite {\n  @org.junit.jupiter.api.Test\n  void holds() {\n    throw new AssertionError(\"d\");\n  }\n}\n",
        "fx/MarkedSuite.java" to "package fx;\n\nclass MarkedSuite {\n  @Marked\n  void holds() {\n    throw new AssertionError(\"d\");\n  }\n}\n",
        "fx/Production.java" to "package fx;\n\nclass Production {\n  void unreachable() {\n    throw new AssertionError(\"d\");\n  }\n}\n",
        "fx/Composed.java" to "package fx;\n\n@org.junit.jupiter.api.Test\n" +
            "@java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)\n@interface Composed {\n}\n",
        "fx/ComposedSuite.java" to "package fx;\n\nclass ComposedSuite {\n  @Composed\n  void holds() {\n    throw new AssertionError(\"d\");\n  }\n}\n",
        "fx/Deep.java" to "package fx;\n\n@Composed\n" +
            "@java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)\n@interface Deep {\n}\n",
        "fx/DeepSuite.java" to "package fx;\n\nclass DeepSuite {\n  @Deep\n  void holds() {\n    throw new AssertionError(\"d\");\n  }\n}\n",
        "fx/Repeated.java" to "package fx;\n\nclass Repeated {\n  @org.junit.jupiter.api.RepeatedTest(2)\n  void holds() {\n    throw new AssertionError(\"d\");\n  }\n}\n",
        "fx/Parameterized.java" to "package fx;\n\nclass Parameterized {\n  @org.junit.jupiter.params.ParameterizedTest\n" +
            "  @org.junit.jupiter.params.provider.ValueSource(ints = 1)\n  void holds(int value) {\n    throw new AssertionError(\"d\");\n  }\n}\n",
    )

    val sites = AssertionDescriptions.scan(listOf(classes), testClasspath, onlyClassesDeclaringTests = true).sites

    assertThat(sites.map { site -> site.source })
        .containsExactly("fx/ComposedSuite.java", "fx/DeepSuite.java", "fx/MarkedSuite.java", "fx/Parameterized.java", "fx/Repeated.java", "fx/Suite.java")
  }

  @Test
  fun `names a JUnit facade method compiled without parameter names, or with fewer than it takes, instead of deciding it`() {
    val classpath = facadeCalled(
        listOf(
            FacadeMethod("check", "(Ljava/lang/String;)V", null),
            FacadeMethod("pair", "(Ljava/lang/String;Ljava/lang/String;)V", listOf("message")),
        ),
        listOf(
            FacadeCall(3, "check", "(Ljava/lang/String;)V", null),
            FacadeCall(4, "pair", "(Ljava/lang/String;Ljava/lang/String;)V", null),
        ),
    )

    assertThat(AssertionDescriptions.scan(listOf(classes), classpath).unresolved).containsExactly(
        "cannot read the parameter names of org/junit/jupiter/api/FakeKt.check(Ljava/lang/String;)V, which fx/Caller calls",
        "cannot read the parameter names of org/junit/jupiter/api/FakeKt.pair(Ljava/lang/String;Ljava/lang/String;)V, which fx/Caller calls",
    )
  }

  @Test
  fun `passes a call that resolves to a method of the test's own subtype of an AssertJ or JUnit type`() {
    compile(
        probe(
            listOf(
                "    new Named(\"al\");",
                "    More.check(\" \");",
                "    new Ints(1).holds(value -> value > 0, \"input\");",
                "    assertThat(java.util.Map.of(\"k\", \"v\")).extractingByKey(\"k\", org.assertj.core.api.Assertions.as(InstanceOfAssertFactories.STRING));",
                "    assertThat(1).info.overridingErrorMessage();",
                "    new Factory().extract();",
                "    new AllBlank().matches(java.util.List.of(\" \"));",
            ).joinToString("\n"),
        ),
        "fx/Named.java" to "package fx;\n\nfinal class Named extends org.assertj.core.api.Condition<String> {\n" +
            "  private final String prefix;\n\n  Named(String prefix) {\n    this.prefix = prefix;\n  }\n\n" +
            "  @Override\n  public boolean matches(String value) {\n    return value.startsWith(prefix);\n  }\n}\n",
        "fx/More.java" to "package fx;\n\nfinal class More extends org.junit.jupiter.api.Assertions {\n" +
            "  static void check(String actual) {\n    assertTrue(actual.isBlank());\n  }\n}\n",
        "fx/Ints.java" to "package fx;\n\nfinal class Ints extends org.assertj.core.api.AbstractIntegerAssert<Ints> {\n" +
            "  Ints(int actual) {\n    super(actual, Ints.class);\n  }\n\n" +
            "  boolean holds(java.util.function.Predicate<Integer> rule, String input) {\n    return rule.test(actual);\n  }\n}\n",
        "fx/Factory.java" to "package fx;\n\nfinal class Factory implements org.assertj.core.api.WithAssertions {\n" +
            "  void extract() {\n    assertThat((Object) \"v\").asInstanceOf(as(org.assertj.core.api.InstanceOfAssertFactories.STRING));\n  }\n}\n",
        "fx/AllBlank.java" to "package fx;\n\nfinal class AllBlank extends org.assertj.core.api.Condition<java.util.List<String>> {\n" +
            "  @Override\n  public boolean matches(java.util.List<String> values) {\n" +
            "    return values.stream().allMatch(value -> value.isBlank());\n  }\n}\n",
    )

    assertThat(scan()).isEqualTo(DescriptionScan(emptyList(), emptyList(), emptyList(), emptyList()))
  }

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      textBlock = """
        'assertThat(1).usingComparator(java.util.Comparator.naturalOrder(), "d").isEqualTo(1);'                       | usingComparator
        'assertThat((Object) 1).usingEquals((a, b) -> a.equals(b), "d").isEqualTo(1);'                                | usingEquals
        'assertThat((Object) 1).usingRecursiveComparison().withErrorMessageForType("d", Integer.class).isEqualTo(1);' | withErrorMessageForType
        'assertThat((Object) 1).usingRecursiveComparison().withErrorMessageForFields("d", "value").isEqualTo(1);'    | withErrorMessageForFields
        'org.assertj.core.api.Assertions.fail("d");'                                                                  | fail
        'org.assertj.core.api.Fail.fail("d");'                                                                        | fail
        'new SoftAssertions().fail("d");'                                                                             | fail
        'org.assertj.core.api.BDDAssertions.fail("d %s", 1);'                                                         | fail
        'org.assertj.core.api.Assertions.assertThatThrownBy(() -> { }, "d");'                                         | assertThatThrownBy
        'org.junit.jupiter.api.AssertionFailureBuilder.assertionFailure().reason("d").build();'                      | reason
        'org.junit.jupiter.api.AssertionFailureBuilder.assertionFailure().message("d").build();'                     | message""",
  )
  fun `refuses each AssertJ and JUnit call that hands its assertion prose`(statement: String, call: String) {
    compile(probe("    $statement"))

    assertThat(callsIn()).containsExactly(9 to call)
  }

  @Test
  fun `refuses a fail, a failWithMessage and a failure inside a custom assert`() {
    compile(
        "fx/Custom.java" to "package fx;\n\nfinal class Custom extends org.assertj.core.api.AbstractAssert<Custom, Integer> {\n" +
            "  Custom(Integer actual) {\n    super(actual, Custom.class);\n  }\n\n" +
            "  Custom isTwo() {\n    failWithMessage(\"d %s\", actual);\n    throw failure(\"d %s\", actual);\n  }\n}\n",
    )

    assertThat(callsIn()).containsExactly(9 to "failWithMessage", 10 to "failure")
  }

  @Test
  fun `refuses a condition that describes itself and a description the test declares`() {
    compile(
        "fx/Described.java" to "package fx;\n\nfinal class Described extends org.assertj.core.api.Condition<Integer> {\n" +
            "  @Override\n  public boolean matches(Integer value) {\n    return value == 2;\n  }\n\n" +
            "  @Override\n  public org.assertj.core.description.Description description() {\n" +
            "    return new org.assertj.core.description.TextDescription(\"d\");\n  }\n}\n",
        "fx/Stringy.java" to "package fx;\n\nfinal class Stringy extends org.assertj.core.api.Condition<Integer> {\n" +
            "  @Override\n  public String toString() {\n    return \"d\";\n  }\n}\n",
        "fx/Told.java" to "package fx;\n\nfinal class Told extends org.assertj.core.description.Description {\n" +
            "  @Override\n  public String value() {\n    return \"d\";\n  }\n}\n",
    )

    assertThat(scan().sites).containsExactly(
        DescriptionSite("fx/Described.java", 11, "fx.Described.description overrides org.assertj.core.api.Condition"),
        DescriptionSite("fx/Described.java", 11, "new org.assertj.core.description.TextDescription"),
        DescriptionSite("fx/Stringy.java", 6, "fx.Stringy.toString overrides org.assertj.core.api.Condition"),
        DescriptionSite("fx/Told.java", 3, "fx.Told extends org.assertj.core.description.Description"),
    )
  }

  @ParameterizedTest
  @ValueSource(
      strings = [
        "assertThat(1).withRepresentation(value -> \"r\" + value).isEqualTo(1);",
        "org.assertj.core.api.Assertions.assertThatThrownBy(() -> { throw new IllegalStateException(\"x\"); }).hasMessageContaining(\"x\");",
        "org.assertj.core.api.Assertions.assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> { throw new IllegalStateException(\"x\"); }).withStackTraceContaining(\"x\");",
        "org.assertj.core.api.Assertions.shouldHaveThrown(IllegalStateException.class);",
        "org.junit.jupiter.api.Assumptions.assumeTrue(true, () -> \"d\");",
        "try { com.sun.tools.attach.VirtualMachine.attach(\"0\"); } catch (Exception refused) { }",
        "int[] copy = new int[0].clone();",
        "java.util.function.Function<InstanceOfAssertFactory<?, ?>, Object> factory = org.assertj.core.api.Assertions::as;",
      ],
  )
  fun `passes a call whose text is evidence rather than prose, or that only the JDK declares`(statement: String) {
    compile(probe("    $statement"))

    assertThat(scan()).isEqualTo(DescriptionScan(emptyList(), emptyList(), emptyList(), emptyList()))
  }

  @Test
  fun `passes the method handles of a record's own accessors`() {
    compile("fx/Pair.java" to "package fx;\n\nrecord Pair(String first, int second) {\n}\n")

    assertThat(scan()).isEqualTo(DescriptionScan(emptyList(), emptyList(), emptyList(), emptyList()))
  }

  @Test
  fun `passes a constant null that only ever loops back to itself`() {
    compile(
        probe(
            "    String message = null;\n    for (int i = 0; i < 2; i++) {\n      String copy = message;\n      message = copy;\n    }\n" +
                "    Assertions.assertEquals(1, 1, message);",
        ),
    )

    assertThat(scan().sites).isEmpty()
  }

  private fun jarOf(directory: File, jar: File): File {
    java.util.zip.ZipOutputStream(jar.outputStream()).use { zip ->
      directory.walkTopDown().filter(File::isFile).forEach { file ->
        zip.putNextEntry(java.util.zip.ZipEntry(file.relativeTo(directory).invariantSeparatorsPath))
        zip.write(file.readBytes())
      }
    }
    return jar
  }

  private fun unverifiedCaller(build: (CodeBuilder) -> Unit) {
    val bytes = ClassFile.of(ClassFile.StackMapsOption.DROP_STACK_MAPS, ClassFile.DeadCodeOption.KEEP_DEAD_CODE).build(ClassDesc.of("fx.Unverified")) { type ->
      type.with(SourceFileAttribute.of("Unverified.java"))
      type.withMethodBody("call", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_STATIC) { code -> build(code) }
    }
    classes.resolve("fx/Unverified.class")
        .apply { parentFile.mkdirs() }
        .writeBytes(bytes)
  }

  private val assertTrue = MethodTypeDesc.ofDescriptor("(ZLjava/lang/String;)V")

  @Test
  fun `refuses a constant null the analyzer cannot follow, and one in unreachable code`() {
    unverifiedCaller { code ->
      code.lineNumber(3)
      code.aconst_null()
      code.invokestatic(ClassDesc.of("org.junit.jupiter.api.Assertions"), "assertTrue", assertTrue)
      code.return_()
    }
    val underflow = scan().sites
    unverifiedCaller { code ->
      code.return_()
      code.lineNumber(4)
      code.iconst_1()
      code.aconst_null()
      code.invokestatic(ClassDesc.of("org.junit.jupiter.api.Assertions"), "assertTrue", assertTrue)
      code.return_()
    }
    val unreachable = scan().sites

    assertThat(underflow).containsExactly(DescriptionSite("fx/Unverified.java", 3, "org.junit.jupiter.api.Assertions.assertTrue"))
    assertThat(unreachable).containsExactly(DescriptionSite("fx/Unverified.java", 4, "org.junit.jupiter.api.Assertions.assertTrue"))
  }

  private data class Declared(val owner: ClassDesc, val name: String, val type: MethodTypeDesc, val prose: List<Int>, val kind: Int)

  private fun declaredIn(jar: String, accepts: (owner: String, name: String, parameter: String) -> Boolean): List<Declared> {
    val archive = testClasspath.first { file -> file.name.startsWith(jar) }
    return java.util.zip.ZipFile(archive).use { zip ->
      zip.entries().asSequence()
          .filter { entry -> entry.name.endsWith(".class") && !entry.name.contains("module-info") }
          .map { entry -> ClassFile.of().parse(zip.getInputStream(entry).readAllBytes()) }
          .filter { model -> model.flags().has(java.lang.reflect.AccessFlag.PUBLIC) }
          .flatMap { model ->
            model.methods().asSequence()
                .filter { method -> method.flags().has(java.lang.reflect.AccessFlag.PUBLIC) || method.flags().has(java.lang.reflect.AccessFlag.PROTECTED) }
                .filter { method -> !method.flags().has(java.lang.reflect.AccessFlag.SYNTHETIC) && !method.flags().has(java.lang.reflect.AccessFlag.BRIDGE) }
                .mapNotNull { method ->
                  val names = method.findAttribute(java.lang.classfile.Attributes.methodParameters()).orElse(null)?.parameters()
                      ?.map { parameter -> parameter.name().map { name -> name.stringValue() }.orElse("") }
                      ?: return@mapNotNull null
                  val owner = model.thisClass().asInternalName()
                  val name = method.methodName().stringValue()
                  val prose = names.indices.filter { index -> accepts(owner, name, names[index]) }
                  val kind = when {
                    name == ConstantDescs.INIT_NAME -> 3
                    method.flags().has(java.lang.reflect.AccessFlag.STATIC) -> if (model.flags().has(java.lang.reflect.AccessFlag.INTERFACE)) 1 else 0
                    model.flags().has(java.lang.reflect.AccessFlag.INTERFACE) -> 2
                    else -> 4
                  }
                  if (prose.isEmpty()) null else Declared(model.thisClass().asSymbol(), name, method.methodTypeSymbol(), prose, kind)
                }
          }
          .toList()
    }
  }

  private fun callsTo(declared: List<Declared>) {
    val bytes = ClassFile.of(ClassFile.StackMapsOption.DROP_STACK_MAPS).build(ClassDesc.of("fx.Calls")) { type ->
      type.with(SourceFileAttribute.of("Calls.java"))
      type.withMethodBody("call", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_STATIC) { code ->
        declared.forEachIndexed { index, method ->
          code.lineNumber(index + 1)
          when (method.kind) {
            3 -> code.new_(method.owner).dup()
            2, 4 -> code.aconst_null()
          }
          method.type.parameterList().forEachIndexed { position, parameter ->
            when {
              position in method.prose -> code.ldc(code.constantPool().stringEntry("m"))
              parameter == ConstantDescs.CD_long -> code.lconst_0()
              parameter == ConstantDescs.CD_double -> code.dconst_0()
              parameter == ConstantDescs.CD_float -> code.fconst_0()
              parameter.isPrimitive -> code.iconst_0()
              else -> code.aconst_null()
            }
          }
          when (method.kind) {
            0 -> code.invokestatic(method.owner, method.name, method.type)
            1 -> code.invokestatic(method.owner, method.name, method.type, true)
            2 -> code.invokeinterface(method.owner, method.name, method.type)
            3 -> code.invokespecial(method.owner, method.name, method.type)
            else -> code.invokevirtual(method.owner, method.name, method.type)
          }
        }
        code.return_()
      }
    }
    classes.resolve("fx/Calls.class")
        .apply { parentFile.mkdirs() }
        .writeBytes(bytes)
  }

  private val proseName = Regex("(?i).*(description|message|format|heading|label|template|supplier|error|information).*")

  private val proseTypes = setOf("Ljava/lang/String;", "Ljava/util/function/Supplier;", "Lorg/assertj/core/description/Description;")

  private data class Surveyed(val label: String, val method: Declared)

  private fun surveyOfAssertJ(): List<Surveyed> {
    val archive = testClasspath.first { file -> file.name.startsWith("assertj-core-") }
    return java.util.zip.ZipFile(archive).use { zip ->
      zip.entries().asSequence()
          .filter { entry -> entry.name.endsWith(".class") && !entry.name.contains("module-info") }
          .map { entry -> ClassFile.of().parse(zip.getInputStream(entry).readAllBytes()) }
          .filter { model -> model.flags().has(java.lang.reflect.AccessFlag.PUBLIC) }
          .flatMap { model ->
            model.methods().asSequence()
                .filter { method -> method.flags().has(java.lang.reflect.AccessFlag.PUBLIC) || method.flags().has(java.lang.reflect.AccessFlag.PROTECTED) }
                .filter { method -> !method.flags().has(java.lang.reflect.AccessFlag.SYNTHETIC) && !method.flags().has(java.lang.reflect.AccessFlag.BRIDGE) }
                .flatMap { method ->
                  val names = method.findAttribute(java.lang.classfile.Attributes.methodParameters()).orElse(null)?.parameters()
                      ?.map { parameter -> parameter.name().map { name -> name.stringValue() }.orElse("") }
                      .orEmpty()
                  val types = method.methodTypeSymbol().parameterList()
                  val owner = model.thisClass().asInternalName()
                  val name = method.methodName().stringValue()
                  val kind = when {
                    name == ConstantDescs.INIT_NAME -> 3
                    method.flags().has(java.lang.reflect.AccessFlag.STATIC) -> if (model.flags().has(java.lang.reflect.AccessFlag.INTERFACE)) 1 else 0
                    model.flags().has(java.lang.reflect.AccessFlag.INTERFACE) -> 2
                    else -> 4
                  }
                  names.indices.asSequence()
                      .filter { index -> index < types.size && types[index].descriptorString() in proseTypes && proseName.matches(names[index]) }
                      .map { index ->
                        Surveyed(
                            "${owner.substringAfterLast('/')}.$name:${names[index]}",
                            Declared(model.thisClass().asSymbol(), name, method.methodTypeSymbol(), listOf(index), kind),
                        )
                      }
                }
          }
          .toList()
    }
  }

  private val evidence = setOf(
      "AbstractAssert.doesNotHaveToString:expectedStringTemplate",
      "AbstractAssert.hasToString:expectedStringTemplate",
      "AbstractDateAssert.registerCustomDateFormat:userCustomDateFormatPattern",
      "AbstractDateAssert.withDateFormat:userCustomDateFormatPattern",
      "AbstractStringAssert.isEqualTo:expectedStringTemplate",
      "AbstractThrowableAssert.hasMessage:message",
      "AbstractThrowableAssert.hasMessageContaining:description",
      "AbstractThrowableAssert.hasMessageEndingWith:description",
      "AbstractThrowableAssert.hasMessageStartingWith:description",
      "AbstractThrowableAssert.hasRootCauseMessage:message",
      "AbstractThrowableAssert.hasStackTraceContaining:description",
      "Assert.doesNotHaveToString:expectedStringTemplate",
      "Assert.hasToString:expectedStringTemplate",
      "AssertionErrorCreator.multipleAssertionsError:description",
      "AssertionErrorFactory.newAssertionError:description",
      "Assertions.registerCustomDateFormat:userCustomDateFormatPattern",
      "AssertionsForClassTypes.registerCustomDateFormat:userCustomDateFormatPattern",
      "BDDAssertions.registerCustomDateFormat:userCustomDateFormatPattern",
      "Description.emptyIfNull:description",
      "Description.mostRelevantDescription:existingDescription",
      "IntrospectionError.<init>:message",
      "Java6Assertions.registerCustomDateFormat:userCustomDateFormatPattern",
      "PathsException.<init>:message",
      "Preconditions.checkArgument:errorMessage",
      "Preconditions.checkArgument:errorMessageTemplate",
      "Preconditions.checkNotNull:message",
      "Preconditions.checkNotNullOrEmpty:message",
      "Preconditions.checkState:errorMessageTemplate",
      "ShouldBeEqual.defaultDetailedErrorMessage:description",
      "ShouldBeEqual.newAssertionError:description",
      "ShouldBeEqual.smartErrorMessage:description",
      "ShouldHaveMessage.shouldHaveMessage:expectedMessage",
      "ShouldHaveRootCause.shouldHaveRootCauseWithMessage:expectedMessage",
      "Strings.formatIfArgs:message",
      "ThrowableAssertAlternative.withMessage:message",
      "ThrowableAssertAlternative.withMessageContaining:description",
      "ThrowableAssertAlternative.withMessageEndingWith:description",
      "ThrowableAssertAlternative.withMessageStartingWith:description",
      "ThrowableAssertAlternative.withStackTraceContaining:description",
      "Throwables.assertHasMessage:expectedMessage",
      "Throwables.assertHasMessageContaining:description",
      "Throwables.assertHasMessageEndingWith:description",
      "Throwables.assertHasMessageStartingWith:description",
      "Throwables.assertHasRootCauseMessage:expectedMessage",
      "Throwables.assertHasStackTraceContaining:description",
      "WithAssertions.registerCustomDateFormat:userCustomDateFormatPattern",
      "XmlStringPrettyFormatter.xmlPrettyFormat:xmlStringToFormat",
  )

  @Test
  fun `refuses every parameter a survey of the AssertJ jar finds taking prose, but those that carry evidence or a description the assertion holds`() {
    val surveyed = surveyOfAssertJ()
    callsTo(surveyed.map { entry -> entry.method })

    val refused = scan().sites.map { site -> site.line }.toSet()
    val outcomes = surveyed.mapIndexed { index, entry -> entry.label to (index + 1 in refused) }

    assertThat(outcomes.filter { (_, refusal) -> !refusal }.map { (label, _) -> label }.toSet()).isEqualTo(evidence)
    assertThat(outcomes.groupBy({ (label, _) -> label }, { (_, refusal) -> refusal }).filterValues { results -> results.toSet().size > 1 }.keys).isEmpty()
  }

  @Test
  fun `refuses a call to every JUnit assertion that takes a message, and passes every assumption that does`() {
    val prose = setOf("message", "messageSupplier", "heading", "reason")
    val assertions = setOf("org/junit/jupiter/api/Assertions", "org/junit/jupiter/api/AssertionFailureBuilder", "org/junit/jupiter/api/AssertionsKt")
    val declared = declaredIn("junit-jupiter-api-") { owner, _, parameter -> owner in assertions && parameter in prose }
    val assumptions = declaredIn("junit-jupiter-api-") { owner, _, parameter -> owner == "org/junit/jupiter/api/Assumptions" && parameter in prose }
    callsTo(declared + assumptions)

    assertThat(declared.map { method -> method.owner.displayName() }.toSet())
        .containsExactlyInAnyOrder("Assertions", "AssertionFailureBuilder", "AssertionsKt")
    assertThat(assumptions).isNotEmpty()
    assertThat(scan().sites.map { site -> site.line }).containsExactlyElementsOf(1..declared.size)
  }

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      textBlock = """
        'if (System.nanoTime() < 0) throw new AssertionError("d");'                                              | AssertionError
        'assert System.nanoTime() > 0 : "d";'                                                                     | AssertionError
        'if (System.nanoTime() < 0) throw new AssertionError(42);'                                               | AssertionError
        'if (System.nanoTime() < 0) throw new AssertionError((Object) "d");'                                     | AssertionError
        'if (System.nanoTime() < 0) throw new AssertionError("d", new RuntimeException());'                      | AssertionError
        'if (System.nanoTime() < 0) throw new org.opentest4j.AssertionFailedError("d", 1, 2);'                   | AssertionFailedError
        'if (System.nanoTime() < 0) throw new org.opentest4j.MultipleFailuresError("d", java.util.List.of());'  | MultipleFailuresError""",
  )
  fun `refuses an AssertionError or an opentest4j failure the test constructs with a message`(statement: String, call: String) {
    compile(probe("    $statement"))

    assertThat(callsIn()).containsExactly(9 to call)
  }

  @ParameterizedTest
  @ValueSource(
      strings = [
        "assert System.nanoTime() > 0;",
        "if (System.nanoTime() < 0) throw new AssertionError();",
        "if (System.nanoTime() < 0) throw new AssertionError((Object) null);",
        "if (System.nanoTime() < 0) throw new AssertionError((String) null, new RuntimeException());",
        "if (System.nanoTime() < 0) throw new org.opentest4j.TestAbortedException(\"d\");",
        "if (System.nanoTime() < 0) throw new IllegalStateException(\"d\");",
      ],
  )
  fun `passes an AssertionError without a message, and a failure that is no assertion's`(statement: String) {
    compile(probe("    $statement"))

    assertThat(scan()).isEqualTo(DescriptionScan(emptyList(), emptyList(), emptyList(), emptyList()))
  }

  @Test
  fun `refuses a message handed to any AssertionError subtype, a test's own and AssertJ's included, and passes one built from a cause`() {
    compile(
        probe(
            "    if (System.nanoTime() < 0) throw new Failed(\"d\");\n" +
                "    if (System.nanoTime() < 0) throw new SoftAssertionError(java.util.List.of(\"d\"));\n" +
                "    if (System.nanoTime() < 0) throw new Caused(new IllegalStateException());",
        ),
        "fx/Failed.java" to "package fx;\n\nfinal class Failed extends AssertionError {\n  Failed(String message) {\n    super(message);\n  }\n}\n",
        "fx/Caused.java" to "package fx;\n\nfinal class Caused extends AssertionError {\n  Caused(Throwable cause) {\n    super(null, cause);\n  }\n}\n",
    )

    assertThat(scan().sites).containsExactly(
        DescriptionSite("fx/Failed.java", 5, "new java.lang.AssertionError"),
        DescriptionSite("fx/Probe.java", 9, "new fx.Failed"),
        DescriptionSite("fx/Probe.java", 10, "new org.assertj.core.api.SoftAssertionError"),
    )
  }

  private fun legacyJUnitLibraries(): List<File> {
    val assertionError = ClassDesc.of("java.lang.AssertionError")
    fun library(name: String, parent: ClassDesc, build: (java.lang.classfile.ClassBuilder) -> Unit) {
      val bytes = ClassFile.of().build(ClassDesc.of(name)) { type ->
        type.withSuperclass(parent)
        build(type)
      }
      tree.resolve("legacy/${name.replace('.', '/')}.class")
          .apply { parentFile.mkdirs() }
          .writeBytes(bytes)
    }
    library("org.junit.Assert", ConstantDescs.CD_Object) { type ->
      type.withMethodBody("assertEquals", MethodTypeDesc.ofDescriptor("(JJ)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code -> code.return_() }
    }
    library("org.junit.Assume", ConstantDescs.CD_Object) { type ->
      type.withMethodBody("assumeTrue", MethodTypeDesc.ofDescriptor("(Z)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code -> code.return_() }
    }
    library("junit.framework.TestCase", ConstantDescs.CD_Object) { type ->
      type.withMethodBody("assertTrue", MethodTypeDesc.ofDescriptor("(Z)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code -> code.return_() }
    }
    library("org.junit.ComparisonFailure", assertionError) { type ->
      type.withMethodBody(ConstantDescs.INIT_NAME, MethodTypeDesc.ofDescriptor("(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC) { code -> code.return_() }
    }
    return testClasspath + tree.resolve("legacy")
  }

  private fun legacyJUnitCalled(): List<File> {
    val classpath = legacyJUnitLibraries()
    val bare = MethodTypeDesc.ofDescriptor("()V")
    val caller = ClassFile.of(ClassFile.StackMapsOption.DROP_STACK_MAPS).build(ClassDesc.of("fx.Legacy")) { type ->
      type.with(SourceFileAttribute.of("Legacy.java"))
      type.withMethodBody("call", bare, ClassFile.ACC_STATIC) { code ->
        code.lineNumber(3)
        code.lconst_0().lconst_0()
        code.invokestatic(ClassDesc.of("org.junit.Assert"), "assertEquals", MethodTypeDesc.ofDescriptor("(JJ)V"))
        code.lineNumber(4)
        code.iconst_1()
        code.invokestatic(ClassDesc.of("org.junit.Assume"), "assumeTrue", MethodTypeDesc.ofDescriptor("(Z)V"))
        code.lineNumber(5)
        code.iconst_1()
        code.invokestatic(ClassDesc.of("junit.framework.TestCase"), "assertTrue", MethodTypeDesc.ofDescriptor("(Z)V"))
        code.lineNumber(6)
        code.new_(ClassDesc.of("org.junit.ComparisonFailure")).dup().aconst_null().ldc(code.constantPool().stringEntry("a")).ldc(code.constantPool().stringEntry("b"))
        code.invokespecial(ClassDesc.of("org.junit.ComparisonFailure"), ConstantDescs.INIT_NAME, MethodTypeDesc.ofDescriptor("(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V"))
        code.pop()
        code.return_()
      }
    }
    classes.resolve("fx/Legacy.class")
        .apply { parentFile.mkdirs() }
        .writeBytes(caller)
    return classpath
  }

  @Test
  fun `passes an inner, local or anonymous AssertionError built from a cause alone, and refuses one built from anything else`() {
    compile(
        "fx/Outer.java" to listOf(
            "package fx;",
            "",
            "class Outer {",
            "  class Caused extends AssertionError {",
            "    Caused(Throwable cause) {",
            "      super(null, cause);",
            "    }",
            "  }",
            "",
            "  class Told extends AssertionError {",
            "    Told(String message) {",
            "      super(message);",
            "    }",
            "  }",
            "",
            "  class Compared extends AssertionError {",
            "    Compared(Outer other) {",
            "      super(null, null);",
            "    }",
            "  }",
            "",
            "  static class Nested extends AssertionError {",
            "    Nested(Outer outer) {",
            "      super(null, null);",
            "    }",
            "  }",
            "",
            "  void fails() {",
            "    class Local extends AssertionError {",
            "      Local(Throwable cause) {",
            "        super(null, cause);",
            "      }",
            "    }",
            "    if (System.nanoTime() < 0) throw new Caused(new RuntimeException());",
            "    if (System.nanoTime() < 0) throw new Told(\"d\");",
            "    if (System.nanoTime() < 0) throw new Compared(this);",
            "    if (System.nanoTime() < 0) throw new Nested(this);",
            "    if (System.nanoTime() < 0) throw new Local(new RuntimeException());",
            "    if (System.nanoTime() < 0) throw new AssertionError(new RuntimeException()) {",
            "    };",
            "  }",
            "",
            "  static void staticFails(Outer outer) {",
            "    class InStatic extends AssertionError {",
            "      InStatic(Outer other) {",
            "        super(null, null);",
            "      }",
            "    }",
            "    if (System.nanoTime() < 0) throw new InStatic(outer);",
            "  }",
            "}",
        ).joinToString("\n", postfix = "\n"),
    )

    assertThat(scan().sites).containsExactly(
        DescriptionSite("fx/Outer.java", 12, "new java.lang.AssertionError"),
        DescriptionSite("fx/Outer.java", 35, "new fx.Outer\$Told"),
        DescriptionSite("fx/Outer.java", 36, "new fx.Outer\$Compared"),
        DescriptionSite("fx/Outer.java", 37, "new fx.Outer\$Nested"),
        DescriptionSite("fx/Outer.java", 49, "new fx.Outer\$1InStatic"),
    )
  }


  @Test
  fun `reads a class's own inner class entry, not the first one it lists`() {
    val holder = ClassDesc.of("fx.Holder")
    val nested = ClassDesc.of("fx.Holder\$Nested")
    val constructor = MethodTypeDesc.of(ConstantDescs.CD_void, holder)
    val nestedBytes = ClassFile.of().build(nested) { type ->
      type.withSuperclass(ClassDesc.of("java.lang.AssertionError"))
      type.with(
          java.lang.classfile.attribute.InnerClassesAttribute.of(
              java.lang.classfile.attribute.InnerClassInfo.of(ClassDesc.of("fx.Holder\$Other"), Optional.of(holder), Optional.of("Other")),
              java.lang.classfile.attribute.InnerClassInfo.of(nested, Optional.of(holder), Optional.of("Nested"), java.lang.reflect.AccessFlag.STATIC),
          ),
      )
      type.withMethodBody(ConstantDescs.INIT_NAME, constructor, ClassFile.ACC_PUBLIC) { code -> code.return_() }
    }
    classes.resolve("fx/Holder\$Nested.class").apply { parentFile.mkdirs() }.writeBytes(nestedBytes)
    unverifiedCaller { code ->
      code.lineNumber(3)
      code.new_(nested).dup().new_(holder)
      code.invokespecial(nested, ConstantDescs.INIT_NAME, constructor)
      code.athrow()
    }

    assertThat(scan().sites).containsExactly(DescriptionSite("fx/Unverified.java", 3, "new fx.Holder\$Nested"))
  }

  @Test
  fun `refuses every call into JUnit 4 and JUnit 3 assertions, with or without a message, and a JUnit 4 failure built from values`() {
    val classpath = legacyJUnitCalled()

    assertThat(AssertionDescriptions.scan(listOf(classes), classpath).sites).containsExactly(
        DescriptionSite("fx/Legacy.java", 3, "org.junit.Assert.assertEquals"),
        DescriptionSite("fx/Legacy.java", 4, "org.junit.Assume.assumeTrue"),
        DescriptionSite("fx/Legacy.java", 5, "junit.framework.TestCase.assertTrue"),
        DescriptionSite("fx/Legacy.java", 6, "new org.junit.ComparisonFailure"),
    )
  }

  @Test
  fun `names an AssertionError built from a cause whose type it cannot read instead of deciding it`() {
    compile(
        "fx/Hidden.java" to "package fx;\n\nclass Hidden extends RuntimeException {\n}\n",
        "fx/Causes.java" to "package fx;\n\nclass Causes {\n  void direct(Hidden hidden) {\n    if (System.nanoTime() < 0) throw new AssertionError(hidden);\n  }\n\n" +
            "  void wrapped(Hidden hidden) {\n    if (System.nanoTime() < 0) throw new AssertionError(new RuntimeException(hidden));\n  }\n}\n",
    )
    classes.resolve("fx/Hidden.class").delete()

    val scan = scan()

    assertThat(scan.sites).isEmpty()
    assertThat(scan.unresolved).containsExactly(
        "cannot read fx/Hidden, which fx/Causes builds an AssertionError from in direct",
        "cannot read fx/Hidden, which fx/Causes builds an AssertionError from in wrapped",
    )
  }

  @Test
  fun `refuses an AssertionError built from an argument the verifier cannot type`() {
    unverifiedCaller { code ->
      code.lineNumber(3)
      code.new_(ClassDesc.of("java.lang.AssertionError")).dup().iconst_1()
      code.invokespecial(ClassDesc.of("java.lang.AssertionError"), ConstantDescs.INIT_NAME, MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)V"))
      code.athrow()
    }

    assertThat(scan().sites).containsExactly(DescriptionSite("fx/Unverified.java", 3, "new java.lang.AssertionError"))
  }

  @Test
  fun `maps a defaulted call to its overload past thirty-two parameters, where the mask takes a second int`() {
    val strings = "Ljava/lang/String;".repeat(33)
    val classpath = facadeCalled(
        listOf(
            FacadeMethod("wide", "(${strings})V", listOf("message") + (1 until 33).map { index -> "value$index" }),
            FacadeMethod("wide\$default", "(${strings}IILjava/lang/Object;)V", null),
        ),
        listOf(FacadeCall(3, "wide\$default", "(${strings}IILjava/lang/Object;)V", "m")),
    )

    assertThat(AssertionDescriptions.scan(listOf(classes), classpath).sites)
        .containsExactly(DescriptionSite("fx/Caller.java", 3, "org.junit.jupiter.api.FakeKt.wide"))
  }

  @Test
  fun `refuses a bare description and a written assertion info inside a custom assert`() {
    compile(
        "fx/Positive.java" to "package fx;\n\nimport org.assertj.core.api.AbstractAssert;\n\n" +
            "class Positive extends AbstractAssert<Positive, Integer> {\n" +
            "  Positive(Integer actual) {\n    super(actual, Positive.class);\n  }\n\n" +
            "  Positive isPositive() {\n    describedAs(\"d\");\n    info.description(\"e\");\n    return this;\n  }\n}\n",
    )

    assertThat(callsIn()).containsExactly(11 to "describedAs", 12 to "description")
  }

  @Test
  fun `refuses a description a condition subclass hands its parent, and a message through a subclass of Assertions`() {
    compile(
        "fx/Big.java" to "package fx;\n\nclass Big extends org.assertj.core.api.Condition<Integer> {\n" +
            "  Big() {\n    super(\"d\");\n  }\n}\n",
        "fx/Mine.java" to "package fx;\n\nclass Mine extends org.junit.jupiter.api.Assertions {\n" +
            "  static void check() {\n    Mine.assertTrue(true, \"d\");\n  }\n}\n",
    )

    assertThat(scan().sites).containsExactly(
        DescriptionSite("fx/Big.java", 5, "new org.assertj.core.api.Condition"),
        DescriptionSite("fx/Mine.java", 5, "org.junit.jupiter.api.Assertions.assertTrue"),
    )
  }

  @ParameterizedTest
  @ValueSource(
      strings = [
        "assertThat(java.util.List.of(1)).asList().hasSize(1);",
        "assertThat((Object) \"a\").asString().isEqualTo(\"a\");",
        "assertThat(1).matches(v -> v == 1);",
        "assertThat(\"a\").matches(\"a\");",
        "assertThat(1).is(new Condition<Integer>());",
        "Assertions.assertEquals(\"a\", \"a\");",
        "org.junit.jupiter.api.Assumptions.assumeTrue(true, \"d\");",
        "String text = \"assertThat(1).as(d).describedAs(d).withFailMessage(d).overridingErrorMessage(d)\";",
        "String text = String.format(\"%s\", \"d\");",
      ],
  )
  fun `passes a call that describes no assertion`(statement: String) {
    compile(probe("    $statement"))

    assertThat(scan()).isEqualTo(DescriptionScan(emptyList(), emptyList(), emptyList(), emptyList()))
  }

  @Test
  fun `passes a method named as on a class outside AssertJ`() {
    compile(
        probe("    new Check().as(\"d\").describedAs(\"d\");"),
        "fx/Check.java" to "package fx;\n\nclass Check {\n  Check as(String d) {\n    return this;\n  }\n\n" +
            "  Check describedAs(String d) {\n    return this;\n  }\n}\n",
    )

    assertThat(scan().sites).isEmpty()
  }

  @Test
  fun `names the line of a description wrapped onto a line of its own`() {
    compile(probe("    assertThat(1)\n        .isPositive()\n        .as(\"d\")\n        .isEqualTo(1);"))

    assertThat(callsIn()).containsExactly(11 to "as")
  }

  @Test
  fun `names each site by its source file, in order, once`() {
    compile(
        "fx/B.java" to "package fx;\n\nimport static org.assertj.core.api.Assertions.assertThat;\n\n" +
            "class B {\n  void b() {\n    assertThat(1).as(\"d\").isEqualTo(1);\n  }\n}\n",
        "fx/A.java" to "package fx;\n\nimport static org.assertj.core.api.Assertions.assertThat;\n\n" +
            "class A {\n  void a() {\n    assertThat(1).as(\"d\").isEqualTo(1);\n" +
            "    assertThat(1).as(\"d\").as(\"e\").isEqualTo(1);\n  }\n}\n",
    )

    assertThat(scan().sites).containsExactly(
        DescriptionSite("fx/A.java", 7, "org.assertj.core.api.AbstractObjectAssert.as"),
        DescriptionSite("fx/A.java", 8, "org.assertj.core.api.AbstractObjectAssert.as"),
        DescriptionSite("fx/B.java", 7, "org.assertj.core.api.AbstractObjectAssert.as"),
    )
  }

  @Test
  fun `names a type it cannot read instead of passing a call it cannot decide`() {
    compile(
        probe("    new Hidden().describedAs(\"d\");"),
        "fx/Hidden.java" to "package fx;\n\nclass Hidden {\n  Hidden describedAs(String d) {\n    return this;\n  }\n}\n",
    )
    classes.resolve("fx/Hidden.class").delete()

    assertThat(scan().unresolved).containsExactly(
        "cannot read fx/Hidden, which fx/Probe calls <init> on",
        "cannot read fx/Hidden, which fx/Probe calls describedAs on",
    )
  }

  @Test
  fun `names a class file it cannot parse`() {
    compile(probe("    assertThat(1).isEqualTo(1);"))
    classes.resolve("fx/Broken.class").writeText("not a class")

    val scan = scan()

    assertThat(scan.unreadable).singleElement().asString().startsWith("${classes.invariantSeparatorsPath}/fx/Broken.class: ")
  }

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      textBlock = """
        'org.assertj.core.internal.Failures.instance().failure("d");'                                        | failure
        'new org.assertj.core.error.AssertionErrorCreator().assertionError("d");'                            | assertionError
        'new org.assertj.core.error.BasicErrorMessageFactory("d %s", 1);'                                     | BasicErrorMessageFactory
        'org.assertj.core.error.MessageFormatter.instance().format(null, null, "d %s", 1);'                   | format
        'org.assertj.core.error.ShouldNotBeNull.shouldNotBeNull("d");'                                        | shouldNotBeNull
        'org.assertj.core.error.ElementsShouldSatisfy.unsatisfiedRequirement(1, "d");'                        | unsatisfiedRequirement
        'org.assertj.core.description.Description.mostRelevantDescription(null, "d");'                        | mostRelevantDescription
        'new org.assertj.core.description.TextDescription("d");'                                              | TextDescription
        'new org.assertj.core.description.JoinDescription("d", "e", java.util.List.of());'                    | JoinDescription""",
  )
  fun `refuses each AssertJ route that builds an assertion's message from prose`(statement: String, call: String) {
    compile(probe("    $statement"))

    assertThat(callsIn()).containsExactly(9 to call)
  }

  @Test
  fun `refuses a message factory and a status description a test declares, and the prose a custom assert throws through them`() {
    compile(
        "fx/Says.java" to "package fx;\n\nfinal class Says extends org.assertj.core.error.BasicErrorMessageFactory {\n" +
            "  Says(Object actual) {\n    super(\"d %s\", actual);\n  }\n}\n",
        "fx/Own.java" to "package fx;\n\nimport org.assertj.core.description.Description;\nimport org.assertj.core.presentation.Representation;\n\n" +
            "final class Own implements org.assertj.core.error.ErrorMessageFactory {\n" +
            "  @Override\n  public String create(Description description, Representation representation) {\n    return \"d\";\n  }\n\n" +
            "  @Override\n  public String create(Description description) {\n    return \"d\";\n  }\n\n" +
            "  @Override\n  public String create() {\n    return \"d\";\n  }\n}\n",
        "fx/Status.java" to "package fx;\n\nfinal class Status extends org.assertj.core.api.Condition<Integer> {\n" +
            "  @Override\n  public org.assertj.core.description.Description conditionDescriptionWithStatus(Integer actual) {\n" +
            "    return description();\n  }\n}\n",
        "fx/Thrower.java" to "package fx;\n\nfinal class Thrower extends org.assertj.core.api.AbstractAssert<Thrower, Integer> {\n" +
            "  Thrower(Integer actual) {\n    super(actual, Thrower.class);\n  }\n\n" +
            "  Thrower isTwo() {\n    throwAssertionError(new org.assertj.core.error.BasicErrorMessageFactory(\"d %s\", actual));\n    return this;\n  }\n}\n",
    )

    assertThat(scan().sites).containsExactly(
        DescriptionSite("fx/Own.java", 6, "fx.Own implements org.assertj.core.error.ErrorMessageFactory"),
        DescriptionSite("fx/Says.java", 5, "fx.Says implements org.assertj.core.error.ErrorMessageFactory"),
        DescriptionSite("fx/Says.java", 5, "new org.assertj.core.error.BasicErrorMessageFactory"),
        DescriptionSite("fx/Status.java", 6, "fx.Status.conditionDescriptionWithStatus overrides org.assertj.core.api.Condition"),
        DescriptionSite("fx/Thrower.java", 9, "new org.assertj.core.error.BasicErrorMessageFactory"),
    )
  }

  @Test
  fun `refuses a condition built from a text description at both calls`() {
    compile(probe("    assertThat(1).is(new Condition<>(new org.assertj.core.description.TextDescription(\"d\")));"))

    assertThat(callsIn()).containsExactly(9 to "Condition", 9 to "TextDescription")
  }

  @ParameterizedTest
  @ValueSource(
      strings = [
        "if (System.nanoTime() < 0) throw new AssertionError(new RuntimeException());",
        "Object cause = new IllegalStateException(); if (System.nanoTime() < 0) throw new AssertionError(cause);",
        "try { java.nio.file.Files.size(java.nio.file.Path.of(\"x\")); } catch (java.io.IOException failure) { throw new AssertionError(failure); }",
        "if (System.nanoTime() < 0) throw new org.opentest4j.AssertionFailedError(null, new RuntimeException());",
        "if (System.nanoTime() < 0) throw new org.opentest4j.AssertionFailedError(null, 1, 2);",
        "java.util.List<Object> list = new java.util.ArrayList<>(); String[] names = {\"a\"}; list.addAll(java.util.Arrays.asList(names));" +
            " Object either = System.nanoTime() > 0 ? new int[0] : names; Object mixed = System.nanoTime() > 0 ? names : \"s\";" +
            " CharSequence text = System.nanoTime() > 0 ? \"s\" : new StringBuilder(); text.length();" +
            " if (either == mixed) { Integer.parseInt(null); throw new AssertionError(new RuntimeException(new IllegalStateException())); }",
      ],
  )
  fun `passes an AssertionError built from a cause alone, and an opentest4j failure whose only message is null`(statement: String) {
    compile(probe("    $statement"))

    assertThat(scan()).isEqualTo(DescriptionScan(emptyList(), emptyList(), emptyList(), emptyList()))
  }

  @Test
  fun `refuses an AssertionError built from an object that is a cause on one branch only`() {
    compile(probe("    Object cause = System.nanoTime() > 0 ? new RuntimeException() : (Object) \"d\";\n    if (System.nanoTime() < 0) throw new AssertionError(cause);"))

    assertThat(callsIn()).containsExactly(10 to "AssertionError")
  }

  @Test
  fun `refuses a message that is null only through a field or a return value`() {
    compile(
        "fx/Indirect.java" to "package fx;\n\nimport org.junit.jupiter.api.Assertions;\n\nclass Indirect {\n" +
            "  static final String NONE = null;\n\n  static String none() {\n    return null;\n  }\n\n" +
            "  void probe() {\n    Assertions.assertTrue(true, NONE);\n    Assertions.assertTrue(true, none());\n  }\n}\n",
    )

    assertThat(callsIn()).containsExactly(13 to "assertTrue", 14 to "assertTrue")
  }

  @Test
  fun `passes a call through an interface the test declares, whatever its methods are named`() {
    compile(
        probe("    Describer describer = text -> null;\n    describer.as(\"d\").describedAs(\"d\");"),
        "fx/Describer.java" to "package fx;\n\ninterface Describer {\n  Describer as(String description);\n\n" +
            "  default Describer describedAs(String description) {\n    return this;\n  }\n}\n",
    )

    assertThat(scan().sites).isEmpty()
  }

  private fun assertjFake(parameter: MethodParameterInfo?): List<File> {
    val fake = ClassDesc.of("org.assertj.core.api.Fake")
    val type = MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V")
    val fakeBytes = ClassFile.of().build(fake) { builder ->
      builder.withMethod("as", type, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { method ->
        parameter?.let { entry -> method.with(MethodParametersAttribute.of(listOf(entry))) }
        method.withCode { code -> code.return_() }
      }
    }
    tree.resolve("fake/org/assertj/core/api/Fake.class")
        .apply { parentFile.mkdirs() }
        .writeBytes(fakeBytes)
    val callerBytes = ClassFile.of().build(ClassDesc.of("fx.Caller")) { builder ->
      builder.with(SourceFileAttribute.of("Caller.java"))
      builder.withMethodBody("call", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_STATIC) { code ->
        code.lineNumber(3)
        code.ldc(code.constantPool().stringEntry("d"))
        code.invokestatic(fake, "as", type)
        code.return_()
      }
    }
    classes.resolve("fx/Caller.class")
        .apply { parentFile.mkdirs() }
        .writeBytes(callerBytes)
    return testClasspath + tree.resolve("fake")
  }

  @Test
  fun `names an AssertJ method compiled without parameter names, or with an unnamed one, instead of deciding it`() {
    val unnamed = AssertionDescriptions.scan(listOf(classes), assertjFake(MethodParameterInfo.of(Optional.empty(), 0))).unresolved
    val missing = AssertionDescriptions.scan(listOf(classes), assertjFake(null)).unresolved
    val named = AssertionDescriptions.scan(listOf(classes), assertjFake(MethodParameterInfo.ofParameter(Optional.of("description"), 0)))

    val reason = "cannot read the parameter names of org/assertj/core/api/Fake.as(Ljava/lang/String;)V, which fx/Caller calls"
    assertThat(unnamed).containsExactly(reason)
    assertThat(missing).containsExactly(reason)
    assertThat(named.sites).containsExactly(DescriptionSite("fx/Caller.java", 3, "org.assertj.core.api.Fake.as"))
  }

  @Test
  fun `names a parent type it cannot read instead of passing the class that extends it`() {
    compile(
        "fx/Gone.java" to "package fx;\n\nclass Gone {\n}\n",
        "fx/Child.java" to "package fx;\n\nclass Child extends Gone {\n}\n",
    )
    classes.resolve("fx/Gone.class").delete()

    assertThat(scan().unresolved).contains("cannot read fx/Gone, which fx/Child extends")
  }

  private fun corrupted(jar: File): File {
    val bytes = jar.readBytes()
    val nameLength = (bytes[26].toInt() and 0xff) or ((bytes[27].toInt() and 0xff) shl 8)
    val extraLength = (bytes[28].toInt() and 0xff) or ((bytes[29].toInt() and 0xff) shl 8)
    val data = 30 + nameLength + extraLength
    for (offset in data until data + 8) {
      bytes[offset] = 0xff.toByte()
    }
    jar.writeBytes(bytes)
    return jar
  }

  @Test
  fun `names the jar and the entry of a class it cannot inflate when it looks the class up`() {
    compile(
        probe("    new Hidden().describedAs(\"d\");"),
        "fx/Hidden.java" to "package fx;\n\nclass Hidden {\n  Hidden describedAs(String d) {\n    return this;\n  }\n}\n",
    )
    val hidden = tree.resolve("hidden/fx").apply { mkdirs() }
    classes.resolve("fx/Hidden.class").renameTo(hidden.resolve("Hidden.class"))
    val looked = corrupted(jarOf(tree.resolve("hidden"), tree.resolve("hidden.jar")))

    val lookup = AssertionDescriptions.scan(listOf(classes), testClasspath + looked)

    assertThat(lookup.unreadable).singleElement().asString().startsWith("${looked.invariantSeparatorsPath}!fx/Hidden.class: ")
    assertThat(lookup.unresolved).contains("cannot read fx/Hidden, which fx/Probe calls describedAs on")
  }

  @Test
  fun `reads a class file up to the newest version ASM reads, and names one past it`() {
    compile(probe("    assertThat(1).isEqualTo(1);"))
    val probe = classes.resolve("fx/Probe.class")
    val bytes = probe.readBytes()

    bytes[7] = Opcodes.V28.toByte()
    probe.writeBytes(bytes)
    val newest = scan()
    bytes[7] = (Opcodes.V28 + 1).toByte()
    probe.writeBytes(bytes)
    val past = scan()

    assertThat(newest).isEqualTo(DescriptionScan(emptyList(), emptyList(), emptyList(), emptyList()))
    assertThat(past.unreadable).containsExactly("${probe.invariantSeparatorsPath}: Unsupported class file version 73.0")
  }
}
