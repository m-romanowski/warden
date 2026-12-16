package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.MethodModel;
import java.lang.classfile.constantpool.PoolEntry;
import java.lang.classfile.constantpool.Utf8Entry;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.reflect.Method;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

class PortKeeperPolicyTest {

  private static final String NATIVE_KERNEL = "dev/marcinromanowski/warden/core/NativePortKeeper";
  private static final Set<String> NATIVE_KERNEL_CLASSES = Set.of(NATIVE_KERNEL + "Kernel", NATIVE_KERNEL + "Events");
  private static final String ENFORCEMENT_TEST = "EnforcementTest";
  private static final String WIRING = "onThisHost";

  @Test
  void nativeKernelIsNamedOnlyByThePortKeepersWiringAndEnforcementTests() throws Exception {
    List<String> mainNaming = classes(main())
        .stream()
        .filter(model -> !NATIVE_KERNEL_CLASSES.contains(model.thisClass()
            .asInternalName()))
        .filter(PortKeeperPolicyTest::namesTheNativeKernel)
        .map(PortKeeperPolicyTest::simpleName)
        .toList();
    List<String> testNaming = classes(test())
        .stream()
        .filter(PortKeeperPolicyTest::namesTheNativeKernel)
        .map(PortKeeperPolicyTest::simpleName)
        .filter(name -> !name.startsWith(PortKeeperPolicyTest.class.getSimpleName()))
        .toList();
    ClassModel keeper = model(main(), MacOsPortKeeper.class);
    List<String> keeperMethods = keeper.methods()
        .stream()
        .filter(method -> callsTheNativeKernel(invocations(method)))
        .map(method -> method.methodName()
            .stringValue())
        .toList();

    assertThat(mainNaming)
        .containsExactly("MacOsPortKeeper");
    assertThat(testNaming)
        .allMatch(name -> name.split("\\$")[0].endsWith(ENFORCEMENT_TEST));
    assertThat(keeperMethods)
        .containsExactly(WIRING);
    assertThat(keeper.fields())
        .noneMatch(field -> field.fieldType()
            .stringValue()
            .contains(NATIVE_KERNEL));
  }

  @Test
  void portKeeperKernelSignalsOnlyThroughTheToken() {
    List<Method> signalling = Stream.of(PortKeeperKernel.class, PortKeeperEvents.class)
        .flatMap(type -> Arrays.stream(type.getMethods()))
        .filter(method -> method.getName()
            .toLowerCase()
            .contains("signal") || method.getName()
            .toLowerCase()
            .contains("kill"))
        .toList();

    assertThat(signalling)
        .isNotEmpty()
        .allSatisfy(method -> assertThat(method.getParameterTypes())
            .containsExactly(MacOsPortKeeperToken.class, int.class));
  }

  @Test
  void spawnTakesOnlyItsTargetAndNoDescriptorNumbers() {
    List<List<Class<?>>> spawns = Arrays.stream(MacOsPortKeeper.class.getDeclaredMethods())
        .filter(method -> method.getName()
            .equals("spawn"))
        .map(method -> List.of(method.getParameterTypes()))
        .toList();

    assertThat(spawns)
        .containsExactly(List.of(MacOsSessionTarget.class));
  }

  private static boolean namesTheNativeKernel(ClassModel model) {
    return anyEntry(model, entry -> entry instanceof Utf8Entry text && text.stringValue()
        .contains(NATIVE_KERNEL));
  }

  private static boolean callsTheNativeKernel(List<InvokeInstruction> calls) {
    return calls.stream()
        .anyMatch(call -> call.owner()
            .asInternalName()
            .startsWith(NATIVE_KERNEL));
  }

  private static boolean anyEntry(ClassModel model, Predicate<PoolEntry> matching) {
    for (PoolEntry entry : model.constantPool()) {
      if (matching.test(entry)) {
        return true;
      }
    }
    return false;
  }

  private static List<InvokeInstruction> invocations(MethodModel method) {
    return method.code()
        .stream()
        .flatMap(body -> body.elementList()
            .stream())
        .filter(InvokeInstruction.class::isInstance)
        .map(InvokeInstruction.class::cast)
        .toList();
  }

  private static String simpleName(ClassModel model) {
    String name = model.thisClass()
        .asInternalName();
    return name.substring(name.lastIndexOf('/') + 1);
  }

  private static Path main() throws URISyntaxException {
    return classesOf(MacOsPortKeeper.class);
  }

  private static Path test() throws URISyntaxException {
    return classesOf(PortKeeperPolicyTest.class);
  }

  private static Path classesOf(Class<?> type) throws URISyntaxException {
    return Path.of(type.getProtectionDomain()
        .getCodeSource()
        .getLocation()
        .toURI());
  }

  private static ClassModel model(Path classes, Class<?> type) {
    return parsed(classes.resolve(type.getName()
        .replace('.', File.separatorChar) + ".class"));
  }

  private static List<ClassModel> classes(Path classes) throws IOException {
    try (Stream<Path> files = Files.walk(classes)) {
      return files.filter(file -> file.toString()
              .endsWith(".class") && !file.getFileName()
              .toString()
              .equals("module-info.class"))
          .map(PortKeeperPolicyTest::parsed)
          .toList();
    }
  }

  private static ClassModel parsed(Path file) {
    try {
      return ClassFile.of()
          .parse(Files.readAllBytes(file));
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
  }
}
