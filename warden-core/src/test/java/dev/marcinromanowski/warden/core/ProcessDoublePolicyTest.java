package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.Instruction;
import java.lang.classfile.MethodModel;
import java.lang.classfile.Opcode;
import java.lang.classfile.instruction.FieldInstruction;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.reflect.Modifier;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

class ProcessDoublePolicyTest {

  private static final String PROCESS_HANDLE = "java/lang/ProcessHandle";
  private static final Set<String> PID_LOOKUPS = Set.of("of", "current", "allProcesses");
  private static final String TO_HANDLE = "toHandle";
  private static final String TO_HANDLE_TYPE = "()Ljava/lang/ProcessHandle;";
  private static final List<Class<?>> PID_RESOLVING_WRAPPERS = List.of(TerminalBackendProcess.class, PidfdBackendExit.class,
      MacOsSessionProcess.class);

  @Test
  void everyProcessDoubleOfTheTestsAnswersItsOwnHandle() throws IOException, URISyntaxException {
    List<Class<?>> doubles = processDoubles();

    assertThat(doubles)
        .contains(ScriptedProcess.class, StubProcess.class)
        .anyMatch(Class::isAnonymousClass);
    assertThat(doubles)
        .filteredOn(type -> handleDeclaredBy(type) == Process.class)
        .isEmpty();
  }

  @Test
  void everyProcessDoubleWithItsOwnHandleAnswersTheHandleOfTheProcessItWrapsOrOneTheTestsDeclare() throws IOException,
      URISyntaxException {
    Path classes = classesOf(ProcessDouble.class);
    List<Class<?>> ownHandles = processDoubles()
        .stream()
        .filter(type -> handleDeclaredBy(type) == type)
        .toList();

    assertThat(ownHandles)
        .contains(StubProcess.class, ConsumersBackend.class, SeamedKillProcess.class, ReapedProcess.class);
    assertThat(ownHandles)
        .filteredOn(type -> !answersWrappedOrScriptedHandle(model(classes, type.getName()), classes))
        .isEmpty();
  }

  @Test
  void theWrappersThatResolveTheirProcessPidResolveItOnlyThroughPidResolution() throws URISyntaxException {
    Path classes = classesOf(PidResolution.class);

    for (Class<?> wrapper : PID_RESOLVING_WRAPPERS) {
      List<InvokeInstruction> invoked = invocations(model(classes, wrapper.getName()));

      assertThat(invoked)
          .noneMatch(ProcessDoublePolicyTest::isPidLookup)
          .anyMatch(call -> call.owner()
              .asInternalName()
              .equals(PidResolution.class.getName()
                  .replace('.', '/')) && call.name()
              .equalsString("handleOf"));
    }
  }

  @Test
  void stubProcessHandleAnswersItsExitFromTheLivenessItsIsAliveReads() {
    StubProcess process = new StubProcess();
    ProcessHandle handle = process.toHandle();

    boolean exitedWhileAlive = handle.onExit()
        .isDone();
    process.alive = false;

    assertThat(exitedWhileAlive)
        .isFalse();
    assertThat(handle.onExit())
        .isDone();
  }

  private static boolean isPidLookup(InvokeInstruction call) {
    return call.owner()
        .asInternalName()
        .equals(PROCESS_HANDLE) && PID_LOOKUPS.contains(call.name()
        .stringValue());
  }

  private static boolean answersWrappedOrScriptedHandle(ClassModel model, Path classes) {
    List<Instruction> code = model.methods()
        .stream()
        .filter(method -> method.methodName()
            .equalsString(TO_HANDLE) && method.methodType()
            .equalsString(TO_HANDLE_TYPE))
        .flatMap(method -> method.code()
            .stream())
        .flatMap(body -> body.elementList()
            .stream())
        .filter(Instruction.class::isInstance)
        .map(Instruction.class::cast)
        .toList();
    List<Instruction> returned = IntStream.range(1, code.size())
        .filter(at -> code.get(at)
            .opcode() == Opcode.ARETURN)
        .mapToObj(at -> code.get(at - 1))
        .toList();
    return !returned.isEmpty() && returned.stream()
        .allMatch(source -> delegatesToWrappedProcess(source) || readsScriptedHandle(source, classes));
  }

  private static boolean delegatesToWrappedProcess(Instruction source) {
    return source instanceof InvokeInstruction call && call.name()
        .equalsString(TO_HANDLE) && Process.class.isAssignableFrom(unloaded(call.owner()
        .asInternalName()
        .replace('/', '.')));
  }

  private static boolean readsScriptedHandle(Instruction source, Path classes) {
    if (!(source instanceof FieldInstruction field) || field.opcode() != Opcode.GETFIELD) {
      return false;
    }
    String descriptor = field.typeSymbol()
        .descriptorString();
    if (!descriptor.startsWith("L")) {
      return false;
    }
    Class<?> type = unloaded(descriptor.substring(1, descriptor.length() - 1)
        .replace('/', '.'));
    return ProcessHandle.class.isAssignableFrom(type) && declaredIn(type, classes);
  }

  private static boolean declaredIn(Class<?> type, Path classes) {
    try {
      return type.getProtectionDomain()
          .getCodeSource() != null && Path.of(type.getProtectionDomain()
          .getCodeSource()
          .getLocation()
          .toURI())
          .equals(classes);
    } catch (URISyntaxException unreadable) {
      throw new IllegalStateException(unreadable);
    }
  }

  private static List<InvokeInstruction> invocations(ClassModel model) {
    return model.methods()
        .stream()
        .map(MethodModel::code)
        .flatMap(Optional::stream)
        .flatMap(body -> body.elementList()
            .stream())
        .filter(InvokeInstruction.class::isInstance)
        .map(InvokeInstruction.class::cast)
        .toList();
  }

  private static ClassModel model(Path classes, String name) {
    try {
      return ClassFile.of()
          .parse(Files.readAllBytes(classes.resolve(name.replace('.', File.separatorChar) + ".class")));
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
  }

  private static Path classesOf(Class<?> type) throws URISyntaxException {
    return Path.of(type.getProtectionDomain()
        .getCodeSource()
        .getLocation()
        .toURI());
  }

  private static List<String> classNames(Path classes) throws IOException {
    try (Stream<Path> files = Files.walk(classes)) {
      return files.map(classes::relativize)
          .map(Path::toString)
          .filter(name -> name.endsWith(".class") && !name.endsWith("module-info.class"))
          .map(name -> name.substring(0, name.length() - ".class".length())
              .replace(File.separatorChar, '.'))
          .toList();
    }
  }

  private static List<Class<?>> processDoubles() throws IOException, URISyntaxException {
    return classNames(classesOf(ProcessDouble.class))
        .stream()
        .<Class<?>>map(ProcessDoublePolicyTest::unloaded)
        .filter(type -> Process.class.isAssignableFrom(type) && !Modifier.isAbstract(type.getModifiers()))
        .toList();
  }

  private static Class<?> unloaded(String name) {
    try {
      return Class.forName(name, false, ProcessDoublePolicyTest.class.getClassLoader());
    } catch (ClassNotFoundException missing) {
      throw new IllegalStateException(missing);
    }
  }

  private static Class<?> handleDeclaredBy(Class<?> type) {
    try {
      return type.getMethod(TO_HANDLE)
          .getDeclaringClass();
    } catch (NoSuchMethodException missing) {
      throw new IllegalStateException(missing);
    }
  }
}
