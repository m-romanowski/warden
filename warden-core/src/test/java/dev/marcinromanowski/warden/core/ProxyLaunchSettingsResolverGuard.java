package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.classfile.Attributes;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.CodeElement;
import java.lang.classfile.Instruction;
import java.lang.classfile.MethodModel;
import java.lang.classfile.Opcode;
import java.lang.classfile.attribute.RecordAttribute;
import java.lang.classfile.attribute.RecordComponentInfo;
import java.lang.classfile.constantpool.MethodHandleEntry;
import java.lang.classfile.constantpool.PoolEntry;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.classfile.instruction.NewObjectInstruction;
import java.lang.classfile.instruction.StackInstruction;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.MethodTypeDesc;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

final class ProxyLaunchSettingsResolverGuard {

  static final String SETTINGS = "dev/marcinromanowski/warden/core/ProxyLaunchSettings";
  static final String DEFAULT_RESOLVER = "dev/marcinromanowski/warden/core/SandboxSocketAddressResolver";
  private static final ClassDesc RESOLVER = ClassDesc.of("dev.marcinromanowski.warden.core.ReportingResolver");
  private static final String CONSTRUCTOR = "<init>";
  private static final int BUILT_FOR_THE_ARGUMENT = 3;

  private ProxyLaunchSettingsResolverGuard() {
  }

  static ResolverGuardScan scan(Path classesOrClassFile) {
    List<String> sites = new ArrayList<>();
    List<String> delegations = new ArrayList<>();
    boolean readTheSettings = false;
    try (Stream<Path> files = Files.walk(classesOrClassFile)) {
      for (Path file : files.filter(path -> path.toString()
              .endsWith(".class"))
          .toList()) {
        ClassModel model = ClassFile.of()
            .parse(Files.readAllBytes(file));
        String owner = model.thisClass()
            .asInternalName();
        Optional<MethodTypeDesc> canonical = Optional.empty();
        if (owner.equals(SETTINGS)) {
          readTheSettings = true;
          canonical = canonicalConstructorOf(model);
        }
        sites.addAll(methodHandlesToTheSettings(model, owner));
        for (MethodModel method : model.methods()) {
          String site = owner + "." + method.methodName()
              .stringValue() + method.methodType()
              .stringValue();
          boolean delegating = owner.equals(SETTINGS) && method.methodName()
              .equalsString(CONSTRUCTOR);
          Optional<MethodTypeDesc> canonicalHere = canonical;
          method.code()
              .ifPresent(code -> judge(code.elementList(), site, delegating, canonicalHere, sites, delegations));
        }
      }
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
    return new ResolverGuardScan(List.copyOf(sites), readTheSettings, List.copyOf(delegations));
  }

  static Path classesOf(Class<?> type) {
    try {
      return Path.of(type.getProtectionDomain()
          .getCodeSource()
          .getLocation()
          .toURI());
    } catch (URISyntaxException unreadable) {
      throw new IllegalStateException(unreadable);
    }
  }

  static Path classFileOf(Class<?> type) {
    String name = type.getName()
        .replace('.', '/');
    Path classes = classesOf(type);
    return classes.resolve(name + ".class");
  }

  private static void judge(List<CodeElement> elements, String site, boolean delegating, Optional<MethodTypeDesc> canonical,
      List<String> sites, List<String> delegations) {
    List<Instruction> instructions = elements.stream()
        .filter(Instruction.class::isInstance)
        .map(Instruction.class::cast)
        .toList();
    boolean buildsTheSettings = instructions.stream()
        .anyMatch(instruction -> instruction instanceof NewObjectInstruction created && created.className()
            .asInternalName()
            .equals(SETTINGS));
    for (int at = 0; at < instructions.size(); at++) {
      if (!(instructions.get(at) instanceof InvokeInstruction invoked) || !buildsTheSettings(invoked)) {
        continue;
      }
      MethodTypeDesc type = invoked.typeSymbol();
      if (delegating && !buildsTheSettings && canonical.isPresent() && canonical.get()
          .equals(type)) {
        delegations.add(site + " -> " + type.descriptorString());
        continue;
      }
      int resolverAt = resolverParameter(type);
      if (resolverAt < 0) {
        continue;
      }
      if (resolverAt != type.parameterCount() - 1 || !builtForTheArgument(instructions, at)) {
        sites.add(site);
      }
    }
  }

  private static boolean buildsTheSettings(InvokeInstruction invoked) {
    return invoked.owner()
        .asInternalName()
        .equals(SETTINGS) && invoked.name()
        .equalsString(CONSTRUCTOR);
  }

  private static int resolverParameter(MethodTypeDesc type) {
    for (int parameter = 0; parameter < type.parameterCount(); parameter++) {
      if (type.parameterType(parameter)
          .equals(RESOLVER)) {
        return parameter;
      }
    }
    return -1;
  }

  private static boolean builtForTheArgument(List<Instruction> instructions, int invokedAt) {
    if (invokedAt < BUILT_FOR_THE_ARGUMENT) {
      return false;
    }
    return instructions.get(invokedAt - 3) instanceof NewObjectInstruction created && created.className()
        .asInternalName()
        .equals(DEFAULT_RESOLVER)
        && instructions.get(invokedAt - 2) instanceof StackInstruction duplicated && duplicated.opcode() == Opcode.DUP
        && instructions.get(invokedAt - 1) instanceof InvokeInstruction built && built.owner()
        .asInternalName()
        .equals(DEFAULT_RESOLVER) && built.name()
        .equalsString(CONSTRUCTOR) && built.typeSymbol()
        .parameterCount() == 0;
  }

  private static List<String> methodHandlesToTheSettings(ClassModel model, String owner) {
    List<String> handles = new ArrayList<>();
    for (PoolEntry entry : model.constantPool()) {
      if (entry instanceof MethodHandleEntry handle && handle.reference()
          .owner()
          .asInternalName()
          .equals(SETTINGS) && handle.reference()
          .name()
          .equalsString(CONSTRUCTOR)) {
        handles.add(owner + " method handle " + handle.reference()
            .type()
            .stringValue());
      }
    }
    return handles;
  }

  private static Optional<MethodTypeDesc> canonicalConstructorOf(ClassModel model) {
    return model.findAttribute(Attributes.record())
        .map(RecordAttribute::components)
        .map(components -> MethodTypeDesc.of(ConstantDescs.CD_void, components.stream()
            .map(RecordComponentInfo::descriptorSymbol)
            .toArray(ClassDesc[]::new)));
  }
}
