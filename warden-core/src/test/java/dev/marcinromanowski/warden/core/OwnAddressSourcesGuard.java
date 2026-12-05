package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.Instruction;
import java.lang.classfile.MethodModel;
import java.lang.classfile.Opcode;
import java.lang.classfile.constantpool.MethodHandleEntry;
import java.lang.classfile.constantpool.PoolEntry;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.classfile.instruction.NewObjectInstruction;
import java.lang.classfile.instruction.StackInstruction;
import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

final class OwnAddressSourcesGuard {

  static final String PACKAGE = "dev/marcinromanowski/warden/core/";
  static final String SOURCES = PACKAGE + "OwnAddressSources";
  static final String RESOLVER = PACKAGE + "SandboxSocketAddressResolver";
  static final String CHECK = PACKAGE + "OwnAddressCheck";
  static final List<String> REAL_SOURCES = List.of(PACKAGE + "NetlinkRouteLookup", PACKAGE + "SystemInterfaceAddresses",
      PACKAGE + "SystemUdpSourceProbe");
  private static final ClassDesc SOURCES_TYPE = ClassDesc.ofInternalName(SOURCES);
  private static final Set<String> GUARDED = Set.of(SOURCES, RESOLVER, CHECK);
  private static final String CONSTRUCTOR = "<init>";
  private static final String FACTORY = "ofThisMachine";
  private static final int TRIPLET = 3;

  private OwnAddressSourcesGuard() {
  }

  static OwnAddressSourcesScan scan(Path classesOrClassFile) {
    List<String> sites = new ArrayList<>();
    List<String> compliant = new ArrayList<>();
    List<String> read = new ArrayList<>();
    try (Stream<Path> files = Files.walk(classesOrClassFile)) {
      for (Path file : files.filter(path -> path.toString()
              .endsWith(".class"))
          .toList()) {
        ClassModel model = ClassFile.of()
            .parse(Files.readAllBytes(file));
        String owner = model.thisClass()
            .asInternalName();
        if (GUARDED.contains(owner)) {
          read.add(owner);
        }
        sites.addAll(methodHandles(model, owner));
        for (MethodModel method : model.methods()) {
          String site = owner + "." + method.methodName()
              .stringValue() + method.methodType()
              .stringValue();
          boolean insideTheResolversConstructor = owner.equals(RESOLVER) && method.methodName()
              .equalsString(CONSTRUCTOR);
          method.code()
              .ifPresent(code -> judge(code.elementList()
                  .stream()
                  .filter(Instruction.class::isInstance)
                  .map(Instruction.class::cast)
                  .toList(), site, insideTheResolversConstructor, sites, compliant));
        }
      }
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
    return new OwnAddressSourcesScan(List.copyOf(sites), List.copyOf(compliant), List.copyOf(read));
  }

  private static void judge(List<Instruction> instructions, String site, boolean insideTheResolversConstructor, List<String> sites,
      List<String> compliant) {
    for (int at = 0; at < instructions.size(); at++) {
      if (!(instructions.get(at) instanceof InvokeInstruction invoked) || !invoked.name()
          .equalsString(CONSTRUCTOR) || invoked.opcode() != Opcode.INVOKESPECIAL) {
        continue;
      }
      String target = invoked.owner()
          .asInternalName();
      MethodTypeDesc type = invoked.typeSymbol();
      boolean judged = target.equals(SOURCES) || target.equals(CHECK) || target.equals(RESOLVER) && takesSources(type);
      if (!judged) {
        continue;
      }
      boolean passes = switch (target) {
        case SOURCES -> buildsTheRealSources(instructions, at);
        case CHECK -> insideTheResolversConstructor;
        default -> lastParameterIsTheSources(type) && callsTheFactory(instructions, at - 1);
      };
      List<String> judgedInto = passes ? compliant : sites;
      judgedInto.add(site + " -> " + target + type.descriptorString());
    }
  }

  private static boolean lastParameterIsTheSources(MethodTypeDesc type) {
    ClassDesc last = type.parameterType(type.parameterCount() - 1);
    return last.equals(SOURCES_TYPE);
  }

  private static boolean takesSources(MethodTypeDesc type) {
    return type.parameterList()
        .contains(SOURCES_TYPE);
  }

  private static boolean buildsTheRealSources(List<Instruction> instructions, int invokedAt) {
    int first = invokedAt - TRIPLET * REAL_SOURCES.size();
    if (first < 0) {
      return false;
    }
    for (int source = 0; source < REAL_SOURCES.size(); source++) {
      if (!builtFresh(instructions, first + TRIPLET * source, REAL_SOURCES.get(source))) {
        return false;
      }
    }
    return true;
  }

  private static boolean builtFresh(List<Instruction> instructions, int at, String type) {
    return instructions.get(at) instanceof NewObjectInstruction created && created.className()
        .asInternalName()
        .equals(type)
        && instructions.get(at + 1) instanceof StackInstruction duplicated && duplicated.opcode() == Opcode.DUP
        && instructions.get(at + 2) instanceof InvokeInstruction built && built.owner()
        .asInternalName()
        .equals(type) && built.name()
        .equalsString(CONSTRUCTOR) && built.typeSymbol()
        .parameterCount() == 0;
  }

  private static boolean callsTheFactory(List<Instruction> instructions, int at) {
    return at >= 0 && instructions.get(at) instanceof InvokeInstruction called && called.opcode() == Opcode.INVOKESTATIC
        && called.owner()
        .asInternalName()
        .equals(SOURCES) && called.name()
        .equalsString(FACTORY) && called.typeSymbol()
        .parameterCount() == 0;
  }

  private static List<String> methodHandles(ClassModel model, String owner) {
    List<String> handles = new ArrayList<>();
    for (PoolEntry entry : model.constantPool()) {
      if (entry instanceof MethodHandleEntry handle && GUARDED.contains(handle.reference()
          .owner()
          .asInternalName()) && handle.reference()
          .name()
          .equalsString(CONSTRUCTOR)) {
        handles.add(owner + " method handle " + handle.reference()
            .owner()
            .asInternalName() + handle.reference()
            .type()
            .stringValue());
      }
    }
    return handles;
  }
}
