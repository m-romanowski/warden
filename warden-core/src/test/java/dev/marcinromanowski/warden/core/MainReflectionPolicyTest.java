package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.MacOsTeardownPolicyTest.classes;
import static dev.marcinromanowski.warden.core.MacOsTeardownPolicyTest.internal;
import static dev.marcinromanowski.warden.core.MacOsTeardownPolicyTest.main;
import static org.assertj.core.api.Assertions.assertThat;

import java.lang.classfile.ClassModel;
import java.lang.classfile.constantpool.MemberRefEntry;
import java.lang.classfile.constantpool.PoolEntry;
import java.lang.classfile.constantpool.StringEntry;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Predicate;
import org.junit.jupiter.api.Test;

class MainReflectionPolicyTest {

  private static final List<String> REFLECTIVE_PACKAGES = List.of("java/lang/reflect/", "java/lang/invoke/", "java/lang/constant/");
  private static final List<String> JAVAC_BOOTSTRAPS = List.of("java/lang/invoke/LambdaMetafactory",
      "java/lang/invoke/StringConcatFactory", "java/lang/runtime/ObjectMethods", "java/lang/runtime/SwitchBootstraps");
  private static final List<String> REFLECTIVE_CLASS_MEMBERS = List.of("forName", "getDeclared", "getMethod", "getField",
      "getConstructor", "getRecordComponents", "getEnclosing", "newInstance");
  private static final List<String> REFLECTIVE_LOADER_MEMBERS = List.of("loadClass", "findClass", "defineClass");
  private static final Set<String> FSTAT_SYMBOLS = Set.of("fstat", "fstat$INODE64");
  private static final String HANDLE = "java/lang/invoke/MethodHandle.";
  private static final String VAR_HANDLE = "java/lang/invoke/VarHandle.";
  private static final String SEGMENT = "Ljava/lang/foreign/MemorySegment;";
  private static final String INVOKE_WITH_ARGUMENTS = HANDLE + "invokeWithArguments([Ljava/lang/Object;)Ljava/lang/Object;";
  private static final String READ_INT = VAR_HANDLE + "get(" + SEGMENT + "J)I";
  private static final Set<String> CONSTANT_SWITCH = Set.of("java/lang/constant/ClassDesc.of(Ljava/lang/String;)"
      + "Ljava/lang/constant/ClassDesc;", "java/lang/invoke/ConstantBootstraps.invoke(Ljava/lang/invoke/MethodHandles$Lookup;"
      + "Ljava/lang/String;Ljava/lang/Class;Ljava/lang/invoke/MethodHandle;[Ljava/lang/Object;)Ljava/lang/Object;");

  @Test
  void mainReflectsOrInvokesaHandleOnlyThroughTheExactMembersOfItsExistingSites() throws Exception {
    assertThat(membersByClass(MainReflectionPolicyTest::reflective))
        .isEqualTo(new TreeMap<>(Map.ofEntries(
            Map.entry(internal(AppArmorGlobTranslator.class), CONSTANT_SWITCH),
            Map.entry(internal(ErrnoCalls.class), Set.of(INVOKE_WITH_ARGUMENTS, READ_INT)),
            Map.entry(internal(FfmHoldSocketBinding.class), Set.of(INVOKE_WITH_ARGUMENTS, READ_INT)),
            Map.entry(internal(FfmPidfdBinding.class), Set.of(VAR_HANDLE + "get(" + SEGMENT + "J)S",
                VAR_HANDLE + "set(" + SEGMENT + "JI)V", VAR_HANDLE + "set(" + SEGMENT + "JS)V")),
            Map.entry(internal(FfmStatfsBinding.class), Set.of(VAR_HANDLE + "get(" + SEGMENT + "J)J")),
            Map.entry(internal(LinuxNativeTerminalGroup.class), exact("(I)I", "(JII)J", "(JII" + SEGMENT + "I)J")),
            Map.entry(internal(LinuxSessionEnds.class), Set.of(
                "java/lang/invoke/MethodHandles.lookup()Ljava/lang/invoke/MethodHandles$Lookup;",
                "java/lang/invoke/MethodHandles$Lookup.ensureInitialized(Ljava/lang/Class;)Ljava/lang/Class;")),
            Map.entry(internal(MacOsNativeProcessAccess.class), exact("(II" + SEGMENT + "I)I", "(" + SEGMENT + "I)I",
                "(" + SEGMENT + "IIJ" + SEGMENT + "I)I", "(" + SEGMENT + "I" + SEGMENT + "I)I",
                "(" + SEGMENT + "I" + SEGMENT + "I" + SEGMENT + ")I", "(" + SEGMENT + SEGMENT + SEGMENT + SEGMENT + "J)I")),
            Map.entry(nativePortKeeper("Events"), exact("(" + SEGMENT + ")I", "(" + SEGMENT + "I)I",
                "(" + SEGMENT + "I" + SEGMENT + "I" + SEGMENT + "II" + SEGMENT + ")I")),
            Map.entry(nativePortKeeper("Kernel"), exact("(" + SEGMENT + ")I", "(" + SEGMENT + "I)I",
                "(" + SEGMENT + "III" + SEGMENT + "I)I", "(" + SEGMENT + "IIJ" + SEGMENT + "I)I",
                "(" + SEGMENT + "I" + SEGMENT + "I)I", "(" + SEGMENT + "I" + SEGMENT + "IS)I", "(" + SEGMENT + SEGMENT + ")I",
                "(" + SEGMENT + SEGMENT + "I" + SEGMENT + SEGMENT + SEGMENT + "J)I",
                "(" + SEGMENT + SEGMENT + SEGMENT + SEGMENT + SEGMENT + SEGMENT + ")I", "(" + SEGMENT + "S)I")),
            Map.entry(internal(NetlinkCalls.class), Set.of(INVOKE_WITH_ARGUMENTS, READ_INT)),
            Map.entry(internal(ProcessUid.class), exact("()I")),
            Map.entry(internal(ProxyClassPreload.class), Set.of(
                "java/lang/Class.forName(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;")),
            Map.entry(internal(ResolvedDenySpellings.class), CONSTANT_SWITCH),
            Map.entry(internal(SeatbeltGlobTranslator.class), CONSTANT_SWITCH))));
  }

  @Test
  void onlyTheStatLayoutNamesTheFstatSymbols() throws Exception {
    assertThat(classes(main())
        .stream()
        .filter(model -> MacOsTeardownPolicyTest.anyEntry(model, entry -> entry instanceof StringEntry text && FSTAT_SYMBOLS.contains(
            text.stringValue())))
        .map(MacOsTeardownPolicyTest::outerName)
        .distinct()
        .toList())
        .containsExactly("MacOsStatLayout");
  }

  @Test
  void onlyTheNativeCallClassesLinkaDowncall() throws Exception {
    assertThat(membersByClass(member -> member.owner()
        .asInternalName()
        .equals("java/lang/foreign/Linker"))
        .keySet())
        .containsExactly(internal(ErrnoCalls.class), internal(FfmHoldSocketBinding.class), internal(LinuxPidfdCalls.class),
            internal(MacOsProcessCalls.class), internal(NetlinkCalls.class), internal(ProcessUid.class));
  }

  private static String nativePortKeeper(String suffix) {
    String own = internal(MainReflectionPolicyTest.class);
    return own.substring(0, own.lastIndexOf('/') + 1) + "NativePortKeeper" + suffix;
  }

  private static Set<String> exact(String... descriptors) {
    Set<String> members = new TreeSet<>();
    for (String descriptor : descriptors) {
      members.add(HANDLE + "invokeExact" + descriptor);
    }
    return members;
  }

  private static Map<String, Set<String>> membersByClass(Predicate<MemberRefEntry> wanted) throws Exception {
    Map<String, Set<String>> byClass = new TreeMap<>();
    for (ClassModel model : classes(main())) {
      Set<String> members = membersOf(model, wanted);
      if (!members.isEmpty()) {
        byClass.put(model.thisClass()
            .asInternalName(), members);
      }
    }
    return byClass;
  }

  private static Set<String> membersOf(ClassModel model, Predicate<MemberRefEntry> wanted) {
    Set<String> members = new TreeSet<>();
    for (PoolEntry entry : model.constantPool()) {
      if (entry instanceof MemberRefEntry member && wanted.test(member)) {
        members.add(member.owner()
            .asInternalName() + "." + member.name()
            .stringValue() + member.type()
            .stringValue());
      }
    }
    return members;
  }

  private static boolean reflective(MemberRefEntry member) {
    String owner = member.owner()
        .asInternalName();
    String name = member.name()
        .stringValue();
    return REFLECTIVE_PACKAGES.stream()
        .anyMatch(owner::startsWith) && !JAVAC_BOOTSTRAPS.contains(owner) || owner.equals("java/lang/Class")
        && REFLECTIVE_CLASS_MEMBERS.stream()
        .anyMatch(name::startsWith) || owner.equals("java/lang/ClassLoader") && REFLECTIVE_LOADER_MEMBERS.contains(name);
  }
}
