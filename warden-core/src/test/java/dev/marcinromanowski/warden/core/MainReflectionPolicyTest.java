package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.MacOsTeardownPolicyTest.classes;
import static dev.marcinromanowski.warden.core.MacOsTeardownPolicyTest.internal;
import static dev.marcinromanowski.warden.core.MacOsTeardownPolicyTest.main;
import static org.assertj.core.api.Assertions.assertThat;

import java.lang.classfile.ClassModel;
import java.lang.classfile.constantpool.MemberRefEntry;
import java.lang.classfile.constantpool.PoolEntry;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

class MainReflectionPolicyTest {

  private static final List<String> REFLECTIVE_OWNERS = List.of("java/lang/invoke/MethodHandles",
      "java/lang/invoke/MethodHandles$Lookup");
  private static final String REFLECTION_PACKAGE = "java/lang/reflect/";
  private static final List<String> REFLECTIVE_CLASS_MEMBERS = List.of("forName", "getDeclared", "getMethod", "getField",
      "getConstructor", "getRecordComponents", "getEnclosing", "newInstance");
  private static final List<String> REFLECTIVE_LOADER_MEMBERS = List.of("loadClass", "findClass", "defineClass");

  @Test
  void mainReflectsOnlyThroughTheExactMembersOfItsTwoExistingSites() throws Exception {
    Map<String, Set<String>> reflecting = new TreeMap<>();
    for (ClassModel model : classes(main())) {
      Set<String> members = reflectiveMembersOf(model);
      if (!members.isEmpty()) {
        reflecting.put(model.thisClass()
            .asInternalName(), members);
      }
    }

    assertThat(reflecting)
        .isEqualTo(Map.of(internal(LinuxSessionEnds.class), Set.of(
                "java/lang/invoke/MethodHandles.lookup()Ljava/lang/invoke/MethodHandles$Lookup;",
                "java/lang/invoke/MethodHandles$Lookup.ensureInitialized(Ljava/lang/Class;)Ljava/lang/Class;"),
            internal(ProxyClassPreload.class), Set.of(
                "java/lang/Class.forName(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;")));
  }

  private static Set<String> reflectiveMembersOf(ClassModel model) {
    Set<String> members = new TreeSet<>();
    for (PoolEntry entry : model.constantPool()) {
      if (entry instanceof MemberRefEntry member && reflective(member)) {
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
    return owner.startsWith(REFLECTION_PACKAGE) || REFLECTIVE_OWNERS.contains(owner) || owner.equals("java/lang/Class")
        && REFLECTIVE_CLASS_MEMBERS.stream()
        .anyMatch(name::startsWith) || owner.equals("java/lang/ClassLoader") && REFLECTIVE_LOADER_MEMBERS.contains(name);
  }
}
