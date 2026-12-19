package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.classfile.Attributes;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.FieldModel;
import java.lang.classfile.MethodModel;
import java.lang.classfile.attribute.SignatureAttribute;
import java.lang.classfile.constantpool.MemberRefEntry;
import java.lang.classfile.constantpool.PoolEntry;
import java.lang.classfile.constantpool.Utf8Entry;
import java.lang.reflect.AccessFlag;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

class MacOsTeardownPolicyTest {

  private static final String PACKAGE = "dev/marcinromanowski/warden/core/";
  private static final List<String> HOLD_NAMING = List.of("HeldAddress", "HeldDescriptor", "WildcardHolds", "ListenerDiscovery",
      "ProxyPortHold", "ProxyPortHolds", "SessionHolds", "ControlPlaneMarker");
  private static final Set<String> HOLD_TYPES = Set.of(PACKAGE + "HeldDescriptor", PACKAGE + "HeldAddress",
      PACKAGE + "ProxyPortHolds");
  private static final List<String> BUILDER_MEMBERS = List.of("WildcardHolds#holdAddress", "WildcardHolds#copyOfListener",
      "WildcardHolds#hold", "ListenerDiscovery#copyOf", "ProxyPortHolds#addresses", "ProxyPortHolds#wildcards",
      "ProxyPortHolds#listenerCopy");
  private static final List<String> WIDE_TYPES = List.of("Ljava/lang/Object;", "Ljava/io/Closeable;", "Ljava/lang/AutoCloseable;");
  private static final List<String> COLLECTIONS = List.of("java/util/List", "java/util/Set", "java/util/Collection",
      "java/util/Map", "java/lang/Iterable", "java/util/Optional");

  @Test
  void onlyTheOwnerItsMetadataTheLeaseItselfAndItsMemberlessAcquireResultNameTheLease() throws Exception {
    List<ClassModel> mainClasses = classes(main());

    assertThat(outerNamesOf(main(), entry -> namesClass(entry, MacOsSessionLease.class)))
        .containsExactlyInAnyOrder("MacOsSessionLease", "MacOsLeaseAcquire", "MacOsSessionMetadata", "MacOsSessionOwner");
    assertThat(membersOfTheSealedTypeAndItsResults(mainClasses, MacOsLeaseAcquire.class))
        .containsExactlyInAnyOrder("MacOsSessionLease$Gone#<init>()V private", "MacOsSessionLease$Busy#<init>()V private",
            "MacOsSessionLease$Acquired#<init>(L" + PACKAGE + "MacOsSessionLease;)V private",
            "MacOsSessionLease$Acquired#lease L" + PACKAGE + "MacOsSessionLease; private",
            "MacOsSessionLease$Acquired#lease()L" + PACKAGE + "MacOsSessionLease; package");
  }

  @Test
  void onlyTheHoldBuildersTheSessionHoldsAndTheControlPlaneMarkerNameaHoldType() throws Exception {
    assertThat(outerNamesOf(main(), entry -> namesClass(entry, HeldDescriptor.class) || namesClass(entry, HeldAddress.class)))
        .containsExactlyInAnyOrderElementsOf(HOLD_NAMING);
  }

  @Test
  void holdNamingClassesExposeaHoldOnlyThroughTheBuildersFixedMembersAndNoneThroughaWideType() throws Exception {
    List<ClassModel> mainClasses = classes(main());
    List<String> exposing = new ArrayList<>();
    List<String> wide = new ArrayList<>();
    for (ClassModel model : mainClasses) {
      if (!HOLD_NAMING.contains(outerName(model))) {
        continue;
      }
      for (FieldModel field : model.fields()) {
        if (!field.flags()
            .has(AccessFlag.PRIVATE)) {
          sort(outerName(model) + "#" + field.fieldName()
              .stringValue(), typesOf(field.fieldType()
              .stringValue(), field.findAttribute(Attributes.signature())), exposing, wide);
        }
      }
      for (MethodModel method : model.methods()) {
        if (!method.flags()
            .has(AccessFlag.PRIVATE) && !method.methodName()
            .stringValue()
            .startsWith("<")) {
          sort(outerName(model) + "#" + method.methodName()
              .stringValue(), typesOf(method.methodType()
              .stringValue(), method.findAttribute(Attributes.signature())), exposing, wide);
        }
      }
    }

    assertThat(exposing)
        .containsExactlyInAnyOrderElementsOf(BUILDER_MEMBERS);
    assertThat(wide)
        .isEmpty();
    assertThat(BUILDER_MEMBERS)
        .allSatisfy(member -> assertThat(accessorsOf(mainClasses, member))
            .isNotEmpty()
            .isSubsetOf(HOLD_NAMING));
    assertThat(nonPrivateMethods(mainClasses, SessionHolds.class))
        .containsExactlyInAnyOrder("descriptors", "close", "snapshot");
    assertThat(nonPrivateMethods(mainClasses, ControlPlaneMarker.class))
        .containsExactlyInAnyOrder("hold", "hold", "port", "descriptor", "close");
  }

  private static void sort(String member, String types, List<String> exposing, List<String> wide) {
    if (HOLD_TYPES.stream()
        .anyMatch(type -> types.contains("L" + type + ";") || types.contains("L" + type + "<"))) {
      exposing.add(member);
    }
    if (WIDE_TYPES.stream()
        .anyMatch(types::contains) || types.contains("<*>") || types.contains("<+") || types.contains("<-")
        || rawCollection(types)) {
      wide.add(member);
    }
  }

  private static boolean rawCollection(String types) {
    return COLLECTIONS.stream()
        .anyMatch(collection -> types.contains("L" + collection + ";"));
  }

  private static String typesOf(String descriptor, Optional<SignatureAttribute> signature) {
    return signature.map(generic -> generic.signature()
            .stringValue())
        .orElse(descriptor);
  }

  private static List<String> accessorsOf(List<ClassModel> models, String member) {
    String owner = PACKAGE + member.split("#")[0];
    String name = member.split("#")[1];
    return models.stream()
        .filter(model -> anyEntry(model, entry -> entry instanceof MemberRefEntry reference && reference.owner()
            .asInternalName()
            .equals(owner) && reference.name()
            .equalsString(name)))
        .map(MacOsTeardownPolicyTest::outerName)
        .distinct()
        .toList();
  }

  private static List<String> membersOfTheSealedTypeAndItsResults(List<ClassModel> models, Class<?> sealed) {
    ClassModel sealedModel = models.stream()
        .filter(model -> model.thisClass()
            .asInternalName()
            .equals(internal(sealed)))
        .findFirst()
        .orElseThrow();
    List<String> owners = new ArrayList<>(List.of(internal(sealed)));
    sealedModel.findAttribute(Attributes.permittedSubclasses())
        .orElseThrow()
        .permittedSubclasses()
        .forEach(permitted -> owners.add(permitted.asInternalName()));
    List<String> members = new ArrayList<>();
    for (ClassModel model : models) {
      String owner = model.thisClass()
          .asInternalName();
      if (!owners.contains(owner)) {
        continue;
      }
      String simple = owner.substring(owner.lastIndexOf('/') + 1);
      for (FieldModel field : model.fields()) {
        members.add(simple + "#" + field.fieldName()
            .stringValue() + " " + field.fieldType()
            .stringValue() + " " + access(field.flags()
            .flags()));
      }
      for (MethodModel method : model.methods()) {
        members.add(simple + "#" + method.methodName()
            .stringValue() + method.methodType()
            .stringValue() + " " + access(method.flags()
            .flags()));
      }
    }
    return members;
  }

  private static String access(Set<AccessFlag> flags) {
    return Stream.of(AccessFlag.PUBLIC, AccessFlag.PROTECTED, AccessFlag.PRIVATE)
        .filter(flags::contains)
        .map(flag -> flag.name()
            .toLowerCase(Locale.ROOT))
        .findFirst()
        .orElse("package");
  }

  private static List<String> nonPrivateMethods(List<ClassModel> models, Class<?> type) {
    return models.stream()
        .filter(model -> model.thisClass()
            .asInternalName()
            .equals(internal(type)))
        .flatMap(model -> model.methods()
            .stream())
        .filter(method -> !method.flags()
            .has(AccessFlag.PRIVATE) && !method.methodName()
            .stringValue()
            .startsWith("<"))
        .map(method -> method.methodName()
            .stringValue())
        .toList();
  }

  static boolean namesClass(PoolEntry entry, Class<?> type) {
    String name = internal(type);
    return entry instanceof Utf8Entry text && (text.equalsString(name) || text.stringValue()
        .contains("L" + name + ";") || text.stringValue()
        .contains("L" + name + "<"));
  }

  static List<String> outerNamesOf(Path classes, Predicate<PoolEntry> naming) throws IOException {
    return classes(classes)
        .stream()
        .filter(model -> anyEntry(model, naming))
        .map(MacOsTeardownPolicyTest::outerName)
        .distinct()
        .toList();
  }

  static boolean anyEntry(ClassModel model, Predicate<PoolEntry> matching) {
    for (PoolEntry entry : model.constantPool()) {
      if (matching.test(entry)) {
        return true;
      }
    }
    return false;
  }

  static String outerName(ClassModel model) {
    String name = model.thisClass()
        .asInternalName();
    return name.substring(name.lastIndexOf('/') + 1)
        .split("\\$")[0];
  }

  static String internal(Class<?> type) {
    return type.getName()
        .replace('.', '/');
  }

  static Path main() throws URISyntaxException {
    return classesOf(MacOsSessionLease.class);
  }

  static Path test() throws URISyntaxException {
    return classesOf(MacOsTeardownPolicyTest.class);
  }

  private static Path classesOf(Class<?> type) throws URISyntaxException {
    return Path.of(type.getProtectionDomain()
        .getCodeSource()
        .getLocation()
        .toURI());
  }

  static List<ClassModel> classes(Path classes) throws IOException {
    try (Stream<Path> files = Files.walk(classes)) {
      return files.filter(file -> file.toString()
              .endsWith(".class") && !file.getFileName()
              .toString()
              .equals("module-info.class"))
          .map(MacOsTeardownPolicyTest::parsed)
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
