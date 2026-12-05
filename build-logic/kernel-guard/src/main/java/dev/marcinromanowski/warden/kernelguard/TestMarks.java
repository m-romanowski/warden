package dev.marcinromanowski.warden.kernelguard;

import java.lang.classfile.Annotation;
import java.lang.classfile.Attributes;
import java.lang.constant.ClassDesc;
import java.util.Set;
import java.util.TreeSet;

final class TestMarks {

  static final ClassDesc TEST = ClassDesc.of("org.junit.jupiter.api.Test");
  static final ClassDesc PARAMETERIZED_TEST = ClassDesc.of("org.junit.jupiter.params.ParameterizedTest");

  private static final Set<ClassDesc> METHOD_MARKS = Set.of(
      TEST,
      PARAMETERIZED_TEST,
      ClassDesc.of("org.junit.jupiter.api.RepeatedTest"),
      ClassDesc.of("org.junit.jupiter.api.TestFactory"),
      ClassDesc.of("org.junit.jupiter.api.TestTemplate")
  );
  private static final Set<ClassDesc> CLASS_MARKS = Set.of(
      ClassDesc.of("org.junit.jupiter.api.ClassTemplate"),
      ClassDesc.of("org.junit.jupiter.params.ParameterizedClass")
  );

  private TestMarks() {
  }

  static boolean marksATest(Annotation annotation, ClassFileLookup lookup) {
    return carries(annotation, METHOD_MARKS, lookup, new TreeSet<>());
  }

  static boolean marksAClassTemplate(Annotation annotation, ClassFileLookup lookup) {
    return carries(annotation, CLASS_MARKS, lookup, new TreeSet<>());
  }

  static boolean carries(Annotation annotation, Set<ClassDesc> marks, ClassFileLookup lookup, Set<String> visited) {
    if (marks.contains(annotation.classSymbol())) {
      return true;
    }
    String name = nameOf(annotation);
    return visited.add(name) && lookup.find(name)
        .flatMap(model -> model.findAttribute(Attributes.runtimeVisibleAnnotations()))
        .stream()
        .flatMap(attribute -> attribute.annotations()
            .stream())
        .anyMatch(meta -> carries(meta, marks, lookup, visited));
  }

  static String nameOf(Annotation annotation) {
    String descriptor = annotation.classSymbol()
        .descriptorString();
    return descriptor.substring(1, descriptor.length() - 1)
        .replace('/', '.');
  }
}
