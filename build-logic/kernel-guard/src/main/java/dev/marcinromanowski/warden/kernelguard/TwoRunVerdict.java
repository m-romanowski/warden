package dev.marcinromanowski.warden.kernelguard;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.classfile.Annotation;
import java.lang.classfile.AnnotationElement;
import java.lang.classfile.AnnotationValue;
import java.lang.classfile.Attributes;
import java.lang.classfile.ClassModel;
import java.lang.classfile.MethodModel;
import java.lang.classfile.attribute.RuntimeVisibleAnnotationsAttribute;
import java.lang.classfile.constantpool.ClassEntry;
import java.lang.constant.ClassDesc;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

public final class TwoRunVerdict {

  static final int PASSED = 0;
  static final int FAILED = 1;
  static final int USAGE = 2;
  static final int NOT_ONCE = 3;
  static final List<String> RUNS = List.of("first", "second");

  private static final ClassDesc CSV_SOURCE = ClassDesc.of("org.junit.jupiter.params.provider.CsvSource");
  private static final ClassDesc VALUE_SOURCE = ClassDesc.of("org.junit.jupiter.params.provider.ValueSource");
  private static final Set<ClassDesc> ARGUMENTS_SOURCES = Set.of(
      ClassDesc.of("org.junit.jupiter.params.provider.ArgumentsSource"),
      ClassDesc.of("org.junit.jupiter.params.provider.ArgumentsSources")
  );
  private static final String PROVIDER_PACKAGE = "org.junit.jupiter.params.provider.";
  private static final String JUNIT_PACKAGE = "org.junit.";
  private static final String KERNEL_TEST = KernelTest.class.getName();
  private static final Set<String> CSV_ELEMENTS_KEEPING_ONE_LEG_PER_VALUE = Set.of(
      "value", "delimiter", "delimiterString", "emptyValue", "nullValues", "quoteCharacter", "ignoreLeadingAndTrailingWhitespace",
      "maxCharsPerColumn"
  );
  private static final Pattern PARAMETERIZED_LEG = Pattern.compile("^([^(]+\\([^)]*\\)) \\[(\\d+)\\]");
  private static final Pattern SINGLE_LEG = Pattern.compile("^([^(\\[]+\\([^)]*\\))");
  private static final ClassDesc NESTED = ClassDesc.of("org.junit.jupiter.api.Nested");
  private static final String JDK_PACKAGE = "java.";
  private static final String CLASSES_DIRECTORY = "/build/classes/";
  private static final String GRADLE_DIRECTORY = "/.gradle/";

  private TwoRunVerdict() {
  }

  enum Outcome {
    RAN,
    SKIPPED,
    FAILED
  }

  record Verdict(int code, List<String> lines) {
  }

  private record Legs(int count, String unkeyable) {

    static Legs keyed(int count) {
      return new Legs(count, "");
    }

    static Legs unkeyable(String why) {
      return new Legs(0, why);
    }
  }

  public static void main(String[] arguments) {
    Verdict verdict = fromArguments(arguments);
    verdict.lines()
        .forEach(System.out::println);
    System.exit(verdict.code());
  }

  static Verdict fromArguments(String[] arguments) {
    if (arguments.length != 3) {
      return new Verdict(USAGE, List.of("usage: TwoRunVerdict <results of the first run> <results of the second run> <tree>"));
    }
    return judge(Path.of(arguments[0]), Path.of(arguments[1]), Path.of(arguments[2]));
  }

  static Verdict judge(Path first, Path second, Path tree) {
    List<String> lines = new ArrayList<>();
    Set<String> declared = new TreeSet<>();
    Set<String> setupGated = GateVerdict.compiledClasses(tree)
        .setupGates()
        .keySet();
    boolean undeclarable;
    try (ClassFileLookup lookup = new ClassFileLookup(classRoots(tree))) {
      undeclarable = false;
      for (String kernelClass : setupGated) {
        undeclarable |= !declare(kernelClass, kernelClass, lookup, declared, lines, new TreeSet<>(), new TreeSet<>());
      }
    }
    if (setupGated.isEmpty()) {
      lines.add("NO SETUP-GATED CLASS under " + tree);
      undeclarable = true;
    }
    List<Map<String, List<Outcome>>> runs = List.of(outcomes(first), outcomes(second));
    boolean failed = false;
    boolean notOnce = undeclarable;
    for (int run = 0; run < runs.size(); run++) {
      if (runs.get(run)
          .isEmpty()) {
        lines.add("NO REPORT from the " + RUNS.get(run) + " run");
        notOnce = true;
      }
    }
    Set<String> legs = new TreeSet<>(declared);
    runs.forEach(run -> legs.addAll(run.keySet()));
    for (String leg : legs) {
      if (!declared.contains(leg)) {
        notOnce = true;
        lines.add("  UNDECLARED " + leg + ", which no declared leg of the compiled classes names");
      }
      List<String> ranIn = new ArrayList<>();
      for (int run = 0; run < runs.size(); run++) {
        List<Outcome> reported = runs.get(run)
            .getOrDefault(leg, List.of(Outcome.SKIPPED));
        Outcome outcome = reported.contains(Outcome.FAILED) ? Outcome.FAILED
            : reported.contains(Outcome.RAN) ? Outcome.RAN : Outcome.SKIPPED;
        if (outcome != Outcome.SKIPPED) {
          ranIn.add(RUNS.get(run));
        }
        if (reported.size() > 1) {
          notOnce |= outcome != Outcome.FAILED;
          lines.add("  AMBIGUOUS KEY " + leg + " in the " + RUNS.get(run) + " run, which " + reported.size() + " testcases name");
        }
        if (outcome == Outcome.FAILED) {
          failed = true;
          lines.add("  FAILED " + leg + " in the " + RUNS.get(run) + " run");
        }
      }
      if (ranIn.size() != 1) {
        notOnce = true;
        lines.add("  RAN " + (ranIn.isEmpty() ? "IN NEITHER RUN " : "IN BOTH RUNS ") + leg);
      }
    }
    lines.add(declared.size() + " declared legs, each of which must run in exactly one of the two runs");
    if (notOnce) {
      return new Verdict(NOT_ONCE, lines);
    }
    return new Verdict(failed ? FAILED : PASSED, lines);
  }

  private static boolean declare(String reportedAs, String className, ClassFileLookup lookup, Set<String> declared, List<String> lines,
      Set<String> seenMethods, Set<String> visited) {
    if (!visited.add(className) || className.startsWith(JDK_PACKAGE)) {
      return true;
    }
    Optional<ClassModel> found = lookup.find(className);
    if (found.isEmpty()) {
      lines.add("NO CLASS FILE for " + className + ", whose legs " + reportedAs + " would declare");
      return false;
    }
    ClassModel model = found.get();
    boolean declarable = true;
    List<Annotation> classAnnotations = annotationsOf(model.findAttribute(Attributes.runtimeVisibleAnnotations()));
    for (Annotation annotation : classAnnotations) {
      if (unreadable(annotation, lookup)) {
        lines.add("  UNDECLARED LEGS " + reportedAs + ", whose class " + className + " carries the annotation "
            + TestMarks.nameOf(annotation) + " the verdict cannot read");
        declarable = false;
      }
    }
    if (classAnnotations.stream()
        .anyMatch(annotation -> TestMarks.marksAClassTemplate(annotation, lookup))) {
      lines.add("  UNDECLARED LEGS " + reportedAs + ", whose class " + className + " is a class template the verdict cannot key");
      declarable = false;
    }
    for (MethodModel method : model.methods()) {
      String signature = signature(method);
      if (!seenMethods.add(signature)) {
        continue;
      }
      Optional<Legs> legs = declaredLegs(method, lookup);
      if (legs.isPresent() && !legs.get()
          .unkeyable()
          .isEmpty()) {
        lines.add("  UNDECLARED LEGS " + reportedAs + "#" + signature + ", " + legs.get()
            .unkeyable());
        declarable = false;
      }
      legs.filter(keyed -> keyed.unkeyable()
              .isEmpty())
          .ifPresent(keyed -> declared.addAll(legNames(reportedAs, signature, keyed.count())));
    }
    Optional<String> superclass = model.superclass()
        .map(entry -> binaryName(entry.asInternalName()));
    if (superclass.isPresent()) {
      declarable &= declare(reportedAs, superclass.get(), lookup, declared, lines, seenMethods, visited);
    }
    for (ClassEntry contract : model.interfaces()) {
      declarable &= declare(reportedAs, binaryName(contract.asInternalName()), lookup, declared, lines, seenMethods, visited);
    }
    for (String nested : nestedTestClasses(model, lookup)) {
      declarable &= declare(nested, nested, lookup, declared, lines, new TreeSet<>(), new TreeSet<>());
    }
    return declarable;
  }

  private static List<String> nestedTestClasses(ClassModel model, ClassFileLookup lookup) {
    String self = binaryName(model.thisClass()
        .asInternalName());
    return model.findAttribute(Attributes.innerClasses())
        .stream()
        .flatMap(inner -> inner.classes()
            .stream())
        .filter(inner -> inner.outerClass()
            .map(outer -> binaryName(outer.asInternalName()).equals(self))
            .orElse(false))
        .map(inner -> binaryName(inner.innerClass()
            .asInternalName()))
        .filter(member -> lookup.find(member)
            .flatMap(nested -> nested.findAttribute(Attributes.runtimeVisibleAnnotations()))
            .stream()
            .flatMap(attribute -> attribute.annotations()
                .stream())
            .anyMatch(annotation -> annotation.classSymbol()
                .equals(NESTED)))
        .toList();
  }

  private static String signature(MethodModel method) {
    StringBuilder signature = new StringBuilder(method.methodName()
        .stringValue()).append('(');
    List<ClassDesc> parameters = method.methodTypeSymbol()
        .parameterList();
    for (int index = 0; index < parameters.size(); index++) {
      if (index > 0) {
        signature.append(", ");
      }
      String name = parameters.get(index)
          .displayName();
      signature.append(name.substring(name.lastIndexOf('$') + 1));
    }
    return signature.append(')')
        .toString();
  }

  private static String binaryName(String internalName) {
    return internalName.replace('/', '.');
  }

  private static List<Path> classRoots(Path tree) {
    try (Stream<Path> paths = Files.walk(tree)) {
      return paths.filter(Files::isDirectory)
          .filter(path -> {
            String text = path.toString()
                .replace('\\', '/');
            Path parent = path.getParent();
            return parent != null && text.contains(CLASSES_DIRECTORY) && !text.contains(GRADLE_DIRECTORY) && parent.getFileName()
                .toString()
                .equals("java") && parent.getParent() != null && parent.getParent()
                .getFileName()
                .toString()
                .equals("classes");
          })
          .sorted()
          .toList();
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
  }

  private static List<String> legNames(String kernelClass, String signature, int count) {
    if (count == 0) {
      return List.of(kernelClass + "#" + signature);
    }
    List<String> names = new ArrayList<>();
    for (int index = 1; index <= count; index++) {
      names.add(kernelClass + "#" + signature + "[" + index + "]");
    }
    return names;
  }

  private static Optional<Legs> declaredLegs(MethodModel method, ClassFileLookup lookup) {
    List<Annotation> annotations = annotationsOf(method.findAttribute(Attributes.runtimeVisibleAnnotations()));
    Optional<Annotation> unread = annotations.stream()
        .filter(annotation -> unreadable(annotation, lookup))
        .findFirst();
    if (unread.isPresent()) {
      return Optional.of(Legs.unkeyable("whose annotation " + TestMarks.nameOf(unread.get()) + " the verdict cannot read"));
    }
    List<Annotation> marks = annotations.stream()
        .filter(annotation -> TestMarks.marksATest(annotation, lookup))
        .toList();
    if (marks.isEmpty()) {
      return Optional.empty();
    }
    if (marks.size() > 1) {
      return Optional.of(Legs.unkeyable("whose marks " + marks.stream()
          .map(TestMarks::nameOf)
          .toList() + " the verdict cannot key together"));
    }
    ClassDesc mark = marks.getFirst()
        .classSymbol();
    if (mark.equals(TestMarks.TEST)) {
      return Optional.of(Legs.keyed(0));
    }
    if (!mark.equals(TestMarks.PARAMETERIZED_TEST)) {
      return Optional.of(Legs.unkeyable("whose mark " + TestMarks.nameOf(marks.getFirst()) + " the verdict cannot key"));
    }
    int count = 0;
    for (Annotation annotation : annotations) {
      if (annotation.classSymbol()
          .equals(VALUE_SOURCE) || annotation.classSymbol()
          .equals(CSV_SOURCE) && keepsOneLegPerValue(annotation)) {
        count += annotation.elements()
            .stream()
            .filter(element -> annotation.classSymbol()
                .equals(VALUE_SOURCE) || element.name()
                .equalsString("value"))
            .map(AnnotationElement::value)
            .mapToInt(value -> value instanceof AnnotationValue.OfArray array ? array.values()
                .size() : 0)
            .sum();
      } else if (suppliesArguments(annotation, lookup)) {
        return Optional.of(Legs.unkeyable("whose source " + TestMarks.nameOf(annotation) + " the verdict cannot key"));
      }
    }
    return Optional.of(count > 0 ? Legs.keyed(count) : Legs.unkeyable("a parameterized test with no value the verdict can key"));
  }

  private static boolean keepsOneLegPerValue(Annotation csv) {
    return csv.elements()
        .stream()
        .allMatch(element -> CSV_ELEMENTS_KEEPING_ONE_LEG_PER_VALUE.contains(element.name()
            .stringValue()));
  }

  private static boolean suppliesArguments(Annotation annotation, ClassFileLookup lookup) {
    return TestMarks.nameOf(annotation)
        .startsWith(PROVIDER_PACKAGE) || TestMarks.carries(annotation, ARGUMENTS_SOURCES, lookup, new TreeSet<>());
  }

  private static boolean unreadable(Annotation annotation, ClassFileLookup lookup) {
    String name = TestMarks.nameOf(annotation);
    return !name.startsWith(JUNIT_PACKAGE) && !name.startsWith(JDK_PACKAGE) && !name.equals(KERNEL_TEST) && lookup.find(name)
        .isEmpty();
  }

  private static List<Annotation> annotationsOf(Optional<RuntimeVisibleAnnotationsAttribute> attribute) {
    return attribute.stream()
        .flatMap(found -> found.annotations()
            .stream())
        .toList();
  }

  private static Map<String, List<Outcome>> outcomes(Path results) {
    Map<String, List<Outcome>> outcomes = new TreeMap<>();
    if (!Files.isDirectory(results)) {
      return outcomes;
    }
    try (Stream<Path> files = Files.walk(results)) {
      for (Path report : files.filter(path -> path.getFileName()
              .toString()
              .matches("TEST-.+\\.xml"))
          .sorted()
          .toList()) {
        outcomesIn(report).forEach((leg, reported) -> outcomes.computeIfAbsent(leg, _ -> new ArrayList<>())
            .addAll(reported));
      }
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
    return outcomes;
  }

  private static Map<String, List<Outcome>> outcomesIn(Path report) {
    Map<String, List<Outcome>> outcomes = new TreeMap<>();
    try {
      DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
      factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
      NodeList cases = factory.newDocumentBuilder()
          .parse(report.toFile())
          .getDocumentElement()
          .getElementsByTagName("testcase");
      for (int index = 0; index < cases.getLength(); index++) {
        Element testCase = (Element) cases.item(index);
        outcomes.computeIfAbsent(testCase.getAttribute("classname") + "#" + leg(testCase.getAttribute("name")),
                _ -> new ArrayList<>())
            .add(outcomeOf(testCase));
      }
    } catch (Exception unreadable) {
      outcomes.put(report.getFileName() + " unreadable: " + unreadable.getMessage(), new ArrayList<>(List.of(Outcome.FAILED)));
    }
    return outcomes;
  }

  private static String leg(String name) {
    Matcher parameterized = PARAMETERIZED_LEG.matcher(name);
    if (parameterized.find()) {
      return parameterized.group(1) + "[" + parameterized.group(2) + "]";
    }
    Matcher single = SINGLE_LEG.matcher(name);
    return single.find() ? single.group(1) : name;
  }

  private static Outcome outcomeOf(Element testCase) {
    if (testCase.getElementsByTagName("failure")
        .getLength() > 0 || testCase.getElementsByTagName("error")
        .getLength() > 0) {
      return Outcome.FAILED;
    }
    return testCase.getElementsByTagName("skipped")
        .getLength() > 0 ? Outcome.SKIPPED : Outcome.RAN;
  }
}
