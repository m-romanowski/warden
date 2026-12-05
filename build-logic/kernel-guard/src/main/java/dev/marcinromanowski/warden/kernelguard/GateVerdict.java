package dev.marcinromanowski.warden.kernelguard;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.classfile.Annotation;
import java.lang.classfile.AnnotationElement;
import java.lang.classfile.AnnotationValue;
import java.lang.classfile.Attributes;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.constant.ClassDesc;
import java.lang.reflect.AccessFlag;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

public final class GateVerdict {

  static final int PASSED = 0;
  static final int FAILED = 1;
  static final int USAGE = 2;
  static final int ABSENT = 3;
  static final List<String> GUEST_PLATFORMS = List.of("LINUX", "MAC");

  private static final ClassDesc KERNEL_TEST = ClassDesc.of(KernelTest.class.getName());
  private static final ClassDesc ENABLED_ON_OS = ClassDesc.of("org.junit.jupiter.api.condition.EnabledOnOs");
  private static final ClassDesc DISABLED_ON_OS = ClassDesc.of("org.junit.jupiter.api.condition.DisabledOnOs");
  private static final String GATE_RESULTS_SUFFIX = "EnforcementGate";
  private static final String BUILD_DIRECTORY = "/build/";
  private static final String CLASSES_DIRECTORY = BUILD_DIRECTORY + "classes/";
  private static final String GRADLE_DIRECTORY = "/.gradle/";

  private GateVerdict() {
  }

  record Verdict(int code, List<String> lines) {
  }

  record SuiteResult(String className, int tests, int skipped, int failures, List<String> failedCases) {
  }

  record OsCondition(Optional<Set<String>> enabledOn, Set<String> disabledOn) {

    boolean runsOn(String platform) {
      return enabledOn.map(platforms -> platforms.contains(platform))
          .orElse(true) && !disabledOn.contains(platform);
    }
  }

  record CompiledClasses(
      Map<String, Set<String>> kernelClasses,
      Map<String, OsCondition> conditions,
      Map<String, String> nestHosts,
      List<String> unreadable
  ) {
  }

  public static void main(String[] arguments) {
    Verdict verdict = fromArguments(arguments);
    verdict.lines()
        .forEach(System.out::println);
    System.exit(verdict.code());
  }

  static Verdict fromArguments(String[] arguments) {
    if (arguments.length < 2 || arguments.length > 3 || !GUEST_PLATFORMS.contains(arguments[1])
        || arguments.length == 3 && !arguments[2].matches("[0-9]{1,3}")) {
      return new Verdict(USAGE, List.of("usage: GateVerdict <tree> " + String.join("|", GUEST_PLATFORMS) + " [gradle-exit]"));
    }
    return judge(Path.of(arguments[0]), arguments.length == 3 ? Integer.parseInt(arguments[2]) : 0, arguments[1]);
  }

  static Verdict judge(Path tree, int gradleExit, String platform) {
    CompiledClasses compiled = compiledClasses(tree);
    Map<String, Set<String>> expected = compiled.kernelClasses();
    Map<String, List<SuiteResult>> reported = gateResults(tree);
    Set<String> projects = new TreeSet<>(expected.keySet());
    projects.addAll(reported.keySet());
    List<String> lines = new ArrayList<>();
    List<String> absent = new ArrayList<>();
    List<String> idle = new ArrayList<>();
    int ran = 0;
    int skipped = 0;
    int failures = 0;
    for (String project : projects) {
      List<SuiteResult> results = reported.getOrDefault(project, List.of());
      int projectRan = results.stream()
          .mapToInt(result -> result.tests() - result.skipped())
          .sum();
      int projectSkipped = results.stream()
          .mapToInt(SuiteResult::skipped)
          .sum();
      int projectFailures = results.stream()
          .mapToInt(SuiteResult::failures)
          .sum();
      ran += projectRan;
      skipped += projectSkipped;
      failures += projectFailures;
      lines.add(String.format("%-34s ran=%d skipped=%d failures=%d", project, projectRan, projectSkipped, projectFailures));
      results.stream()
          .flatMap(result -> result.failedCases()
              .stream()
              .map(name -> "  FAILED " + simpleName(result.className()) + "#" + name))
          .sorted()
          .distinct()
          .forEach(lines::add);
      for (String kernelClass : expected.getOrDefault(project, Set.of())) {
        List<SuiteResult> ofClass = resultsOf(kernelClass, results, compiled.nestHosts());
        OsCondition condition = compiled.conditions()
            .get(kernelClass);
        if (GUEST_PLATFORMS.stream()
            .noneMatch(condition::runsOn)) {
          idle.add(kernelClass);
          lines.add("  NO GUEST RUNS " + kernelClass + ", whose OS condition admits neither "
              + String.join(" nor ", GUEST_PLATFORMS));
        } else if (ofClass.isEmpty()) {
          absent.add(kernelClass);
          lines.add("  ABSENT " + kernelClass + ", which no gate reported on this machine");
        } else if (condition.runsOn(platform) && ofClass.stream()
            .mapToInt(result -> result.tests() - result.skipped() + result.failures())
            .sum() == 0) {
          idle.add(kernelClass);
          lines.add("  NOTHING RAN of " + kernelClass + ", which should run on " + platform);
        }
      }
    }
    lines.add(String.format("%-34s ran=%d skipped=%d failures=%d", "total", ran, skipped, failures));
    compiled.unreadable()
        .forEach(lines::add);
    if (expected.isEmpty()) {
      lines.add("NO KERNEL CLASS FOUND under " + tree);
      return new Verdict(ABSENT, lines);
    }
    if (!absent.isEmpty()) {
      lines.add(absent.size() + " kernel classes no gate reported, so a gate that ran nothing of them reads as green");
      return new Verdict(ABSENT, lines);
    }
    if (!idle.isEmpty()) {
      return new Verdict(ABSENT, lines);
    }
    if (ran == 0) {
      lines.add("NOTHING RAN on this machine, so no gate here proved anything");
      return new Verdict(ABSENT, lines);
    }
    if (failures > 0 || !compiled.unreadable()
        .isEmpty()) {
      return new Verdict(FAILED, lines);
    }
    if (gradleExit != 0) {
      lines.add("gradle exited " + gradleExit + " with no failed case recorded");
      return new Verdict(FAILED, lines);
    }
    return new Verdict(PASSED, lines);
  }

  private static List<SuiteResult> resultsOf(String kernelClass, List<SuiteResult> results, Map<String, String> nestHosts) {
    return results.stream()
        .filter(result -> nestHosts.getOrDefault(result.className(), result.className())
            .equals(kernelClass))
        .toList();
  }

  static CompiledClasses compiledClasses(Path tree) {
    Map<String, Set<String>> found = new TreeMap<>();
    Map<String, OsCondition> conditions = new TreeMap<>();
    Map<String, String> nestHosts = new TreeMap<>();
    List<String> unreadable = new ArrayList<>();
    for (Path classFile : files(tree, path -> path.toString()
        .endsWith(".class"))) {
      String relative = relativeOf(tree, classFile);
      int build = relative.indexOf(BUILD_DIRECTORY);
      if (build < 0 || !relative.startsWith(CLASSES_DIRECTORY, build) || relative.contains(GRADLE_DIRECTORY)) {
        continue;
      }
      try {
        ClassModel model = ClassFile.of()
            .parse(Files.readAllBytes(classFile));
        model.findAttribute(Attributes.nestHost())
            .ifPresent(host -> nestHosts.put(binaryName(model.thisClass()
                .asInternalName()), binaryName(host.nestHost()
                .asInternalName())));
        if (isConcreteTopLevel(model) && declaresKernelTest(model)) {
          String kernelClass = binaryName(model.thisClass()
              .asInternalName());
          found.computeIfAbsent(projectOf(relative.substring(0, build)), _ -> new TreeSet<>())
              .add(kernelClass);
          conditions.put(kernelClass, osConditionOf(model));
        }
      } catch (IOException | RuntimeException failure) {
        unreadable.add("  UNREADABLE " + relative.substring(1) + ": " + failure.getMessage());
      }
    }
    return new CompiledClasses(found, conditions, nestHosts, unreadable);
  }

  private static OsCondition osConditionOf(ClassModel model) {
    Optional<Set<String>> enabledOn = classAnnotation(model, ENABLED_ON_OS).map(GateVerdict::platforms)
        .filter(platforms -> !platforms.isEmpty());
    Set<String> disabledOn = classAnnotation(model, DISABLED_ON_OS)
        .filter(annotation -> elements(annotation, "architectures").isEmpty())
        .map(GateVerdict::platforms)
        .orElse(Set.of());
    return new OsCondition(enabledOn, disabledOn);
  }

  private static Optional<Annotation> classAnnotation(ClassModel model, ClassDesc type) {
    return model.findAttribute(Attributes.runtimeVisibleAnnotations())
        .stream()
        .flatMap(attribute -> attribute.annotations()
            .stream())
        .filter(annotation -> annotation.classSymbol()
            .equals(type))
        .findFirst();
  }

  private static Set<String> platforms(Annotation annotation) {
    Set<String> platforms = new TreeSet<>();
    for (AnnotationValue value : elements(annotation, "value")) {
      if (value instanceof AnnotationValue.OfEnum platform) {
        platforms.add(platform.constantName()
            .stringValue());
      }
    }
    return platforms;
  }

  private static List<AnnotationValue> elements(Annotation annotation, String name) {
    return annotation.elements()
        .stream()
        .filter(element -> element.name()
            .equalsString(name))
        .map(AnnotationElement::value)
        .flatMap(value -> value instanceof AnnotationValue.OfArray array ? array.values()
            .stream() : Stream.of(value))
        .toList();
  }

  private static String binaryName(String internalName) {
    return internalName.replace('/', '.');
  }

  private static boolean isConcreteTopLevel(ClassModel model) {
    return model.findAttribute(Attributes.nestHost())
        .isEmpty()
        && !model.flags()
        .has(AccessFlag.ABSTRACT)
        && !model.flags()
        .has(AccessFlag.INTERFACE);
  }

  private static boolean declaresKernelTest(ClassModel model) {
    return model.findAttribute(Attributes.runtimeVisibleAnnotations())
        .stream()
        .flatMap(attribute -> attribute.annotations()
            .stream())
        .anyMatch(annotation -> annotation.classSymbol()
            .equals(KERNEL_TEST));
  }

  static Map<String, List<SuiteResult>> gateResults(Path tree) {
    Map<String, List<SuiteResult>> found = new TreeMap<>();
    for (Path report : files(tree, GateVerdict::isGateReport)) {
      String relative = relativeOf(tree, report);
      if (relative.contains(GRADLE_DIRECTORY)) {
        continue;
      }
      parse(report).ifPresent(result -> found.computeIfAbsent(
              projectOf(relative.substring(0, relative.indexOf(BUILD_DIRECTORY))),
              _ -> new ArrayList<>()
          )
          .add(result));
    }
    return found;
  }

  private static boolean isGateReport(Path path) {
    Path parent = path.getParent();
    Path results = parent == null ? null : parent.getParent();
    return path.getFileName()
        .toString()
        .matches("TEST-.+\\.xml")
        && parent.getFileName()
        .toString()
        .endsWith(GATE_RESULTS_SUFFIX)
        && results != null
        && results.getFileName()
        .toString()
        .equals("test-results");
  }

  private static Optional<SuiteResult> parse(Path report) {
    try {
      DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
      factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
      Element suite = factory.newDocumentBuilder()
          .parse(report.toFile())
          .getDocumentElement();
      List<String> failed = new ArrayList<>();
      NodeList cases = suite.getElementsByTagName("testcase");
      for (int index = 0; index < cases.getLength(); index++) {
        Element testCase = (Element) cases.item(index);
        if (testCase.getElementsByTagName("failure")
            .getLength() > 0 || testCase.getElementsByTagName("error")
            .getLength() > 0) {
          failed.add(testCase.getAttribute("name"));
        }
      }
      return Optional.of(new SuiteResult(
          suite.getAttribute("name"),
          number(suite, "tests"),
          number(suite, "skipped"),
          number(suite, "failures") + number(suite, "errors"),
          failed
      ));
    } catch (Exception unreadable) {
      String fileName = report.getFileName()
          .toString();
      return Optional.of(new SuiteResult(
          fileName.substring("TEST-".length(), fileName.length() - ".xml".length()),
          0,
          0,
          1,
          List.of("unreadable report: " + unreadable.getMessage())
      ));
    }
  }

  private static int number(Element element, String attribute) {
    String value = element.getAttribute(attribute);
    return value.isEmpty() ? 0 : Integer.parseInt(value);
  }

  private static String relativeOf(Path tree, Path file) {
    return "/" + tree.relativize(file)
        .toString()
        .replace('\\', '/');
  }

  private static String projectOf(String relativeDirectory) {
    String project = relativeDirectory.replaceAll("^/+", "");
    return project.isEmpty() ? "." : project;
  }

  private static String simpleName(String className) {
    return className.substring(className.lastIndexOf('.') + 1);
  }

  private static List<Path> files(Path tree, java.util.function.Predicate<Path> wanted) {
    try (Stream<Path> paths = Files.walk(tree)) {
      return paths.filter(Files::isRegularFile)
          .filter(wanted)
          .sorted()
          .toList();
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }
}
