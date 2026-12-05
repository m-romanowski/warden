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
import java.util.Collection;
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
  private static final ClassDesc TAG = ClassDesc.of("org.junit.jupiter.api.Tag");
  private static final ClassDesc TAGS = ClassDesc.of("org.junit.jupiter.api.Tags");
  private static final String OBJECT = "java.lang.Object";
  public static final String SESSION_SWEEP = "session-sweep";
  public static final String OWN_ADDRESS_SETUP = "own-address-setup";
  public static final String THE_KERNEL_GATE = "";
  private static final Set<String> OWN_GATE_TAGS = Set.of(SESSION_SWEEP, OWN_ADDRESS_SETUP);
  private static final Map<String, String> GATES_WITH_A_SETUP = Map.of(OWN_ADDRESS_SETUP, "ownAddressEnforcementGate");
  private static final Map<String, String> PLATFORMS_THAT_SET_UP = Map.of("ownAddressEnforcementGate", "LINUX");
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
      Map<String, String> setupGates,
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
        String setupGate = compiled.setupGates()
            .get(kernelClass);
        if (setupGate != null && ofClass.isEmpty() && !platform.equals(PLATFORMS_THAT_SET_UP.get(setupGate))) {
          lines.add("  SETUP GATED " + kernelClass + ", which only " + setupGate + " runs, with its setup");
        } else if (setupGate != null && ofClass.isEmpty()) {
          absent.add(kernelClass);
          lines.add("  ABSENT " + kernelClass + ", which " + setupGate + " runs on " + platform + " with its setup, and no run of it"
              + " reported it");
        } else if (GUEST_PLATFORMS.stream()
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
    Set<Path> roots = new TreeSet<>();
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
        String internalName = model.thisClass()
            .asInternalName();
        rootOf(classFile, internalName).ifPresent(roots::add);
        if (isConcreteTopLevel(model) && declaresKernelTest(model)) {
          String kernelClass = binaryName(internalName);
          found.computeIfAbsent(projectOf(relative.substring(0, build)), _ -> new TreeSet<>())
              .add(kernelClass);
          conditions.put(kernelClass, osConditionOf(model));
        }
      } catch (IOException | RuntimeException failure) {
        unreadable.add("  UNREADABLE " + relative.substring(1) + ": " + failure.getMessage());
      }
    }
    Map<String, String> setupGates = new TreeMap<>();
    try (ClassFileLookup lookup = new ClassFileLookup(roots)) {
      for (String kernelClass : conditions.keySet()) {
        tagsOf(kernelClass, lookup, new TreeSet<>()).stream()
            .filter(GATES_WITH_A_SETUP::containsKey)
            .findFirst()
            .ifPresent(tag -> setupGates.put(kernelClass, GATES_WITH_A_SETUP.get(tag)));
      }
    }
    return new CompiledClasses(found, conditions, setupGates, nestHosts, unreadable);
  }

  public interface TestSelection {

    TestSelection EVERY_TEST = new TestSelection() {

      @Override
      public boolean selectsClass(String className) {
        return true;
      }

      @Override
      public boolean selectsMethod(String className, String methodName) {
        return true;
      }
    };

    boolean selectsClass(String className);

    boolean selectsMethod(String className, String methodName);
  }

  public static List<String> dueClasses(
      Collection<Path> classesDirectories,
      Collection<Path> classpath,
      String platform,
      String gateTag,
      TestSelection selection
  ) {
    Map<String, ClassModel> classes = classesIn(classesDirectories);
    Map<String, String> nestHosts = nestHostsOf(classes);
    List<Path> searched = new ArrayList<>(classesDirectories);
    searched.addAll(classpath);
    try (ClassFileLookup lookup = new ClassFileLookup(searched)) {
      return classes.values()
          .stream()
          .filter(model -> isConcreteTopLevel(model) && declaresKernelTest(model) && osConditionOf(model).runsOn(platform))
          .filter(model -> belongsTo(gateTag, tagsOf(binaryName(model.thisClass()
              .asInternalName()), lookup, new TreeSet<>())))
          .filter(model -> isSelected(model, nestHosts, lookup, selection))
          .map(model -> binaryName(model.thisClass()
              .asInternalName()))
          .sorted()
          .toList();
    }
  }

  public static List<String> idleDueClasses(
      Collection<Path> classesDirectories,
      Collection<Path> classpath,
      Path results,
      String platform,
      String gateTag,
      TestSelection selection
  ) {
    Map<String, String> nestHosts = nestHostsOf(classesIn(classesDirectories));
    List<SuiteResult> reported = Files.isDirectory(results) ? files(results, path -> path.getFileName()
        .toString()
        .matches("TEST-.+\\.xml")).stream()
        .map(GateVerdict::parse)
        .flatMap(Optional::stream)
        .toList() : List.of();
    return dueClasses(classesDirectories, classpath, platform, gateTag, selection).stream()
        .filter(kernelClass -> resultsOf(kernelClass, reported, nestHosts).stream()
            .mapToInt(result -> result.tests() - result.skipped() + result.failures())
            .sum() == 0)
        .toList();
  }

  private static Optional<Path> rootOf(Path classFile, String internalName) {
    if (!classFile.endsWith(internalName + ".class")) {
      return Optional.empty();
    }
    Path root = classFile;
    for (int segment = 0; segment < internalName.split("/").length && root != null; segment++) {
      root = root.getParent();
    }
    return Optional.ofNullable(root);
  }

  private static boolean belongsTo(String gateTag, Set<String> tags) {
    if (gateTag.equals(THE_KERNEL_GATE)) {
      return tags.stream()
          .noneMatch(OWN_GATE_TAGS::contains);
    }
    return tags.contains(gateTag);
  }

  private static Map<String, ClassModel> classesIn(Collection<Path> classesDirectories) {
    Map<String, ClassModel> classes = new TreeMap<>();
    for (Path directory : classesDirectories) {
      if (Files.isDirectory(directory)) {
        for (Path classFile : files(directory, path -> path.toString()
            .endsWith(".class"))) {
          ClassModel model = readClass(classFile);
          classes.put(binaryName(model.thisClass()
              .asInternalName()), model);
        }
      }
    }
    return classes;
  }

  private static Map<String, String> nestHostsOf(Map<String, ClassModel> classes) {
    Map<String, String> nestHosts = new TreeMap<>();
    classes.forEach((name, model) -> model.findAttribute(Attributes.nestHost())
        .ifPresent(host -> nestHosts.put(name, binaryName(host.nestHost()
            .asInternalName()))));
    return nestHosts;
  }

  private static boolean isSelected(
      ClassModel kernelClass,
      Map<String, String> nestHosts,
      ClassFileLookup lookup,
      TestSelection selection
  ) {
    String host = binaryName(kernelClass.thisClass()
        .asInternalName());
    List<String> members = new ArrayList<>();
    members.add(host);
    nestHosts.forEach((member, memberHost) -> {
      if (memberHost.equals(host)) {
        members.add(member);
      }
    });
    Set<String> methods = new TreeSet<>();
    members.forEach(member -> methodsOf(member, lookup, methods, new TreeSet<>()));
    return members.stream()
        .anyMatch(member -> selection.selectsClass(member) || methods.stream()
            .anyMatch(method -> selection.selectsMethod(member, method)));
  }

  private static void methodsOf(String className, ClassFileLookup lookup, Set<String> methods, Set<String> visited) {
    if (!visited.add(className)) {
      return;
    }
    lookup.find(className)
        .ifPresent(model -> {
          model.methods()
              .stream()
              .filter(method -> method.findAttribute(Attributes.runtimeVisibleAnnotations())
                  .stream()
                  .flatMap(attribute -> attribute.annotations()
                      .stream())
                  .anyMatch(annotation -> TestMarks.marksATest(annotation, lookup)))
              .forEach(method -> methods.add(method.methodName()
                  .stringValue()));
          model.superclass()
              .ifPresent(superclass -> methodsOf(binaryName(superclass.asInternalName()), lookup, methods, visited));
          model.interfaces()
              .forEach(contract -> methodsOf(binaryName(contract.asInternalName()), lookup, methods, visited));
        });
  }

  private static ClassModel readClass(Path classFile) {
    try {
      return ClassFile.of()
          .parse(Files.readAllBytes(classFile));
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
  }

  private static Set<String> tagsOf(String className, ClassFileLookup lookup, Set<String> visited) {
    Set<String> tags = new TreeSet<>();
    if (!visited.add(className)) {
      return tags;
    }
    lookup.find(className)
        .ifPresent(model -> {
          model.superclass()
              .map(superclass -> binaryName(superclass.asInternalName()))
              .filter(superclass -> !superclass.equals(OBJECT))
              .ifPresent(superclass -> tags.addAll(tagsOf(superclass, lookup, visited)));
          model.interfaces()
              .forEach(contract -> tags.addAll(tagsOf(binaryName(contract.asInternalName()), lookup, visited)));
          model.findAttribute(Attributes.runtimeVisibleAnnotations())
              .stream()
              .flatMap(attribute -> attribute.annotations()
                  .stream())
              .forEach(annotation -> tags.addAll(tagsOf(annotation, lookup, visited)));
        });
    return tags;
  }

  private static Set<String> tagsOf(Annotation annotation, ClassFileLookup lookup, Set<String> visited) {
    if (annotation.classSymbol()
        .equals(TAG)) {
      return tagValues(List.of(annotation));
    }
    if (annotation.classSymbol()
        .equals(TAGS)) {
      return tagValues(elements(annotation, "value").stream()
          .flatMap(value -> value instanceof AnnotationValue.OfAnnotation nested ? Stream.of(nested.annotation()) : Stream.empty())
          .filter(nested -> nested.classSymbol()
              .equals(TAG))
          .toList());
    }
    return tagsOf(binaryName(annotation.classSymbol()
        .descriptorString()
        .substring(1, annotation.classSymbol()
            .descriptorString()
            .length() - 1)), lookup, visited);
  }

  private static Set<String> tagValues(List<Annotation> tags) {
    Set<String> values = new TreeSet<>();
    tags.forEach(tag -> elements(tag, "value").stream()
        .flatMap(value -> value instanceof AnnotationValue.OfString text ? Stream.of(text.stringValue()
            .strip()) : Stream.empty())
        .forEach(values::add));
    return values;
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
