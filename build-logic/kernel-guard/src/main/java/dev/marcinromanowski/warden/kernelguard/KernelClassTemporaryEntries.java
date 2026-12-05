package dev.marcinromanowski.warden.kernelguard;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.extension.AfterAllCallback;
import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.platform.commons.support.AnnotationSupport;

public final class KernelClassTemporaryEntries implements BeforeAllCallback, AfterAllCallback {

  private static final ExtensionContext.Namespace NAMESPACE = ExtensionContext.Namespace.create(KernelClassTemporaryEntries.class);
  private static final String BEFORE = "entries before the class";
  private static final Pattern JUNIT_OWN_DIRECTORY = Pattern.compile("junit-[0-9]+");

  @Override
  public void beforeAll(ExtensionContext context) throws IOException {
    if (declaresKernelTest(context)) {
      context.getStore(NAMESPACE)
          .put(BEFORE, entries()
              .toArray(Path[]::new));
    }
  }

  @Override
  public void afterAll(ExtensionContext context) throws IOException {
    if (!declaresKernelTest(context)) {
      return;
    }
    TemporaryDirectoryReports.record();
    requireTheGatesDirectory(context);
    Set<Path> before = Set.of(context.getStore(NAMESPACE)
        .get(BEFORE, Path[].class));
    List<String> left = entries().stream()
        .filter(entry -> !before.contains(entry))
        .map(entry -> String.valueOf(entry.getFileName()))
        .filter(name -> !JUNIT_OWN_DIRECTORY.matcher(name)
            .matches())
        .sorted()
        .toList();
    if (!left.isEmpty()) {
      throw new AssertionError(context.getRequiredTestClass()
          .getName() + " left " + left + " in its temporary directory " + temporaryDirectory());
    }
  }

  private static void requireTheGatesDirectory(ExtensionContext context) {
    String gates = System.getProperty(KernelEnvironment.GATE_TEMPORARY_DIRECTORY_PROPERTY);
    String read = System.getProperty("java.io.tmpdir");
    if (gates != null && !gates.equals(read)) {
      throw new AssertionError(context.getRequiredTestClass()
          .getName() + " runs with java.io.tmpdir " + read + ", not the gate's directory " + gates
          + ", so the gate's check of that directory says nothing about it.");
    }
  }

  private static boolean declaresKernelTest(ExtensionContext context) {
    return context.getTestClass()
        .filter(testClass -> AnnotationSupport.isAnnotated(testClass, KernelTest.class))
        .isPresent();
  }

  private static Path temporaryDirectory() {
    return Path.of(System.getProperty("java.io.tmpdir"))
        .toAbsolutePath();
  }

  private static Set<Path> entries() throws IOException {
    try (Stream<Path> listed = Files.list(temporaryDirectory())) {
      return listed.collect(Collectors.toSet());
    }
  }
}
