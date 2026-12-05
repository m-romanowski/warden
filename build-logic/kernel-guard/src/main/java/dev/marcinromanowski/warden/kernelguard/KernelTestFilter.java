package dev.marcinromanowski.warden.kernelguard;

import java.util.Optional;
import java.util.function.BooleanSupplier;
import org.junit.platform.engine.FilterResult;
import org.junit.platform.engine.TestDescriptor;
import org.junit.platform.engine.TestTag;
import org.junit.platform.engine.support.descriptor.ClassSource;
import org.junit.platform.launcher.PostDiscoveryFilter;

public final class KernelTestFilter implements PostDiscoveryFilter {

  public static final String KERNEL = "kernel";

  private static final TestTag KERNEL_TAG = TestTag.create(KERNEL);

  private final BooleanSupplier environment;
  private Boolean permitted;

  public KernelTestFilter() {
    this(KernelEnvironment::permitsKernelToolStarts);
  }

  KernelTestFilter(BooleanSupplier environment) {
    this.environment = environment;
  }

  @Override
  public FilterResult apply(TestDescriptor descriptor) {
    refuseAKernelTagItsOutermostClassDoesNotDeclare(descriptor);
    if (!carriesKernelTag(descriptor) || permitted()) {
      return FilterResult.included("kernel work is permitted here, or this is no kernel test");
    }
    return FilterResult.excluded("kernel work runs only in a provisioned guest or on a GitHub-hosted runner");
  }

  private boolean permitted() {
    if (permitted == null) {
      permitted = environment.getAsBoolean();
    }
    return permitted;
  }

  private static void refuseAKernelTagItsOutermostClassDoesNotDeclare(TestDescriptor descriptor) {
    Optional<TestDescriptor> outermost = outermostClassOf(descriptor);
    if (outermost.isEmpty()) {
      return;
    }
    TestDescriptor outermostClass = outermost.get();
    if (carriesKernelTag(outermostClass)) {
      if (outermostClass.getSource()
          .map(source -> ((ClassSource) source).getJavaClass()
              .getDeclaredAnnotation(KernelTest.class))
          .isEmpty()) {
        throw new IllegalStateException(classNameOf(outermostClass)
            + " carries the kernel tag without declaring @KernelTest itself, through a superclass, an interface,"
            + " another annotation or a bare tag. Annotate the class itself with @KernelTest, so that it compiles"
            + " only beside the kernel guard and the gate's verdict expects it");
      }
      return;
    }
    if (carriesKernelTag(descriptor) || descriptor.getDescendants()
        .stream()
        .filter(descendant -> outermostClassOf(descendant).orElse(null) == outermostClass)
        .anyMatch(KernelTestFilter::carriesKernelTag)) {
      throw new IllegalStateException(classNameOf(outermostClass)
          + " carries the kernel tag below its outermost class. Annotate the outermost class itself with"
          + " @KernelTest, so that nothing of it, its class fixtures included, runs where kernel work is refused");
    }
  }

  private static String classNameOf(TestDescriptor descriptor) {
    return descriptor.getSource()
        .map(source -> ((ClassSource) source).getClassName())
        .orElseThrow();
  }

  private static Optional<TestDescriptor> outermostClassOf(TestDescriptor descriptor) {
    TestDescriptor outermost = null;
    Optional<TestDescriptor> current = Optional.of(descriptor);
    while (current.isPresent()) {
      TestDescriptor candidate = current.get();
      if (isClass(candidate)) {
        outermost = candidate;
      } else if (outermost != null) {
        break;
      }
      current = candidate.getParent();
    }
    return Optional.ofNullable(outermost);
  }

  private static boolean isClass(TestDescriptor descriptor) {
    return descriptor.getSource()
        .filter(ClassSource.class::isInstance)
        .isPresent();
  }

  private static boolean carriesKernelTag(TestDescriptor descriptor) {
    return descriptor.getTags()
        .contains(KERNEL_TAG);
  }
}
