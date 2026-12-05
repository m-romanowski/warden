package dev.marcinromanowski.warden.kernelguard;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.platform.engine.TestDescriptor;
import org.junit.platform.engine.TestSource;
import org.junit.platform.engine.TestTag;
import org.junit.platform.engine.UniqueId;
import org.junit.platform.engine.support.descriptor.AbstractTestDescriptor;
import org.junit.platform.engine.support.descriptor.ClassSource;
import org.junit.platform.engine.support.descriptor.EngineDescriptor;
import org.junit.platform.engine.support.descriptor.MethodSource;

class KernelTestFilterTest {

  private static final AtomicInteger NODES = new AtomicInteger();

  private final EngineDescriptor engine = new EngineDescriptor(UniqueId.forEngine("fake"), "fake");

  private static final class Node extends AbstractTestDescriptor {

    private final Type type;
    private final Set<TestTag> own = new HashSet<>();

    Node(TestSource source, Type type, String... tags) {
      super(UniqueId.forEngine("fake").append("node", String.valueOf(NODES.incrementAndGet())), "node", source);
      this.type = type;
      for (String tag : tags) {
        own.add(TestTag.create(tag));
      }
    }

    @Override
    public Type getType() {
      return type;
    }

    @Override
    public Set<TestTag> getTags() {
      Set<TestTag> all = new HashSet<>(own);
      getParent().ifPresent(parent -> all.addAll(parent.getTags()));
      return all;
    }
  }

  private static Node testClass(TestDescriptor parent, String name, String... tags) {
    Node node = new Node(ClassSource.from(name), TestDescriptor.Type.CONTAINER, tags);
    parent.addChild(node);
    return node;
  }

  private static Node testClass(TestDescriptor parent, Class<?> type, String... tags) {
    Node node = new Node(ClassSource.from(type), TestDescriptor.Type.CONTAINER, tags);
    parent.addChild(node);
    return node;
  }

  @KernelTest
  private static final class Declared {
  }

  private static final class Undeclared {
  }

  private static Node method(TestDescriptor parent, String className, String... tags) {
    Node node = new Node(MethodSource.from(className, "m"), TestDescriptor.Type.TEST, tags);
    parent.addChild(node);
    return node;
  }

  private static KernelTestFilter filter(boolean permitted) {
    return new KernelTestFilter(() -> permitted);
  }

  @Test
  void refusesAnUntaggedOutermostClassHoldingAKernelMethodWhenAskedAboutTheClassAlone() {
    Node outer = testClass(engine, "a.Outer");
    method(outer, "a.Outer", "kernel");

    assertThatThrownBy(() -> filter(true).apply(outer))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("a.Outer carries the kernel tag below its outermost class");
  }

  @Test
  void refusesAKernelMethodOfAnUntaggedClassWhenAskedAboutTheMethodAlone() {
    Node outer = testClass(engine, "a.Outer");
    Node kernel = method(outer, "a.Outer", "kernel");

    assertThatThrownBy(() -> filter(true).apply(kernel))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("a.Outer carries the kernel tag below its outermost class");
  }

  @Test
  void refusesATaggedNestedClassAndItsMethodsInsideAnUntaggedOuterClass() {
    Node outer = testClass(engine, "a.Outer");
    Node inner = testClass(outer, "a.Outer$Inner", "kernel");
    Node innerMethod = method(inner, "a.Outer$Inner");

    assertThatThrownBy(() -> filter(true).apply(inner))
        .hasMessageStartingWith("a.Outer carries the kernel tag below its outermost class");
    assertThatThrownBy(() -> filter(true).apply(innerMethod))
        .hasMessageStartingWith("a.Outer carries the kernel tag below its outermost class");
  }

  @Test
  void refusesAKernelClassThatDoesNotDeclareKernelTestItselfWhereverKernelWorkIsPermitted() {
    Node undeclared = testClass(engine, Undeclared.class, "kernel");
    Node undeclaredMethod = method(undeclared, Undeclared.class.getName());

    for (TestDescriptor descriptor : new TestDescriptor[] {undeclared, undeclaredMethod}) {
      for (boolean permitted : new boolean[] {true, false}) {
        assertThatThrownBy(() -> filter(permitted).apply(descriptor))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageStartingWith(Undeclared.class.getName()
                + " carries the kernel tag without declaring @KernelTest itself");
      }
    }
  }

  @Test
  void excludesEveryPartOfAKernelClassWhereKernelWorkIsRefused() {
    Node outer = testClass(engine, Declared.class, "kernel");
    Node outerMethod = method(outer, Declared.class.getName());
    Node inner = testClass(outer, Declared.class.getName() + "$Inner");
    Node innerMethod = method(inner, Declared.class.getName() + "$Inner");

    for (TestDescriptor descriptor : new TestDescriptor[] {outer, outerMethod, inner, innerMethod}) {
      assertThat(filter(false).apply(descriptor)
          .excluded()).isTrue();
      assertThat(filter(true).apply(descriptor)
          .included()).isTrue();
    }
  }

  @Test
  void includesATestWithoutTheKernelTagWhereKernelWorkIsRefused() {
    Node plain = testClass(engine, "a.Plain");
    Node plainMethod = method(plain, "a.Plain", "benchmark");

    assertThat(filter(false).apply(plain)
        .included()).isTrue();
    assertThat(filter(false).apply(plainMethod)
        .included()).isTrue();
  }

  @Test
  void stopsTheClassChainAtTheFirstDescriptorThatIsNoClass() {
    Node suite = testClass(engine, "a.AllSuite");
    EngineDescriptor inner = new EngineDescriptor(UniqueId.forEngine("inner"), "inner");
    suite.addChild(inner);
    Node kernel = testClass(inner, Declared.class, "kernel");
    Node kernelMethod = method(kernel, Declared.class.getName());

    assertThatNoException().isThrownBy(() -> filter(true).apply(kernelMethod));
    assertThatNoException().isThrownBy(() -> filter(true).apply(suite));
  }

  @Test
  void asksTheEnvironmentOnceForEveryDescriptorItFilters() {
    AtomicInteger asked = new AtomicInteger();
    KernelTestFilter counting = new KernelTestFilter(() -> {
      asked.incrementAndGet();
      return false;
    });
    Node outer = testClass(engine, Declared.class, "kernel");
    Node first = method(outer, Declared.class.getName());
    Node second = method(outer, Declared.class.getName());

    counting.apply(outer);
    counting.apply(first);
    counting.apply(second);

    assertThat(asked).hasValue(1);
  }
}
