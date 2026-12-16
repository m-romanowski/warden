package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.MacOsTeardownPolicyTest.anyEntry;
import static dev.marcinromanowski.warden.core.MacOsTeardownPolicyTest.classes;
import static dev.marcinromanowski.warden.core.MacOsTeardownPolicyTest.internal;
import static dev.marcinromanowski.warden.core.MacOsTeardownPolicyTest.main;
import static dev.marcinromanowski.warden.core.MacOsTeardownPolicyTest.namesClass;
import static dev.marcinromanowski.warden.core.MacOsTeardownPolicyTest.outerNamesOf;
import static dev.marcinromanowski.warden.core.MacOsTeardownPolicyTest.test;
import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.lang.classfile.ClassModel;
import java.lang.classfile.MethodModel;
import java.lang.classfile.constantpool.ClassEntry;
import java.lang.classfile.constantpool.MemberRefEntry;
import java.lang.reflect.AccessFlag;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class MacOsSessionTeardownPolicyTest {

  private static final String TEARDOWN = "MacOsSessionTeardown";
  private static final String MEMBERSHIP_END = "MembershipPayloadEnd";
  private static final String CONSTRUCTOR = "<init>";

  @Test
  void onlyTheTeardownBuildsTheMembershipPayloadEnd() throws Exception {
    assertThat(invokersOf(main(), MembershipPayloadEnd.class, "<init>", Optional.empty()))
        .containsExactly(TEARDOWN);
    assertThat(invokersOf(test(), MembershipPayloadEnd.class, "<init>", Optional.empty()))
        .containsExactly("TestEndProofs");
  }

  @ParameterizedTest
  @MethodSource("witnesses")
  void witnessHasOnlyPrivateConstructorsItsAccessorAndPrivateFieldsNestsNothingAndOnlyItsHostBuildsIt(Class<?> witness,
      Class<?> host) throws Exception {
    String name = internal(witness);
    List<ClassModel> everyClass = new ArrayList<>(classes(main()));
    everyClass.addAll(classes(test()));
    ClassModel model = everyClass.stream()
        .filter(each -> each.thisClass()
            .asInternalName()
            .equals(name))
        .findFirst()
        .orElseThrow();
    List<MethodModel> constructors = model.methods()
        .stream()
        .filter(method -> method.methodName()
            .equalsString(CONSTRUCTOR))
        .toList();
    List<String> methods = model.methods()
        .stream()
        .map(method -> method.methodName()
            .stringValue())
        .filter(method -> !method.equals(CONSTRUCTOR))
        .toList();
    List<String> nested = everyClass.stream()
        .map(each -> each.thisClass()
            .asInternalName())
        .filter(each -> each.startsWith(name + "$"))
        .toList();

    assertThat(constructors)
        .isNotEmpty()
        .allMatch(constructor -> constructor.flags()
            .has(AccessFlag.PRIVATE));
    assertThat(methods)
        .containsExactly("target");
    assertThat(model.fields())
        .allMatch(field -> field.flags()
            .has(AccessFlag.PRIVATE));
    assertThat(nested)
        .isEmpty();
    assertThat(buildersOf(everyClass, name))
        .containsExactly(internal(host));
  }

  @Test
  void onlyTheMembershipPayloadEndAsksTheOwnerToConfirmTheEnd() throws Exception {
    assertThat(invokersOf(main(), MacOsSessionOwner.class, "reapConfirmed", Optional.empty()))
        .containsExactly(MEMBERSHIP_END);
  }

  @Test
  void onlyTheOwnerRunsTheReaperAndOnlyThePayloadEndAndTheControlStopaSessionProcess() throws Exception {
    assertThat(outerNamesOf(main(), entry -> namesClass(entry, MacOsSessionReaper.class)))
        .containsExactlyInAnyOrder("MacOsSessionReaper", "MacOsSessionOwner");
    assertThat(outerNamesOf(main(), entry -> namesClass(entry, SessionProcessTermination.class)))
        .containsExactlyInAnyOrder("SessionProcessTermination", MEMBERSHIP_END, "MacOsSessionControl");
  }

  @Test
  void onlyTheTeardownSpawnsaPortKeeperInMainSoSpawnAndReleaseShareItsKeeper() throws Exception {
    assertThat(invokersOf(main(), MacOsPortKeeper.class, "spawn", Optional.empty()))
        .containsExactly(TEARDOWN);
  }

  @Test
  void theTeardownIsTheOnlySessionTargetInMain() throws Exception {
    assertThat(implementorsOf(main(), MacOsSessionTarget.class))
        .containsExactly(TEARDOWN);
  }

  @Test
  void onlyTestClassesReplaceThePayloadEndOrThePortKeeper() throws Exception {
    String services = "Ldev/marcinromanowski/warden/core/MacOsLaunchServices;";
    assertThat(invokersOf(main(), MacOsLaunchServices.class, "payloadEnds", Optional.of("(Ljava/util/function/UnaryOperator;)"
        + services)))
        .isEmpty();
    assertThat(invokersOf(main(), MacOsLaunchServices.class, "portKeepers", Optional.of("(Ljava/util/function/BiFunction;)"
        + services)))
        .isEmpty();
    assertThat(invokersOf(test(), MacOsLaunchServices.class, "portKeepers", Optional.of("(Ljava/util/function/BiFunction;)"
        + services)))
        .isNotEmpty();
  }

  @Test
  void onlyTestClassesRunCodeAfterThePortKeeperSpawn() throws Exception {
    String seam = "(Ljava/lang/Runnable;)Ldev/marcinromanowski/warden/core/MacOsLaunchServices;";
    assertThat(invokersOf(main(), MacOsLaunchServices.class, "afterPortKeeperSpawn", Optional.of(seam)))
        .isEmpty();
    assertThat(invokersOf(test(), MacOsLaunchServices.class, "afterPortKeeperSpawn", Optional.of(seam)))
        .isNotEmpty();
  }

  static Stream<Arguments> witnesses() {
    return Stream.of(Arguments.of(MacOsSessionTeardown.PortsReleased.class, MacOsSessionTeardown.class),
        Arguments.of(MacOsSessionTeardown.AllStepsHeld.class, MacOsSessionTeardown.class),
        Arguments.of(MacOsSessionTeardown.GaveUp.class, MacOsSessionTeardown.class),
        Arguments.of(MembershipPayloadEnd.ConfirmedTarget.class, MembershipPayloadEnd.class));
  }

  private static List<String> buildersOf(List<ClassModel> everyClass, String witness) {
    return everyClass.stream()
        .filter(model -> anyEntry(model, entry -> entry instanceof MemberRefEntry member && member.owner()
            .asInternalName()
            .equals(witness) && member.name()
            .equalsString(CONSTRUCTOR)))
        .map(model -> model.thisClass()
            .asInternalName())
        .toList();
  }

  private static List<String> invokersOf(Path classes, Class<?> owner, String name, Optional<String> type) throws IOException {
    String wanted = internal(owner);
    return classes(classes)
        .stream()
        .filter(model -> !model.thisClass()
            .asInternalName()
            .equals(wanted))
        .filter(model -> anyEntry(model, entry -> entry instanceof MemberRefEntry member && member.owner()
            .asInternalName()
            .equals(wanted) && member.name()
            .equalsString(name) && type.map(member.type()::equalsString)
            .orElse(true)))
        .map(MacOsTeardownPolicyTest::outerName)
        .distinct()
        .toList();
  }

  private static List<String> implementorsOf(Path classes, Class<?> type) throws IOException {
    String wanted = internal(type);
    return classes(classes)
        .stream()
        .filter(model -> interfaces(model)
            .anyMatch(wanted::equals))
        .map(MacOsTeardownPolicyTest::outerName)
        .distinct()
        .toList();
  }

  private static Stream<String> interfaces(ClassModel model) {
    return model.interfaces()
        .stream()
        .map(ClassEntry::asInternalName);
  }
}
