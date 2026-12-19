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
import java.lang.classfile.instruction.FieldInstruction;
import java.lang.classfile.instruction.InvokeInstruction;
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
  private static final String OWNER = "MacOsSessionOwner";
  private static final String CORE = "dev/marcinromanowski/warden/core/";
  private static final List<String> TEARDOWN_METHODS = List.of("adopted(L" + CORE + "SessionHolds;)V",
      "close()V",
      "closeAtShutdown()V",
      "delivered(Ljava/lang/Thread;)V",
      "destroyForcibly()V",
      "directory()Ljava/nio/file/Path;",
      "enterTheHostStart(Ljava/util/function/Supplier;)V",
      "failedLaunch(Ljava/lang/Throwable;)V",
      "guard()Ljava/util/Optional;",
      "guardedBy(Ljava/util/function/Supplier;)V",
      "handOver()V",
      "heldDescriptors()I",
      "holds()L" + CORE + "SessionHolds;",
      "madeDirectory(Ljava/nio/file/Path;)V",
      "markTheControlPlane(L" + CORE + "HoldSocketBinding;I)V",
      "marked(L" + CORE + "ControlPlaneMarker;)V",
      "marker()Ljava/util/Optional;",
      "owned(L" + CORE + "MacOsSessionOwner;)V",
      "owner()L" + CORE + "MacOsSessionOwner;",
      "portKeeperEnded(L" + CORE + "MacOsPortKeeperToken;)V",
      "profileAt(Ljava/nio/file/Path;)V",
      "rememberedFor(Ljava/lang/Thread;)Ljava/util/Optional;",
      "runRecovered()Z",
      "servedBy(L" + CORE + "SandboxProxyServer;)V",
      "shutdownWait()Ljava/time/Duration;",
      "signals()L" + CORE + "SignalGate;",
      "spawnThePortKeeper()L" + CORE + "MacOsPortKeeperToken;",
      "started(Ljava/lang/Process;)V",
      "treeRoot()J",
      "static launching(L" + CORE + "SessionOutbox;Ldev/marcinromanowski/warden/api/SandboxTimeouts;L" + CORE + "ProxyReservation;L"
          + CORE + "MacOsLaunchServices;)L" + CORE + "MacOsSessionTeardown;",
      "static recovered(L" + CORE + "MacOsSessionOwner;Ljava/nio/file/Path;Ldev/marcinromanowski/warden/api/SandboxTimeouts;"
          + "Ljava/time/Duration;L" + CORE + "MacOsLaunchServices;Ljava/util/function/Consumer;)L" + CORE + "MacOsSessionTeardown;",
      "static refuseLaunchWhileClosing()V");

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

  @Test
  void onlyTheOwnerPublishesTheStagedRecordOrTakesaNamedLeaseAndOnlyTestClassesPassaCreateStepSeam() throws Exception {
    String core = "Ldev/marcinromanowski/warden/core/";
    String seam = "(" + core + "MacOsSessionRootLock$Held;Ljava/nio/file/Path;" + core + "DirectoryAcl;Ljava/util/function/Supplier;"
        + "Ldev/marcinromanowski/warden/api/SandboxTimeouts;Ljava/util/function/Consumer;Ljava/util/function/Consumer;)" + core
        + "MacOsSessionOwner;";
    String named = "(Ljava/nio/file/Path;Ljava/lang/String;Ljava/lang/String;Ljava/lang/Runnable;)" + core + "MacOsLeaseAcquire;";
    assertThat(invokersOf(main(), MacOsSessionLease.class, "publishAs", Optional.of("(Ljava/lang/String;Ljava/lang/Runnable;)V")))
        .containsExactly(OWNER);
    assertThat(invokersOf(main(), MacOsSessionLease.class, "acquire", Optional.of(named)))
        .containsExactly(OWNER);
    assertThat(invokersOf(main(), MacOsSessionOwner.class, "create", Optional.of(seam)))
        .isEmpty();
    assertThat(invokersOf(test(), MacOsSessionOwner.class, "create", Optional.of(seam)))
        .containsExactly("TestOwners");
    assertThat(invokingMethods(MacOsSessionOwner.class, MacOsSessionOwner.class, "create", Optional.of(seam)))
        .containsExactly("create" + seam.replace("Ljava/util/function/Consumer;)", ")"));
  }

  @Test
  void onlyTheOwnersStepSeamCreateAndTheMetadatasOwnCreatePassaMarkerSeam() throws Exception {
    String core = "Ldev/marcinromanowski/warden/core/";
    String fields = "(Ljava/nio/file/Path;Ljava/nio/file/Path;" + core + "DirectoryAcl;" + core + "MacOsSessionBounds;";
    String seam = fields + "Ljava/lang/Runnable;)" + core + "MacOsSessionMetadata;";
    assertThat(invokersOf(main(), MacOsSessionMetadata.class, "create", Optional.of(seam)))
        .containsExactly(OWNER);
    assertThat(invokingMethods(MacOsSessionOwner.class, MacOsSessionMetadata.class, "create", Optional.of(seam)))
        .containsExactly("create(" + core + "MacOsSessionRootLock$Held;Ljava/nio/file/Path;" + core + "DirectoryAcl;"
            + "Ljava/util/function/Supplier;Ldev/marcinromanowski/warden/api/SandboxTimeouts;Ljava/util/function/Consumer;"
            + "Ljava/util/function/Consumer;)" + core + "MacOsSessionOwner;");
    assertThat(invokingMethods(MacOsSessionMetadata.class, MacOsSessionMetadata.class, "create", Optional.of(seam)))
        .containsExactly("create" + fields + ")" + core + "MacOsSessionMetadata;");
  }

  @Test
  void onlyTheLauncherAndTheStoreOpenaSessionUnderTheRootLockInMain() throws Exception {
    String held = "Ldev/marcinromanowski/warden/core/MacOsSessionRootLock$Held;";
    assertThat(invokersOf(main(), MacOsSessionOwner.class, "create", Optional.empty()))
        .containsExactly("OsSandboxedProcessLauncher");
    assertThat(invokersOf(main(), MacOsSessionOwner.class, "recover", Optional.empty()))
        .containsExactly("MacOsSessionStore");
    assertThat(invokersOf(main(), MacOsSessionRootLock.class, "take", Optional.empty()))
        .containsExactly("OsSandboxedProcessLauncher");
    assertThat(declaredMethods(MacOsSessionOwner.class, "create", "recover"))
        .allMatch(descriptor -> descriptor.startsWith("(" + held));
  }

  @Test
  void onlyTheLaunchUnderItsRootLockMakesaSessionDirectoryInMain() throws Exception {
    assertThat(declaredMethods(LauncherSessionDirectory.class, "create"))
        .isEmpty();
    assertThat(invokersOf(main(), LauncherSessionDirectory.class, "createIn", Optional.empty()))
        .containsExactly("OsSandboxedProcessLauncher");
    assertThat(invokingMethods(OsSandboxedProcessLauncher.class, LauncherSessionDirectory.class, "createIn", Optional.empty()))
        .isNotEmpty()
        .allMatch(method -> method.startsWith("launchInSession(") || method.startsWith("lambda$launchInSession$"));
  }

  @Test
  void onlyTheLeaseAndTheRootLockFlockAndOnlyTheStoreRemovesaStagedOnlySession() throws Exception {
    assertThat(invokersOf(main(), MacOsLeaseCalls.class, "FLOCK", Optional.empty()))
        .containsExactlyInAnyOrder("MacOsSessionLease", "MacOsSessionRootLock");
    assertThat(invokersOf(main(), MacOsSessionOwner.class, "removeStagedOnly", Optional.empty()))
        .containsExactly("MacOsSessionStore");
  }

  @Test
  void onlyTheStagedOnlyRemovalAndTheDisownedDeleteRemoveanAbandonedSessionTreeInMain() throws Exception {
    assertThat(invokersOf(main(), SessionSocketDirectory.class, "deleteAbandoned", Optional.empty()))
        .containsExactlyInAnyOrder(OWNER, "MacOsSweepOutcome");
  }

  @Test
  void onlyTheSweepRunsaRecoveredTeardownInMain() throws Exception {
    assertThat(invokersOf(main(), MacOsSessionTeardown.class, "runRecovered", Optional.empty()))
        .containsExactly("MacOsSessionStore");
  }

  @Test
  void onlyTestClassesPauseaLaunchAtaRootStepOrPickItsProxyPort() throws Exception {
    String services = ")Ldev/marcinromanowski/warden/core/MacOsLaunchServices;";
    assertThat(invokersOf(main(), MacOsLaunchServices.class, "rootSteps", Optional.of("(Ljava/util/function/Consumer;" + services)))
        .isEmpty();
    assertThat(invokersOf(main(), MacOsLaunchServices.class, "proxyPortForAttempt", Optional.of("(Ljava/util/function/IntUnaryOperator;"
        + services)))
        .isEmpty();
    assertThat(invokersOf(test(), MacOsLaunchServices.class, "rootSteps", Optional.of("(Ljava/util/function/Consumer;" + services)))
        .isNotEmpty();
    assertThat(invokersOf(test(), MacOsLaunchServices.class, "proxyPortForAttempt", Optional.of("(Ljava/util/function/IntUnaryOperator;"
        + services)))
        .isNotEmpty();
  }

  @Test
  void onlyTestClassesSetThePhaseOneClock() throws Exception {
    String seam = "(Ljava/util/function/LongSupplier;)Ldev/marcinromanowski/warden/core/MacOsLaunchServices;";
    assertThat(invokersOf(main(), MacOsLaunchServices.class, "reclaimClock", Optional.of(seam)))
        .isEmpty();
    assertThat(invokersOf(test(), MacOsLaunchServices.class, "reclaimClock", Optional.of(seam)))
        .isNotEmpty();
  }

  @Test
  void onlyTheSocketDirectoryWalksaSessionTreeThroughItsDeleteSeamInMain() throws Exception {
    String seam = "(Ljava/nio/file/Path;Ldev/marcinromanowski/warden/core/MacOsSessionOwner;Ljava/util/function/Consumer;)V";
    assertThat(invokersOf(main(), SessionSocketDirectory.class, "deleteTree", Optional.of(seam)))
        .isEmpty();
    assertThat(invokersOf(test(), SessionSocketDirectory.class, "deleteTree", Optional.of(seam)))
        .containsExactly("SessionSocketDirectoryDeleteRaceTest");
  }

  @Test
  void onlyTheLeaseAcquireAndReleaseFlockaRecordAndPublishingKeepsTheLease() throws Exception {
    String lease = internal(MacOsSessionLease.class);
    ClassModel model = classes(main())
        .stream()
        .filter(each -> each.thisClass()
            .asInternalName()
            .equals(lease))
        .findFirst()
        .orElseThrow();
    List<String> flocking = new ArrayList<>();
    List<String> publishing = new ArrayList<>();
    for (MethodModel method : model.methods()) {
      String signature = method.methodName()
          .stringValue() + method.methodType()
          .stringValue();
      List<String> referenced = referencedBy(method);
      if (referenced.contains("flock")) {
        flocking.add(signature);
      }
      if (method.methodName()
          .equalsString("publishAs")) {
        publishing.addAll(referenced);
      }
    }
    assertThat(flocking)
        .containsExactlyInAnyOrder("acquire(Ljava/nio/file/Path;Ljava/lang/String;Ljava/lang/String;Ljava/lang/Runnable;)"
            + "Ldev/marcinromanowski/warden/core/MacOsLeaseAcquire;", "release()V");
    assertThat(publishing)
        .isNotEmpty()
        .doesNotContain("release", "closeDescriptor", "flock", "FLOCK", "CLOSE");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("hosts")
  void hostHasExactlyItsNestItsConstructorsItsNonPrivateMethodsAndItsBuildersAndOnlyPrivateFields(Class<?> host,
      List<String> nest, List<String> constructors, List<String> methods, List<String> builders) throws Exception {
    String name = internal(host);
    List<ClassModel> everyClass = new ArrayList<>(classes(main()));
    everyClass.addAll(classes(test()));
    ClassModel model = everyClass.stream()
        .filter(each -> each.thisClass()
            .asInternalName()
            .equals(name))
        .findFirst()
        .orElseThrow();

    assertThat(everyClass.stream()
        .map(each -> each.thisClass()
            .asInternalName())
        .filter(each -> each.startsWith(name + "$"))
        .map(each -> each.substring(name.length() + 1)))
        .containsExactlyInAnyOrderElementsOf(nest);
    assertThat(model.fields())
        .allMatch(field -> field.flags()
            .has(AccessFlag.PRIVATE));
    assertThat(model.methods()
        .stream()
        .filter(method -> method.methodName()
            .equalsString(CONSTRUCTOR))
        .map(method -> method.methodType()
            .stringValue()))
        .containsExactlyInAnyOrderElementsOf(constructors);
    assertThat(model.methods()
        .stream()
        .filter(method -> !method.flags()
            .has(AccessFlag.PRIVATE) && !method.methodName()
            .equalsString(CONSTRUCTOR) && !method.methodName()
            .equalsString("<clinit>"))
        .map(method -> (method.flags()
            .has(AccessFlag.STATIC) ? "static " : "") + method.methodName()
            .stringValue() + method.methodType()
            .stringValue()))
        .containsExactlyInAnyOrderElementsOf(methods);
    assertThat(buildersOf(everyClass, name))
        .containsExactlyInAnyOrderElementsOf(builders.stream()
            .map(builder -> CORE + builder)
            .toList());
  }

  static Stream<Arguments> hosts() {
    return Stream.of(Arguments.of(MacOsSessionTeardown.class, List.of("AllStepsHeld", "GaveUp", "PortsReleased"),
            List.of("(L" + CORE + "SessionOutbox;Ljava/util/function/Consumer;Ldev/marcinromanowski/warden/api/SandboxTimeouts;"
                + "Ljava/time/Duration;L" + CORE + "MacOsLaunchServices;L" + CORE + "ProxyReservation;Z)V"),
            TEARDOWN_METHODS, List.of(TEARDOWN)),
        Arguments.of(MembershipPayloadEnd.class, List.of("ConfirmedTarget"),
            List.of("(L" + CORE + "MacOsSessionTarget;Ljava/util/Optional;L" + CORE + "SignalGate;)V"),
            List.of("confirm(J)L" + CORE + "EndProof;", "ended()Z", "forceEnd(J)L" + CORE + "EndProof;",
                "stop(L" + CORE + "StopMode;J)V"), List.of(TEARDOWN, "TestEndProofs")),
        Arguments.of(EndConfirmed.class, List.of(),
            List.of("(L" + CORE + "MembershipPayloadEnd$ConfirmedTarget;Ldev/marcinromanowski/warden/api/SandboxEndScanOutcome;)V"),
            List.of("scan()Ldev/marcinromanowski/warden/api/SandboxEndScanOutcome;", "target()L" + CORE + "MacOsSessionTarget;"),
            List.of(MEMBERSHIP_END, "EndConfirmedTest")));
  }

  static Stream<Arguments> witnesses() {
    return Stream.of(Arguments.of(MacOsSessionTeardown.PortsReleased.class, MacOsSessionTeardown.class),
        Arguments.of(MacOsSessionTeardown.AllStepsHeld.class, MacOsSessionTeardown.class),
        Arguments.of(MacOsSessionTeardown.GaveUp.class, MacOsSessionTeardown.class),
        Arguments.of(MembershipPayloadEnd.ConfirmedTarget.class, MembershipPayloadEnd.class),
        Arguments.of(MacOsSessionRootLock.Held.class, MacOsSessionRootLock.class));
  }

  private static List<String> referencedBy(MethodModel method) {
    return method.code()
        .map(code -> code.elementStream()
            .flatMap(element -> switch (element) {
              case InvokeInstruction invoke -> Stream.of(invoke.name()
                  .stringValue());
              case FieldInstruction field -> Stream.of(field.name()
                  .stringValue());
              default -> Stream.empty();
            })
            .toList())
        .orElse(List.of());
  }

  private static List<String> invokingMethods(Class<?> caller, Class<?> owner, String name, Optional<String> type)
      throws Exception {
    String callerName = internal(caller);
    String wanted = internal(owner);
    return classes(main())
        .stream()
        .filter(each -> each.thisClass()
            .asInternalName()
            .equals(callerName))
        .flatMap(each -> each.methods()
            .stream())
        .filter(method -> method.code()
            .map(code -> code.elementStream()
                .anyMatch(element -> element instanceof InvokeInstruction invoke && invoke.owner()
                    .asInternalName()
                    .equals(wanted) && invoke.name()
                    .equalsString(name) && type.map(invoke.type()::equalsString)
                    .orElse(true)))
            .orElse(false))
        .map(method -> method.methodName()
            .stringValue() + method.methodType()
            .stringValue())
        .toList();
  }

  private static List<String> declaredMethods(Class<?> owner, String... names) throws Exception {
    String wanted = internal(owner);
    List<String> named = List.of(names);
    return classes(main())
        .stream()
        .filter(each -> each.thisClass()
            .asInternalName()
            .equals(wanted))
        .flatMap(each -> each.methods()
            .stream())
        .filter(method -> named.contains(method.methodName()
            .stringValue()))
        .map(method -> method.methodType()
            .stringValue())
        .toList();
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
