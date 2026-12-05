package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class PayloadInheritanceEnforcementTest {

  private static final String NONE = "[]";
  private static final byte INVALID_BYTE = (byte) 0xFF;

  @TempDir
  private Path scratch;

  @Test
  void payloadHoldsTheListedVariablesOfTheJvmThenTheCallersThenTheProxySetAndNothingElse() throws Exception {
    Map<String, String> reported = probe("exact", PayloadInheritanceProbe.EXACT);

    assertTheJvmAndItsPlainChildHoldEveryDecoy(reported);
    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("differing", NONE);
  }

  @Test
  void noProcessOfTheSessionAndNoMemfdHoldsValueOfTheJvmOutsideTheListBeforeThePayloadAndWhileItRuns() throws Exception {
    Map<String, String> reported = probe("carriers", PayloadInheritanceProbe.CARRIERS);

    assertTheJvmAndItsPlainChildHoldEveryDecoy(reported);
    assertThat(reported)
        .containsEntry("exit", "done")
        .containsEntry("waiting-jvm", NONE)
        .containsEntry("running-jvm", NONE);
    assertThat(reported.get("waiting-caller"))
        .contains("memfd ");
    assertThat(reported.get("running-caller"))
        .contains("environ sleep");
  }

  @Test
  void processTheLauncherStartsIsHandedNoVariableOfTheJvmOutsideTheList() throws Exception {
    Map<String, String> reported = probe("handed", PayloadInheritanceProbe.HANDED, HeldStart.holder(scratch.resolve("holder"))
        .toString());

    assertTheJvmAndItsPlainChildHoldEveryDecoy(reported);
    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("missing", NONE)
        .containsEntry("beyond", NONE);
  }

  @Test
  void payloadThatMayReadProcNamesNoProcessOfTheEmbeddingJvm() throws Exception {
    Map<String, String> reported = probe("proc", PayloadInheritanceProbe.PROC);

    assertTheJvmAndItsPlainChildHoldEveryDecoy(reported);
    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("outside", "[jvm=present]")
        .containsEntry("inside", "[jvm=absent, own=1]");
  }

  @Test
  void emptyValueOfListedNameArrivesEmptyAndListedNameTheJvmLacksIsAbsent() throws Exception {
    Path root = root("empty");
    List<byte[]> environment = List.of(ExactEnvironment.entry("PATH=/usr/bin:/bin"), ExactEnvironment.entry("HOME=" + root),
        ExactEnvironment.entry("LANG=C.UTF-8"), ExactEnvironment.entry("COLORTERM="));
    Map<String, String> reported = ExactEnvironment.probe(scratch, root, environment, PayloadDeliveryProbe.PLAIN, 0, "COLORTERM", "TZ");

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("COLORTERM", "")
        .containsEntry("TZ", "absent");
  }

  @Test
  void namedVariableArrivesWithTheJvmsOwnBytesOrEmptyAndNeitherItsTwinNorOneTheJvmLacksArrives() throws Exception {
    Path root = root("named");
    List<byte[]> environment = new ArrayList<>(List.of(ExactEnvironment.entry("PATH=/usr/bin:/bin"), ExactEnvironment.entry("HOME=" + root),
        ExactEnvironment.entry("LANG=C.UTF-8"), raw("USER"), raw("ROW_RAW"), raw("ROW_RAW_TWIN"), ExactEnvironment.entry("ROW_EMPTY="),
        ExactEnvironment.entry(PayloadParityProbe.NAMED + "=ROW_RAW,ROW_EMPTY,ROW_LACKED")));
    Map<String, String> reported = ExactEnvironment.probe(scratch, root, environment, "bytes");
    Map<String, String> values = ExactEnvironment.probe(scratch, root, environment, PayloadDeliveryProbe.PLAIN, 0, "ROW_EMPTY",
        "ROW_LACKED", "ROW_RAW_TWIN");

    assertThat(reported)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("differing", NONE);
    assertThat(values)
        .containsEntry("exit", "Optional[0]")
        .containsEntry("ROW_EMPTY", "")
        .containsEntry("ROW_LACKED", "absent")
        .containsEntry("ROW_RAW_TWIN", "absent");
  }

  private static byte[] raw(String name) {
    byte[] entry = ExactEnvironment.entry(name + "=?" + InheritanceDecoys.LISTED_VALUE);
    entry[name.length() + 1] = INVALID_BYTE;
    return entry;
  }

  private static void assertTheJvmAndItsPlainChildHoldEveryDecoy(Map<String, String> reported) {
    assertThat(reported)
        .containsEntry("jvm-lacks", NONE)
        .containsEntry("child-lacks", NONE);
  }

  private Map<String, String> probe(String name, String scenario, String... more) throws Exception {
    Path root = root(name);
    List<byte[]> environment = new ArrayList<>();
    InheritanceDecoys.listed(root)
        .forEach((variable, value) -> environment.add(ExactEnvironment.entry(variable + "=" + value)));
    InheritanceDecoys.unlisted()
        .forEach((variable, value) -> environment.add(ExactEnvironment.entry(variable + "=" + value)));
    return ExactEnvironment.probe(scratch, root, environment, scenario, 0, more);
  }

  private Path root(String name) throws IOException {
    return Files.createDirectories(scratch.resolve(name))
        .toRealPath();
  }
}
