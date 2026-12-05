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
class PayloadLookupEnforcementTest {

  @TempDir
  private Path scratch;

  @Test
  void commandsPlantedBeforeBuiltinsOnTheCallersPathRunOnlyInThePayload() throws Exception {
    Path root = root("caller-executables");
    String path = PlantedLookups.executables(root);
    PayloadParityProbe.launchReporting(root, Map.of("PATH", path), PlantedLookups.command(root));

    assertRanOnlyInThePayload(root);
    assertThat(root.resolve(PlantedLookups.RAN))
        .exists();
  }

  @Test
  void filesSourcedForFunctionsOnTheCallersPathRunOnlyInThePayload() throws Exception {
    Path root = root("caller-sourced");
    String path = PlantedLookups.sourced(root);
    PayloadParityProbe.launchReporting(root, Map.of("PATH", path), PlantedLookups.command(root));

    assertRanOnlyInThePayload(root);
  }

  @Test
  void commandsPlantedBeforeBuiltinsOnTheJvmsPathRunOnlyInThePayload() throws Exception {
    Path root = root("jvm-executables");
    String path = PlantedLookups.executables(root);
    ExactEnvironment.probe(scratch, root, jvmEnvironment(root, path), "lookup");

    assertRanOnlyInThePayload(root);
    assertThat(root.resolve(PlantedLookups.RAN))
        .exists();
  }

  @Test
  void filesSourcedForFunctionsOnTheJvmsPathRunOnlyInThePayload() throws Exception {
    Path root = root("jvm-sourced");
    String path = PlantedLookups.sourced(root);
    ExactEnvironment.probe(scratch, root, jvmEnvironment(root, path), "lookup");

    assertRanOnlyInThePayload(root);
  }

  private static void assertRanOnlyInThePayload(Path root) throws IOException {
    List<String> marks = PlantedLookups.marks(root);
    List<String> outsideThePayload = marks.stream()
        .filter(mark -> !PlantedLookups.byThePayload(mark))
        .map(mark -> mark.replaceAll("[0-9a-f]{32}", "ID"))
        .toList();
    List<String> byThePayload = marks.stream()
        .filter(PlantedLookups::byThePayload)
        .map(PlantedLookups::name)
        .toList();
    System.out.println("OBSERVED payload ran " + Files.exists(root.resolve(PlantedLookups.RAN)) + " by the payload " + byThePayload
        + " outside the payload " + outsideThePayload);

    assertThat(outsideThePayload)
        .isEmpty();
    assertThat(byThePayload)
        .contains("[")
        .doesNotContainAnyElementsOf(PlantedLookups.NEVER_LOOKED_UP);
  }

  private static List<byte[]> jvmEnvironment(Path root, String path) {
    List<byte[]> environment = new ArrayList<>();
    environment.add(ExactEnvironment.entry("PATH=" + path));
    environment.add(ExactEnvironment.entry("HOME=" + root));
    environment.add(ExactEnvironment.entry("LANG=C.UTF-8"));
    return environment;
  }

  private Path root(String name) throws IOException {
    return Files.createDirectories(scratch.resolve(name))
        .toRealPath();
  }
}
