package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.FilesystemRule;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;
import java.util.stream.Stream;

final class LoadedAppArmorProfile implements AutoCloseable {

  private static final Path UNCONFINED_STAYS_IN_THE_LABEL = Path.of("/proc/sys/kernel/apparmor_restrict_unprivileged_unconfined");

  private final AppArmorSessionProfileNames names;

  private LoadedAppArmorProfile(AppArmorSessionProfileNames names) {
    this.names = names;
  }

  static LoadedAppArmorProfile load(List<FilesystemRule> rules) throws IOException {
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.forNewSession();
    return loaded(names, body(names, rules, Optional.of(carriedLabel(names))));
  }

  static LoadedAppArmorProfile loadNamingNoPairAsPeer(List<FilesystemRule> rules) throws IOException {
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.forNewSession();
    return loaded(names, body(names, rules, Optional.empty()));
  }

  static LoadedAppArmorProfile loadEdited(List<FilesystemRule> rules, UnaryOperator<String> edited) throws IOException {
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.forNewSession();
    return loaded(names, edited.apply(body(names, rules, Optional.of(carriedLabel(names)))));
  }

  private static String body(AppArmorSessionProfileNames names, List<FilesystemRule> rules, Optional<String> peer) {
    return AppArmorProfileGenerator.sessionProfileBody(
        names.sessionProfile(), rules, Optional.empty(), peer, BwrapArgvGenerator.pathsThisBootstrapMountsOver()
    );
  }

  private static LoadedAppArmorProfile loaded(AppArmorSessionProfileNames names, String body) throws IOException {
    SandboxExecResult loaded = TestProcesses.run(policyHelperCommand("load", names.sessionId()), body);
    assertThat(loaded)
        .isEqualTo(new SandboxExecResult(0, loaded.output()));
    return new LoadedAppArmorProfile(names);
  }

  private static String pairLabel(AppArmorSessionProfileNames names) {
    return names.deniesProfile() + "//&" + names.sessionProfile();
  }

  private static String carriedLabel(AppArmorSessionProfileNames names) throws IOException {
    boolean stays = Files.exists(UNCONFINED_STAYS_IN_THE_LABEL) && Files.readString(UNCONFINED_STAYS_IN_THE_LABEL)
        .strip()
        .equals("1");
    return Stream.concat(stays ? Stream.of("unconfined") : Stream.empty(), Stream.of(pairLabel(names)))
        .collect(Collectors.joining("//&"));
  }

  private static List<String> policyHelperCommand(String action, String sessionId) {
    return List.of("sudo", AppArmorSessionPolicy.POLICY_HELPER.toString(), action, sessionId);
  }

  AppArmorSessionProfileNames names() {
    return names;
  }

  SandboxExecResult run(String... command) throws IOException {
    return runUnder(pairLabel(names), command);
  }

  SandboxExecResult runUnder(String label, String... command) throws IOException {
    List<String> fullCommand = new ArrayList<>();
    fullCommand.add("aa-exec");
    fullCommand.add("-p");
    fullCommand.add(label);
    fullCommand.add("--");
    fullCommand.addAll(List.of(command));
    return TestProcesses.run(fullCommand);
  }

  @Override
  public void close() {
    try {
      TestProcesses.run(policyHelperCommand("unload", names.sessionId()));
    } catch (IOException e) {
      throw new UncheckedIOException(names.sessionProfile(), e);
    }
  }
}
