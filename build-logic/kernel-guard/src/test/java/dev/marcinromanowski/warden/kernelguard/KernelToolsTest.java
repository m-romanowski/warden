package dev.marcinromanowski.warden.kernelguard;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class KernelToolsTest {

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      value = {
          "sudo|sudo",
          "/usr/bin/sudo|sudo",
          "/usr/bin/sudo/helper|sudo",
          "/bin/sh -c 'sudo /usr/local/sbin/helper load x'|sudo",
          "PATH=/usr/bin:/x;sudo true|sudo",
          "/USR/BIN/SANDBOX-EXEC|sandbox-exec",
          "/usr/bin/Sandbox-Exec -f p.sb|sandbox-exec",
          "/usr/bin/ſudo|sudo",
          "BWRAP|bwrap",
          "/opt/tools/aa-exec|aa-exec",
          "/usr/sbin/apparmor_parser -r p|apparmor_parser",
          "exec bwrap --ro-bind / /|bwrap",
      }
  )
  void namesTheKernelToolATextNamesAsAWordWhateverItsCase(String text, String tool) {
    assertThat(KernelTools.namedIn(text)).contains(tool);
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "/bin/sh", "sudoers", "visudo", "pseudo", "my-sudo", "sudo-in-a-string", "bwrap2",
      "sandbox-exec.sb", "/x/sudo.sh", "/opt/x.sudo", "_bwrap", "cc -o probe probe.c"})
  void namesNothingWhereEveryKernelToolNameSitsInsideALongerWord(String text) {
    assertThat(KernelTools.namedIn(text)).isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"sandbox-exec", "bwrap", "aa-exec", "sudo", "apparmor_parser"})
  void namesEveryKernelToolOnItsOwn(String tool) {
    assertThat(KernelTools.namedIn(tool)).contains(tool);
    assertThat(KernelTools.NAMES).contains(tool);
  }
}
