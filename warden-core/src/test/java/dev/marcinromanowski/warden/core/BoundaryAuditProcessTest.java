package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BoundaryAuditProcessTest {
  @TempDir
  Path root;

  @Test
  void outputLargerThanThePipeCapacityCannotBlockTheAuditBeforeExit() throws Exception {
    SandboxExecResult result = BoundaryAuditProcess.run(List.of("/usr/bin/perl", "-e",
        "print qq(FIRST\\n); print 'x' x 131072; print qq(\\nLAST\\n); exit 7;"), root, Duration.ofSeconds(3));
    assertThat(result.exitCode())
        .isEqualTo(7);
    assertThat(result.output())
        .startsWith("FIRST\n")
        .endsWith("\nLAST\n")
        .hasSize(131084);
  }

  @Test
  void timeoutKeepsTheOutputAndLastStageAndAllowsGracefulCleanup() throws Exception {
    Files.writeString(root.resolve("boundary-stage.json"), "stage-ready");
    assertThatThrownBy(() -> BoundaryAuditProcess.run(List.of("/usr/bin/perl", "-e",
        "$|=1; $SIG{TERM}=sub { print qq(TERM_CLEANUP\\n); exit 0; }; "
            + "print qq(READY\\n); while (1) { select(undef,undef,undef,.05); }"), root, Duration.ofSeconds(1)))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("READY", "TERM_CLEANUP", "stage-ready", "PT1S");
    assertThat(Files.readString(root.resolve("boundary-harness.log")))
        .contains("READY", "TERM_CLEANUP");
  }
}
