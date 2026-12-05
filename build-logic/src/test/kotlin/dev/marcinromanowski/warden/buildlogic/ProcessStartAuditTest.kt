package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import org.junit.jupiter.params.provider.ValueSource

class ProcessStartAuditTest {

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      value = [
        "/usr/bin/sudo -n true|sudo",
        "sudo|sudo",
        "/bin/sh -c 'sudo /usr/local/sbin/helper load x'|sudo",
        "/tmp/my tools/bwrap --ro-bind / /|bwrap",
        "/usr/sbin/apparmor_parser -r /tmp/profile|apparmor_parser",
        "aa-exec -p warden-sandbox-x /bin/true|aa-exec",
        "/usr/bin/sandbox-exec -f /tmp/p.sb /bin/true|sandbox-exec",
        "/usr/bin/script -q /dev/null /usr/bin/sandbox-exec -f p.sb /bin/true|sandbox-exec",
        "/bin/sh -c PATH=/usr/bin:/x;sudo true|sudo",
        "/USR/BIN/SANDBOX-EXEC -f /tmp/p.sb /bin/true|sandbox-exec",
        "/usr/bin/\u017Fudo -n true|sudo",
        "Bwrap --ro-bind / /|bwrap",
      ],
  )
  fun `names the kernel tool a command starts however its path or quoting runs`(command: String, tool: String) {
    assertThat(ProcessStartAudit.kernelToolIn(command)).isEqualTo(tool)
  }

  @ParameterizedTest
  @ValueSource(
      strings = [
        "/bin/sh -c exec /usr/bin/true sudo-in-a-string",
        "/usr/bin/visudo -c",
        "/usr/bin/env sudoers",
        "/opt/bwrap2 --help",
        "/x/sudo.sh",
        "/usr/bin/my-sudo",
        "/usr/bin/pseudo",
        "cc -o probe probe.c",
        "/usr/bin/true",
      ],
  )
  fun `names nothing in a command whose only kernel tool name sits inside a longer word`(command: String) {
    assertThat(ProcessStartAudit.kernelToolIn(command)).isNull()
  }

  @Test
  fun `passes a task whose every recording reads and starts no kernel tool`() {
    assertThat(ProcessStartAudit.failureFor(
        ":m:test",
        listOf(ReadRecording("process-start-1.jfr", listOf("/usr/bin/true", "cc -o a a.c"))),
    )).isNull()
  }

  @Test
  fun `fails a task that left no recording at all`() {
    assertThat(ProcessStartAudit.failureFor(":m:test", emptyList()))
        .startsWith(":m:test left no process-start recording")
  }

  @Test
  fun `fails a task for every recording that is empty, unreadable, or starts a kernel tool`() {
    assertThat(ProcessStartAudit.failureFor(
        ":m:test",
        listOf(
            ReadRecording("process-start-1.jfr", listOf("/usr/bin/true", "/tmp/decoy/sudo -n true")),
            EmptyRecording("process-start-2.jfr"),
            UnreadableRecording("process-start-3.jfr", "File too small"),
        ),
    ))
        .contains("  - process-start-1.jfr started sudo: /tmp/decoy/sudo -n true")
        .contains("  - process-start-2.jfr is empty")
        .contains("  - process-start-3.jfr is unreadable: File too small")
        .doesNotContain("/usr/bin/true")
  }
}
