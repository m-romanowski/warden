package dev.marcinromanowski.warden.buildlogic

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource

class ProcessStartsTest {

  private fun javaClass(body: String) = "package a;\n\nfinal class A {\n  void a() throws Exception {\n$body\n  }\n}\n"

  @ParameterizedTest
  @ValueSource(
      strings = [
        "    new ProcessBuilder(\"x\").start();",
        "    new java.lang.ProcessBuilder(\"x\").start();",
        "    new java . lang . ProcessBuilder(\"x\");",
        "    java.util.function.Function<String[], ProcessBuilder> f = ProcessBuilder::new;",
        "    java.util.function.Function<String[], ProcessBuilder> f = ProcessBuilder :: new;",
        "    Runtime.getRuntime().exec(new String[] {\"x\"});",
        "    runtime.exec(command);",
        "    Runtime.getRuntime().exec(\n        command);",
        "    java.util.function.Function<String[], Process> f = Runtime.getRuntime()::exec;",
        "    ProcessBuilder.startPipeline(builders);",
      ],
  )
  fun `finds a process start however it is spelled`(statement: String) {
    assertThat(ProcessStarts.sitesIn(javaClass(statement)))
        .singleElement()
        .satisfies({ site -> assertThat(site.line).isEqualTo(5) })
  }

  @ParameterizedTest
  @ValueSource(
      strings = [
        "    String a = \"new ProcessBuilder(x).start(); Runtime.getRuntime().exec(x)\";",
        "    String a = \"\"\"\n        new ProcessBuilder(x).start()\n        \"\"\";",
        "    // new ProcessBuilder(x).start();",
        "    /* runtime.exec(command); */",
        "    ProcessBuilder.Redirect redirect = ProcessBuilder.Redirect.PIPE;",
        "    long pid = ProcessHandle.current().pid();",
        "    executor.execute(task);",
        "    String a = \"ProcessBuilder::new\";",
        "    char quote = '\"'; String b = \"exec(\";",
      ],
  )
  fun `finds nothing in a literal, a comment, or code that starts no process`(statement: String) {
    assertThat(ProcessStarts.sitesIn(javaClass(statement))).isEmpty()
  }

  @Test
  fun `names the line a wrapped call itself is on`() {
    assertThat(ProcessStarts.sitesIn(javaClass("    Runtime.getRuntime()\n        .exec(command);")))
        .containsExactly(ProcessStartSite(6, ".exec("))
  }

  @Test
  fun `names each site by its line and spelling, in source order`() {
    val source = javaClass("    new ProcessBuilder(\"x\");\n    int b = 0;\n    Runtime.getRuntime().exec(\"y\");")

    assertThat(ProcessStarts.sitesIn(source))
        .containsExactly(
            ProcessStartSite(5, "new ProcessBuilder"),
            ProcessStartSite(7, ".exec("),
        )
  }
}
