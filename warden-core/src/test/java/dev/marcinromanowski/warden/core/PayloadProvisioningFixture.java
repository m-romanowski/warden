package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class PayloadProvisioningFixture {

  static final String SCRIPT = "scripts/provision-macos-test-payloads.sh";
  private static final String FAKE_GO =
      """
      #!/bin/sh
      echo "go GOTOOLCHAIN=${GOTOOLCHAIN-unset} GOFLAGS=${GOFLAGS-unset} $*" >> "${WARDEN_FAKE_CALLS:-/dev/null}"
      while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift ;; esac; shift; done
      printf '#!/bin/sh\\necho goprobe %s\\n' "$(shasum < main.go)" > "$out"
      chmod +x "$out"
      """;
  private static final String FAKE_CARGO =
      """
      #!/bin/sh
      echo "cargo $*" >> "${WARDEN_FAKE_CALLS:-/dev/null}"
      while [ $# -gt 0 ]; do case "$1" in --target-dir) target="$2"; shift ;; --manifest-path) manifest="$2"; shift ;; esac; shift; done
      mkdir -p "$target/release"
      printf '#!/bin/sh\\necho rustprobe %s\\n' "$(shasum < "$manifest")" > "$target/release/rustprobe"
      chmod +x "$target/release/rustprobe"
      """;
  private static final String FAKE_RUSTUP_INIT =
      """
      #!/bin/sh
      echo "rustup-init $*" >> "${WARDEN_FAKE_CALLS:-/dev/null}"
      case " $* " in *" --no-modify-path "*) ;; *) for profile in .profile .bashrc .zshenv; do echo '. "$HOME/.cargo/env"' >> "$HOME/$profile"; done ;; esac
      mkdir -p "$CARGO_HOME/bin" "$RUSTUP_HOME/toolchains/1.99.1-aarch64-apple-darwin/bin"
      cat > "$CARGO_HOME/bin/cargo" <<'CARGO'
      %s
      CARGO
      printf '#!/bin/sh\\necho rustc 1.99.1\\n' > "$RUSTUP_HOME/toolchains/1.99.1-aarch64-apple-darwin/bin/rustc"
      chmod +x "$CARGO_HOME/bin/cargo" "$RUSTUP_HOME/toolchains/1.99.1-aarch64-apple-darwin/bin/rustc"
      """;

  final Path root;
  final Path tree;
  final Path archives;
  final Path homebrew;
  final Path home;

  private PayloadProvisioningFixture(Path root) {
    this.root = root;
    this.tree = root.resolve("tree");
    this.archives = root.resolve("archives");
    this.homebrew = root.resolve("homebrew");
    this.home = root.resolve("home");
  }

  static PayloadProvisioningFixture in(Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = new PayloadProvisioningFixture(scratch.toRealPath());
    fixture.build();
    return fixture;
  }

  Path script() {
    return tree.resolve(SCRIPT);
  }

  SandboxExecResult run(String... arguments) throws IOException {
    return run(environment(), arguments);
  }

  SandboxExecResult run(Map<String, String> environment, String... arguments) throws IOException {
    List<String> command = new ArrayList<>(List.of("/bin/bash", String.valueOf(script())));
    command.addAll(List.of(arguments));
    Process process = TestProcesses.start(command, root, environment);
    process.getOutputStream()
        .close();
    return TestProcesses.completed(process, Duration.ofSeconds(60), command);
  }

  Map<String, String> environment() {
    return Map.of("HOME", home.toString(), "WARDEN_TEST_PAYLOADS", "", "WARDEN_FAKE_CALLS", String.valueOf(calls()));
  }

  Path calls() {
    return root.resolve("calls.log");
  }

  void pointDownloadAt(String name, String url) throws IOException {
    rewrite(name + "_URL=", "\"" + url + "\"");
  }

  void pinChecksum(String name, String sha256) throws IOException {
    rewrite(name + "_SHA256=", "\"" + sha256 + "\"");
  }

  void assign(String variable, String value) throws IOException {
    rewrite(variable + "=", "\"" + value + "\"");
  }

  Path zipped(String name, Path directory, String entry) throws IOException {
    Path archive = archives.resolve(name);
    Files.deleteIfExists(archive);
    zip(archive, directory, entry);
    return archive;
  }

  void repin(String name, Path archive) throws IOException {
    pointDownloadAt(name, archive.toUri()
        .toString());
    pinChecksum(name, sha256(archive));
  }

  Path tarred(String name, Path directory, String entry) throws IOException {
    Path archive = archives.resolve(name);
    Files.deleteIfExists(archive);
    tar(archive, directory, entry);
    return archive;
  }

  Path fakeCommand(String name, String content) throws IOException {
    Path command = Files.createDirectories(root.resolve("fake-bin"))
        .resolve(name);
    executable(command, content);
    return command;
  }

  Map<String, String> environmentWithFakeCommandsFirst() {
    return Map.of(
        "HOME", home.toString(),
        "WARDEN_TEST_PAYLOADS", "",
        "WARDEN_FAKE_CALLS", String.valueOf(calls()),
        "PATH", root.resolve("fake-bin") + ":" + System.getenv("PATH")
    );
  }

  static void executable(Path path, String content) throws IOException {
    Files.writeString(path, content);
    Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwxr-xr-x"));
  }

  private void build() throws IOException {
    Files.createDirectories(tree.resolve("scripts"));
    Files.createDirectories(archives);
    Files.createDirectories(home);
    Path probes = Files.createDirectories(tree.resolve("warden-core/src/test/payload-probes"));
    Files.writeString(Files.createDirectories(probes.resolve("go"))
        .resolve("main.go"), "package main\n");
    Files.writeString(Files.createDirectories(probes.resolve("rust"))
        .resolve("Cargo.toml"), "[package]\n");
    Path go = Files.createDirectories(root.resolve("go-source/go/bin"));
    executable(go.resolve("go"), FAKE_GO);
    tar(archives.resolve("go.tar.gz"), root.resolve("go-source"), "go");
    Path bun = Files.createDirectories(root.resolve("bun-source/bun-darwin-aarch64"));
    executable(bun.resolve("bun"), "#!/bin/sh\necho bun\n");
    zip(archives.resolve("bun.zip"), root.resolve("bun-source"), "bun-darwin-aarch64");
    Path opencode = Files.createDirectories(root.resolve("opencode-source"));
    executable(opencode.resolve("opencode"), "#!/bin/sh\necho opencode\n");
    zip(archives.resolve("opencode.zip"), opencode, "opencode");
    executable(archives.resolve("rustup-init"), FAKE_RUSTUP_INIT.formatted(FAKE_CARGO.strip()));
    executable(Files.createDirectories(homebrew.resolve("bin"))
        .resolve("brew"), "#!/bin/sh\nexit 3\n");
    executable(Files.createDirectories(homebrew.resolve("opt/python@3.15/bin"))
        .resolve("python3.15"), "#!/bin/sh\necho Python 3.15.0\n");
    executable(Files.createDirectories(homebrew.resolve("opt/node@24/bin"))
        .resolve("node"), "#!/bin/sh\necho v24.22.0\n");
    Path git = Files.createDirectories(root.resolve("command-line-tools/usr/bin"))
        .resolve("git");
    executable(git, "#!/bin/sh\n");
    Files.copy(Path.of(System.getProperty("user.dir"))
        .resolve("../" + SCRIPT), script());
    Map<String, String> pinned = new LinkedHashMap<>();
    pinned.put("GO", "go.tar.gz");
    pinned.put("BUN", "bun.zip");
    pinned.put("OPENCODE", "opencode.zip");
    pinned.put("RUSTUP", "rustup-init");
    for (Map.Entry<String, String> download : pinned.entrySet()) {
      Path archive = archives.resolve(download.getValue());
      pointDownloadAt(download.getKey(), archive.toUri()
          .toString());
      pinChecksum(download.getKey(), sha256(archive));
    }
    rewrite("HOMEBREW=", "\"" + homebrew + "\"");
    rewrite("COMMAND_LINE_TOOLS=", "\"" + root.resolve("command-line-tools") + "\"");
  }

  private void rewrite(String assignment, String value) throws IOException {
    List<String> lines = Files.readAllLines(script());
    List<String> rewritten = lines.stream()
        .map(line -> line.startsWith(assignment) ? assignment + value : line)
        .toList();

    assertThat(rewritten)
        .isNotEqualTo(lines);
    Files.write(script(), rewritten);
  }

  private static void tar(Path archive, Path directory, String entry) throws IOException {
    SandboxExecResult made = TestProcesses.run(List.of("/usr/bin/tar", "-czf", archive.toString(), "-C", directory.toString(), entry));

    assertThat(made)
        .isEqualTo(new SandboxExecResult(0, made.output()));
  }

  private static void zip(Path archive, Path directory, String entry) throws IOException {
    SandboxExecResult made = TestProcesses.run(List.of(
        "/bin/sh",
        "-c",
        "cd \"$1\" && /usr/bin/zip -qry \"$2\" \"$3\"",
        "zip",
        directory.toString(),
        archive.toString(),
        entry
    ));

    assertThat(made)
        .isEqualTo(new SandboxExecResult(0, made.output()));
  }

  static String sha256(Path file) throws IOException {
    try {
      return HexFormat.of()
          .formatHex(MessageDigest.getInstance("SHA-256")
              .digest(Files.readAllBytes(file)));
    } catch (NoSuchAlgorithmException absent) {
      throw new IllegalStateException(absent);
    }
  }
}
