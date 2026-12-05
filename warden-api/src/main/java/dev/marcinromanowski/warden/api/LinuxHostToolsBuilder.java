package dev.marcinromanowski.warden.api;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

/** Builds a {@link LinuxHostTools}, naming any tool left out. */
public final class LinuxHostToolsBuilder {

  private static final String SET = "LinuxHostTools";

  private Path sudo;
  private Path bwrap;
  private Path socat;
  private Path sleep;
  private Path shell;
  private final Map<String, String> copied = new LinkedHashMap<>();

  LinuxHostToolsBuilder() {
  }

  /** Names sudo. */
  public LinuxHostToolsBuilder sudo(Path path) {
    this.sudo = path;
    return this;
  }

  /** Names bwrap. */
  public LinuxHostToolsBuilder bwrap(Path path) {
    this.bwrap = path;
    return this;
  }

  /** Names socat. */
  public LinuxHostToolsBuilder socat(Path path) {
    this.socat = path;
    return this;
  }

  /** Names sleep. */
  public LinuxHostToolsBuilder sleep(Path path) {
    this.sleep = path;
    return this;
  }

  /** Names the shell. */
  public LinuxHostToolsBuilder shell(Path path) {
    this.shell = path;
    return this;
  }

  /** Lets a tool lie in a tree the launching user owns when its bytes have this sha256. */
  public LinuxHostToolsBuilder copied(String tool, String sha256) {
    this.copied.put(tool, sha256);
    return this;
  }

  /** Builds the set. */
  public LinuxHostTools build() {
    return new LinuxHostTools(
        given(sudo, "sudo"),
        given(bwrap, "bwrap"),
        given(socat, "socat"),
        given(sleep, "sleep"),
        given(shell, "shell"),
        copied
    );
  }

  private static Path given(Path path, String tool) {
    if (path == null) {
      throw HostToolPaths.missing(SET, tool);
    }
    return path;
  }
}
