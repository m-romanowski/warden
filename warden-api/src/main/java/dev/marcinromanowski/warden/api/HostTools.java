package dev.marcinromanowski.warden.api;

/**
 * The programs warden itself starts on the launching host, each named by its absolute path. warden
 * searches no {@code PATH} and has no default for any of them, so the embedding application names
 * every one. Give {@link LinuxHostTools} on Linux and {@link MacOsHostTools} on macOS.
 */
public sealed interface HostTools permits LinuxHostTools, MacOsHostTools {
}
