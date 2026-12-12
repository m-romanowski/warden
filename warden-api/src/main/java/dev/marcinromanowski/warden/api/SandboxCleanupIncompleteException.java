package dev.marcinromanowski.warden.api;

import java.io.Serial;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

/**
 * Thrown by {@link SandboxedProcess#close()} when the sandbox's end is confirmed and the close could not release some
 * of the session's resources. The failures that kept them are suppressed onto it.
 */
public final class SandboxCleanupIncompleteException extends RuntimeException {

  @Serial
  private static final long serialVersionUID = 1L;

  private final String sessionId;
  private final EnumSet<SandboxResource> resources;

  /** Creates the exception for the given session and the resources its close could not release, at least one. */
  public SandboxCleanupIncompleteException(String sessionId, Set<SandboxResource> resources) {
    super(message(sessionId, resources));
    this.sessionId = sessionId;
    this.resources = EnumSet.copyOf(resources);
  }

  private static String message(String sessionId, Set<SandboxResource> resources) {
    Objects.requireNonNull(sessionId, "sessionId");
    if (Objects.requireNonNull(resources, "resources")
        .isEmpty()) {
      throw new IllegalArgumentException("resources must name at least one resource");
    }
    return "sandbox session " + sessionId + " ended, and its close could not release " + EnumSet.copyOf(resources);
  }

  /** The id of the session whose close was incomplete. */
  public String sessionId() {
    return sessionId;
  }

  /** The resources the close could not release. */
  public Set<SandboxResource> resources() {
    return Collections.unmodifiableSet(EnumSet.copyOf(resources));
  }
}
