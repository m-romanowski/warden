package dev.marcinromanowski.warden.api;

/** A resource of a sandbox session that {@link SandboxCleanupIncompleteException} names as not released. */
public enum SandboxResource {
  /** The session's egress proxy. */
  PROXY,
  /** The descriptors that keep the proxy's port bound. macOS only. */
  PORT_HOLDS,
  /** The session's control-plane endpoint, its relay on Linux and its bind guard on macOS. */
  CONTROL_PLANE,
  /** The session's files: its profile and its directory. */
  SESSION_FILES,
  /** The session's share of the proxy budget. */
  RESERVATION,
  /** The session's ownership record and its lease. macOS only. */
  OWNERSHIP
}
