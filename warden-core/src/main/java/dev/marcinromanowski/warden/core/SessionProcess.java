package dev.marcinromanowski.warden.core;

import java.util.Optional;

record SessionProcess(long pid, boolean namespaceInit, Optional<Runnable> kill) {
}
