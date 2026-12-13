package dev.marcinromanowski.warden.core;

import java.nio.file.Path;

record StartedLaunch(SandboxProxyServer proxy, SessionSocketDirectory socketDirectory, Path profilePath, Process process,
    OsSandboxedProcess sandboxedProcess) {
}
