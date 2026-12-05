package dev.marcinromanowski.warden.core;

import java.nio.file.Path;

record CheckedLinuxHostTools(Path sudo, CheckedHostTool bwrap, CheckedHostTool socat, CheckedHostTool sleep, CheckedHostTool shell) {
}
