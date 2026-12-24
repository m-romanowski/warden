package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.FilesystemRule;
import java.nio.file.Path;
import java.util.List;

record NewNameScene(Path sandboxRoot, Path workspace, Path denied, Path neighbour, Path destination, List<FilesystemRule> rules) {

}
