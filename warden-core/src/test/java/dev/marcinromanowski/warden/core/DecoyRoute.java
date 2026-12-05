package dev.marcinromanowski.warden.core;

import java.nio.file.Path;

interface DecoyRoute {

  String toward(Path decoy, String tag);
}
