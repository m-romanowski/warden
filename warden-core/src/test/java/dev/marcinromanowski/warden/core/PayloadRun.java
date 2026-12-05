package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Path;

interface PayloadRun {

  ServiceRouteOutcome in(Path workspace, SeatbeltServiceGrants grants) throws IOException;
}
