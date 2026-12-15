package dev.marcinromanowski.warden.core;

import java.util.List;

record AbandonedStartObservation(Throwable thrown, List<String> inside, List<String> survivors, boolean ran) {
}
