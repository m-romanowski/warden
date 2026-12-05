package dev.marcinromanowski.warden.core;

import java.util.function.Predicate;

record RefusalWords(Predicate<Throwable> matches, String beforeHead, String afterHead) {
}
