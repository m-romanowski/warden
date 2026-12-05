package dev.marcinromanowski.warden.core;

import java.util.function.Supplier;

@FunctionalInterface
interface CaptureOpenSeam {

  InitPidfd open(long pid, Supplier<InitPidfd> real);
}
