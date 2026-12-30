---
title: nobody knows whether a program with warden inside works as a GraalVM native image
area: build
kind: question
target: later
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

A caller who compiles his program with GraalVM Native Image wants one executable and no Java runtime to install. No page
says whether warden works there, and no build has tried it. What matters for an image, *read* in the code:

- warden calls the system through `java.lang.foreign`, with `captureCallState("errno")` and variadic calls, without upcalls
  and shared arenas. GraalVM 25 [supports that](https://www.graalvm.org/dev/reference-manual/native-image/native-code-interoperability/ffm-api/)
  by default on macOS arm64 and on Linux x64 and arm64. Each call signature with its linker options has to be described.
- It asks `Module.isNativeAccessEnabled` and refuses without it. An image gets `--enable-native-access` when it is built,
  while the refusal tells the caller to start the JVM with it.
- `ProxyClassPreload` loads each class of two index files by its name before the proxy starts. An image holds only the
  classes its build found reachable, and one loaded by a computed name only when the metadata lists it. The index files
  have to be listed too, and so have the binaries and digests of `PayloadLoader`. Without them the launch is refused.
- An image starts processes by `FORK`, a JVM on JDK 25 by `posix_spawn` (read in GraalVM's `PosixNativeLibraryFeature`).
- [limits.md](../docs/limits.md) tells a caller to keep his class path and `java.home` out of write grants. For an image
  that is the executable file.
- Jetty and ICU4J bring resources and lookups of their own.

## Where

- `ProxyClassPreload`, `PayloadLoader`, `ErrnoCalls`, `MacOsProcessCalls`, `LinuxPidfdCalls`, `ProcessUid`
- `MainReflectionPolicyTest`, which holds every place that reflects, calls a method handle or links a native call
- `examples/warden-example-simple` and `examples/warden-example-broker` as programs to try
- [api-no-command-to-run-a-program-confined](api-no-command-to-run-a-program-confined.md), a command, which pays the start of a JVM at every call

## Task

1. Build both examples as native images on macOS arm64 and Linux. The tracing agent records only what ran, so compare its
   result with every `downcallHandle` call and both class indexes. A missing entry has to refuse the launch, never weaken it
   or leave a session running.
2. Write rows that start the image as a program and check from outside, after the kernel rows for a denied read, a denied
   write, a refused host, inherited descriptors and the end of a session. A program that starts proves nothing.
3. Compare start time, memory and size with the JVM.
4. The maintainer decides whether warden supports this. We recommend to ship the metadata in the jars, under
   `META-INF/native-image`, only together with a build that runs those rows on every release.

## Done when

- The jars carry the metadata, the rows build and run an image on both systems, and the README names the support, or
- [limits.md](../docs/limits.md) says that a native image is not supported, and either which step failed with which message,
  or that it ran and why it is not supported.
