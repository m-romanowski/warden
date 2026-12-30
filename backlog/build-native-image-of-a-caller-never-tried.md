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

A caller who compiles his program ahead of time with GraalVM Native Image wants one executable and no Java runtime to
install. No page says whether warden works there, and no build has tried it. What warden does that an image has to be
told about when it is built, all *read* in the code:

- It calls the system through `java.lang.foreign`, on both systems, with `captureCallState("errno")` and variadic calls. It
  makes no upcall and uses no shared arena. GraalVM 25 supports such calls by default on macOS and Linux arm64, and
  needs each function described in the metadata, see
  [its page](https://www.graalvm.org/dev/reference-manual/native-image/native-code-interoperability/ffm-api/).
- `ProxyClassPreload` reads a class index from the jar and loads each class by its name before the proxy starts. In an image
  the classes are there from the start, but a class loaded by name is found only when the metadata lists it. Without
  that, the proxy refuses to start.
- `PayloadLoader` and `MacOsProcessGroup` read files packed into the jar: the loader binaries with their digests and the
  Perl monitor. An image holds only the resources it is told to hold.
- Jetty and ICU4J bring resources and lookups of their own.

## Where

- `ProxyClassPreload`, `PayloadLoader`, `MacOsProcessGroup`, `ErrnoCalls`, `MacOsProcessCalls`
- `build.gradle.kts`, task `classIndex`, which already lists every compiled class
- `MainReflectionPolicyTest`, which holds the few places that may load a class by name
- `examples/warden-example-simple` and `examples/warden-example-broker` as programs to try

## Task

1. Build both examples as native images, on macOS arm64 and on Linux, and run them with a rule that denies and with a
   network rule. Use the tracing agent to collect the metadata, then read what it collected.
2. Run a part of the kernel rows against the image. A program that starts proves nothing about its sandbox: what is denied
   under the JVM has to be denied here, and a session has to end with all its processes.
3. Compare start time, memory and size with the JVM.
4. The maintainer decides whether warden supports this. We recommend to ship the metadata inside the jars, under
   `META-INF/native-image`, only together with a build that runs those rows on every release.

## Done when

- The jars carry the metadata, a row builds and runs an image on both systems, and the README names the support, or
- [limits.md](../docs/limits.md) says that a native image is not supported, and which step failed with which message.
