---
title: a release has no dependency metadata, so every caller lists warden's dependencies by hand
area: build
kind: gap
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

The jars lie on the GitHub release and there is no Maven repository. A release carries no dependency metadata, so a build
that uses it has to name ICU4J and three Jetty modules with their versions itself. A build that leaves one out, or keeps an
old version at an update, compiles and fails at the first rule or launch with `NoClassDefFoundError`. The
[README](../README.md#get-it) says so. *Read.*

## Where

- `.github/workflows/release.yml`, step "Create GitHub Release", which uploads `build/libs/*.jar` of both modules
- `build.gradle.kts`: `maven-publish` is applied to both modules, so Gradle can write the files
- `README.md`, section "Get it". Its `ivy` repository reads Gradle module metadata or an `ivy.xml` and no POM: `mavenPom()`
  exists for `maven` repositories alone (read in the API of Gradle 9.4), and their layout does not fit a GitHub release

## Task

1. Generate the module metadata of both modules in the release job, `generateMetadataFileForMavenPublication`, and upload each
   as `<module>-<version>.module`. The version has to be the released one.
2. Check that warden-core names warden-api and the pinned Jetty and ICU4J versions with the scope a caller needs.
3. Try it from an empty Gradle project with the `ivy` repository of the README and
   `metadataSources { gradleMetadata(); artifact() }`, against a local directory with the same layout.
4. Put that into the README, and leave the list of dependencies there for those who build without Gradle.

## Done when

A build that names the two warden modules and nothing else launches the example of the README.
